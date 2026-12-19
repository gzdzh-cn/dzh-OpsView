package dao

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

const saasCertificateOperation = "site.saas-prepared-certificate"

func (s *Store) migrateV9() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`
 CREATE TABLE IF NOT EXISTS saas_certificates (
  node_id TEXT NOT NULL, principal TEXT NOT NULL, site_id TEXT NOT NULL, request_id TEXT NOT NULL,
  resource_id TEXT NOT NULL, task_id TEXT NOT NULL UNIQUE, base_version INTEGER NOT NULL,
  result_version INTEGER NOT NULL DEFAULT 0, started INTEGER NOT NULL DEFAULT 0,
  not_after TEXT NOT NULL DEFAULT '', blocker TEXT NOT NULL DEFAULT '',
  PRIMARY KEY(node_id,principal,request_id)
 );
 CREATE INDEX IF NOT EXISTS saas_certificates_resource ON saas_certificates(resource_id);
 PRAGMA user_version=9;`); err != nil {
		return err
	}
	return tx.Commit()
}

func readCertificate(ctx context.Context, q queryRower, key saasintegration.ActivationKey) (saasintegration.CertificateReceipt, string, error) {
	out := saasintegration.CertificateReceipt{Node: key.Node, Site: key.Site, Request: key.Request}
	var site, resource, updated string
	var result int
	var rawState sql.NullString
	err := q.QueryRowContext(ctx, `SELECT c.site_id,c.resource_id,c.task_id,t.state,c.base_version,c.result_version,c.started,c.not_after,c.blocker,c.installed_revision,c.previous_sha256,c.leaf_sha256,c.import_digest,COALESCE(t.updated_at,'')
 FROM saas_certificates c LEFT JOIN tasks t ON t.id=c.task_id AND t.resource_id=c.resource_id AND t.operation=CASE WHEN c.installed_revision='' THEN ? ELSE ? END
 WHERE c.node_id=? AND c.principal=? AND c.request_id=?`, saasCertificateOperation, saasRenewCertificateOperation, key.Node, key.Principal, key.Request).
		Scan(&site, &resource, &out.Task, &rawState, &out.BaselineVersion, &result, &out.Claimed, &out.Expires, &out.Blocker, &out.Installed, &out.PreviousSHA, &out.LeafSHA, &out.ImportDigest, &updated)
	if errors.Is(err, sql.ErrNoRows) || err == nil && site != key.Site {
		return saasintegration.CertificateReceipt{}, "", saasintegration.ErrActivationMissing
	}
	if err != nil {
		return out, "", err
	}
	out.State, out.Version = rawState.String, out.BaselineVersion
	if result != 0 && out.State == "succeeded" {
		out.State, out.Version = "recorded", result
	} else if !rawState.Valid || out.State == "succeeded" {
		out.State, out.Reconcile = "reconcile", true
	} else if out.State == "interrupted" || out.State == "cancelled" && out.Claimed {
		out.Reconcile, out.CanContinue = true, true
	} else if preparedCertificatePreflightFailed(out) {
		out.CanContinue = true
	}
	stage := "certificate"
	if out.Installed != "" {
		stage = "certificate_renewal"
	}
	out.Fault = saasintegration.NewTaskFault(out.Task, out.State, stage, "CERTIFICATE_FAILED", out.Blocker, updated)
	return out, resource, nil
}

// These prepared-site blockers are emitted before an ACME order is written.
// Failed renewals, rejected imports and uncertain orders are separate cases.
func preparedCertificatePreflightFailed(r saasintegration.CertificateReceipt) bool {
	return r.Installed == "" && r.State == "failed" &&
		(r.Blocker == "DNS_NOT_READY" || r.Blocker == "HTTP_CHALLENGE_NOT_READY")
}

func (s *Store) BoundSaaSCertificateStatus(ctx context.Context, key saasintegration.ActivationKey, resource string, renew, imported bool) (saasintegration.CertificateReceipt, error) {
	if !key.Valid() || resource == "" {
		return saasintegration.CertificateReceipt{}, saasintegration.ErrActivationMissing
	}
	out, bound, err := readCertificate(ctx, s.DB, key)
	if err == nil && (bound != resource || !certificateKindMatches(out, renew, imported)) {
		return saasintegration.CertificateReceipt{}, saasintegration.ErrActivationMissing
	}
	return out, err
}

func (s *Store) preparedCertificateResource(ctx context.Context, q queryRower, key saasintegration.ActivationKey, resource string, version int) (model.Resource, error) {
	var domain string
	var rev int
	err := q.QueryRowContext(ctx, `SELECT p.domain,p.prepared_revision FROM saas_provisions p JOIN tasks t ON t.id=p.task_id AND t.state='succeeded'
 WHERE p.node_id=? AND p.principal=? AND p.site_id=? AND p.resource_id=?`, key.Node, key.Principal, key.Site, resource).Scan(&domain, &rev)
	if errors.Is(err, sql.ErrNoRows) {
		return model.Resource{}, saasintegration.ErrActivationMissing
	}
	if err != nil {
		return model.Resource{}, err
	}
	site, err := s.activationResource(ctx, q, resource)
	if err != nil {
		return site, err
	}
	if !samePreparedTLSBaseline(site, site, rev, domain) || site.Revision != version || site.Config.Bool("tls") || site.Config.Bool("expirySuspended") ||
		site.Config.String("saasManagedRevision") != "" {
		return model.Resource{}, saasintegration.ErrActivationConflict
	}
	if expiry := site.Config.String("expiresAt"); expiry != "" {
		stamp, err := time.Parse(time.RFC3339, expiry)
		if err != nil || !stamp.After(time.Now()) {
			return model.Resource{}, saasintegration.ErrActivationConflict
		}
	}
	return site, nil
}

func (s *Store) SubmitSaaSCertificate(ctx context.Context, key saasintegration.ActivationKey, spec saasintegration.CertificateSpec, resource string, grant saasintegration.ProvisionGrant, ip string, authorize func() bool) (saasintegration.CertificateReceipt, error) {
	return s.submitSaaSCertificate(ctx, key, spec, resource, grant, ip, false, authorize)
}

func (s *Store) submitSaaSCertificate(ctx context.Context, key saasintegration.ActivationKey, spec saasintegration.CertificateSpec, resource string, grant saasintegration.ProvisionGrant, ip string, automatic bool, authorize func() bool) (saasintegration.CertificateReceipt, error) {
	var none saasintegration.CertificateReceipt
	digest := spec.ImportDigest()
	imported := digest != ""
	if !key.Valid() || !spec.Valid(spec.Installed != "") || imported && (automatic || !spec.ValidForScope(saasintegration.ImportCertificateScope)) ||
		authorize == nil || !authorize() {
		return none, saasintegration.ErrActivationDenied
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return none, err
	}
	defer tx.Rollback()
	old, bound, err := readCertificate(ctx, tx, key)
	if err == nil {
		if bound != resource || old.BaselineVersion != spec.Version || old.Installed != spec.Installed ||
			old.PreviousSHA != spec.PreviousSHA || old.ImportDigest != digest {
			return none, saasintegration.ErrActivationConflict
		}
		return old, nil
	}
	if !errors.Is(err, saasintegration.ErrActivationMissing) {
		return none, err
	}
	var occupied bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_certificates WHERE node_id=? AND principal=? AND request_id=?)`,
		key.Node, key.Principal, key.Request).Scan(&occupied); err != nil {
		return none, err
	}
	if occupied {
		return none, saasintegration.ErrActivationConflict
	}
	if err := fenceSaaSDatabaseRecycle(ctx, tx, resource); err != nil {
		return none, err
	}
	site, manifest, err := s.certificateTaskResource(ctx, tx, key, resource, spec, imported)
	if err != nil {
		return none, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_certificates c LEFT JOIN tasks t ON t.id=c.task_id
 WHERE c.resource_id=? AND (t.state IN ('queued','running','interrupted') OR t.id IS NULL OR t.state='cancelled' AND c.started=1))`, resource).Scan(&occupied); err != nil {
		return none, err
	}
	if occupied {
		return none, saasintegration.ErrActivationBusy
	}
	op := model.Operation{Name: certificateOperation(spec.Installed != ""), Resource: site, Params: model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request,
		"expectedLeaf": spec.PreviousSHA, "installedRevision": spec.Installed, "saasManifest": manifest,
		"opsviewAutomaticRenewal": automatic, "importDigest": digest,
		"saasCertificate": grant.Fingerprint, "saasCertificateExpiry": grant.Expires,
	}}
	for _, lock := range s.taskKeys(tx, op) {
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_resource_locks l JOIN tasks t ON t.id=l.task_id
 WHERE l.resource_key=? AND t.state IN ('queued','running'))`, lock).Scan(&occupied); err != nil {
			return none, err
		}
		if occupied {
			return none, saasintegration.ErrActivationBusy
		}
	}
	task, err := s.enqueueTx(tx, op)
	if err != nil {
		return none, err
	}
	envelope := ""
	if imported {
		envelope = s.encode(spec)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO saas_certificates(node_id,principal,site_id,request_id,resource_id,task_id,base_version,installed_revision,previous_sha256,import_digest,import_envelope)
 VALUES(?,?,?,?,?,?,?,?,?,?,?)`, key.Node, key.Principal, key.Site, key.Request, site.ID, task.ID, site.Revision, spec.Installed, spec.PreviousSHA, digest, envelope); err != nil {
		return none, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES('saas.certificate.submit',?,?,?)`, resource, ip, Now()); err != nil {
		return none, err
	}
	if !authorize() {
		return none, saasintegration.ErrActivationDenied
	}
	return saasintegration.CertificateReceipt{Node: key.Node, Site: key.Site, Request: key.Request, Task: task.ID, State: "queued", Version: site.Revision, BaselineVersion: site.Revision, Installed: spec.Installed, PreviousSHA: spec.PreviousSHA, ImportDigest: digest}, tx.Commit()
}

func (s *Store) ContinueSaaSCertificate(ctx context.Context, key saasintegration.ActivationKey, resource string, renew, imported bool, grant saasintegration.ProvisionGrant, ip string, authorize func() bool) (saasintegration.CertificateReceipt, error) {
	var none saasintegration.CertificateReceipt
	if !key.Valid() || authorize == nil || !authorize() {
		return none, saasintegration.ErrActivationDenied
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return none, err
	}
	defer tx.Rollback()
	out, bound, err := readCertificate(ctx, tx, key)
	if err != nil {
		return none, err
	}
	if bound != resource || !certificateKindMatches(out, renew, imported) {
		return none, saasintegration.ErrActivationMissing
	}
	if !out.CanContinue {
		return none, saasintegration.ErrActivationConflict
	}
	if err := fenceSaaSDatabaseRecycle(ctx, tx, resource); err != nil {
		return none, err
	}
	spec := certificateReceiptSpec(out)
	current, manifest, err := s.certificateTaskResource(ctx, tx, key, resource, spec, imported)
	if err != nil {
		return none, err
	}
	var payload string
	if err := tx.QueryRowContext(ctx, `SELECT payload FROM tasks WHERE id=? AND resource_id=? AND operation=?`, out.Task, bound, certificateOperation(renew)).Scan(&payload); err != nil {
		return none, err
	}
	var op model.Operation
	if err := s.decode(payload, &op); err != nil {
		return none, err
	}
	if !sameSaaSCertificateTask(op, current, spec, manifest, key, out.ImportDigest) {
		return none, saasintegration.ErrActivationConflict
	}
	for _, lock := range s.taskKeys(tx, op) {
		var occupied bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_resource_locks l JOIN tasks t ON t.id=l.task_id
 WHERE l.resource_key=? AND t.state IN ('queued','running') AND t.id<>?)`, lock, out.Task).Scan(&occupied); err != nil {
			return none, err
		}
		if occupied {
			return none, saasintegration.ErrActivationBusy
		}
	}
	op.Params["saasResume"] = out.Claimed && !preparedCertificatePreflightFailed(out)
	op.Params["saasCertificate"] = grant.Fingerprint
	op.Params["saasCertificateExpiry"] = grant.Expires
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state='queued',error='',payload=?,updated_at=? WHERE id=? AND state=?`,
		s.encode(op), Now(), out.Task, out.State)); err != nil {
		return none, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE saas_certificates SET blocker='' WHERE task_id=?`, out.Task); err != nil {
		return none, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES('saas.certificate.continue',?,?,?)`, resource, ip, Now()); err != nil {
		return none, err
	}
	if !authorize() {
		return none, saasintegration.ErrActivationDenied
	}
	out.State, out.Blocker, out.Reconcile, out.CanContinue = "queued", "", false, false
	return out, tx.Commit()
}

func (s *Store) ValidateSaaSCertificate(ctx context.Context, task model.Task, op model.Operation, key saasintegration.ActivationKey) error {
	out, err := s.BoundSaaSCertificateStatus(ctx, key, op.Resource.ID, op.Name == saasRenewCertificateOperation, op.Params.String("importDigest") != "")
	if err != nil {
		return err
	}
	if out.Task != task.ID || out.State != "running" || !out.Claimed || out.BaselineVersion != op.Resource.Revision {
		return saasintegration.ErrActivationConflict
	}
	spec := certificateReceiptSpec(out)
	current, manifest, err := s.certificateTaskResource(ctx, s.DB, key, op.Resource.ID, spec, out.ImportDigest != "")
	if err != nil {
		return err
	}
	if !sameSaaSCertificateTask(op, current, spec, manifest, key, out.ImportDigest) {
		return saasintegration.ErrActivationConflict
	}
	return nil
}

func (s *Store) FinishSaaSCertificate(ctx context.Context, task, state, blocker, detail string) error {
	if state != "interrupted" && state != "failed" || blocker == "" || !saasintegration.ValidCertificateBlocker(blocker) {
		return saasintegration.ErrActivationConflict
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state=?,error=?,updated_at=? WHERE id=? AND state='running' AND operation IN (?,?)`,
		state, detail, Now(), task, saasCertificateOperation, saasRenewCertificateOperation)); err != nil {
		return err
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_certificates SET blocker=?,import_envelope=CASE WHEN ?='failed' THEN '' ELSE import_envelope END WHERE task_id=? AND result_version=0`, blocker, state, task)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at)
 SELECT 'saas.certificate.'||?,resource_id,'local-task',? FROM saas_certificates WHERE task_id=?`, state, Now(), task); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) CompleteSaaSCertificate(ctx context.Context, key saasintegration.ActivationKey, op model.Operation, task string, result model.Config, authorize func() bool) error {
	ref := op.Resource
	if authorize == nil || !authorize() {
		return saasintegration.ErrActivationDenied
	}
	provider := "acme"
	if op.Params.String("importDigest") != "" {
		provider = "uploaded"
	}
	notAfter, err := time.Parse(time.RFC3339, result.String("certificateExpires"))
	if err != nil || notAfter.Sub(time.Now()) < 5*time.Minute || result.String("certificateProvider") != provider || result.String("certificate_request_id") != key.Request {
		return saasintegration.ErrActivationConflict
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	out, bound, err := readCertificate(ctx, tx, key)
	if err != nil {
		return err
	}
	if bound != ref.ID || out.Task != task || out.State != "running" || !out.Claimed || out.BaselineVersion != ref.Revision {
		return saasintegration.ErrActivationConflict
	}
	spec := certificateReceiptSpec(out)
	current, manifest, err := s.certificateTaskResource(ctx, tx, key, ref.ID, spec, out.ImportDigest != "")
	if err != nil {
		return err
	}
	if !sameSaaSCertificateTask(op, current, spec, manifest, key, out.ImportDigest) {
		return saasintegration.ErrActivationConflict
	}
	version, leaf := ref.Revision+1, ""
	if spec.Installed == "" {
		if err := s.applyPreparedTLSTx(ctx, tx, ref, result); err != nil {
			return err
		}
	} else {
		if !certificateRenewalResult(current, spec, manifest, key.Request, result, provider == "uploaded") {
			return saasintegration.ErrActivationConflict
		}
		version, leaf = ref.Revision, result.String("certificate_sha256")
		current.Config["certificateProvider"] = provider
		current.Config["saasTLSFingerprint"] = leaf
		current.Config["saasCertificateRequest"] = key.Request
		current.Config["certificateExpires"] = result.String("certificateExpires")
		current.Config["certificateNotBefore"] = result.String("certificateNotBefore")
		if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE resources SET config=?,updated_at=? WHERE id=? AND revision=?`,
			s.encode(current.Config), Now(), ref.ID, ref.Revision)); err != nil {
			return err
		}
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state='succeeded',error='',updated_at=? WHERE id=? AND operation=? AND state='running'`,
		Now(), task, op.Name)); err != nil {
		return err
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_certificates SET result_version=?,not_after=?,blocker='',leaf_sha256=?,import_envelope='' WHERE task_id=? AND result_version=0`,
		version, notAfter.UTC().Format(time.RFC3339), leaf, task)); err != nil {
		return err
	}

	if !authorize() {
		return saasintegration.ErrActivationDenied
	}
	return tx.Commit()
}
