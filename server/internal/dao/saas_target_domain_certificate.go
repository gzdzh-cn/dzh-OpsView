package dao

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
)

func (s *Store) migrateV36() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`
CREATE TABLE IF NOT EXISTS saas_target_handoff_domain_certificates (
 node_id TEXT NOT NULL, principal TEXT NOT NULL, request_id TEXT NOT NULL, domain TEXT NOT NULL,
 task_id TEXT NOT NULL UNIQUE, resource_version INTEGER NOT NULL, admission_sha256 TEXT NOT NULL,
 leaf_sha256 TEXT NOT NULL DEFAULT '', not_after TEXT NOT NULL DEFAULT '',
 PRIMARY KEY(node_id,principal,request_id,domain),
 FOREIGN KEY(node_id,principal,request_id) REFERENCES saas_target_handoff_domain_preparations(node_id,principal,request_id),
 FOREIGN KEY(task_id) REFERENCES tasks(id)
);
PRAGMA user_version=36;`); err != nil {
		return err
	}
	return tx.Commit()
}

func readTargetDomainCertificate(ctx context.Context, q queryRower, key api.ActivationKey, domain string) (api.TargetHandoffDomainCertificateReceipt, error) {
	out := api.TargetHandoffDomainCertificateReceipt{Node: key.Node, Site: key.Site, Request: key.Request, Domain: domain}
	err := q.QueryRowContext(ctx, `SELECT c.task_id,c.resource_version,c.admission_sha256,t.state,c.leaf_sha256,c.not_after
 FROM saas_target_handoff_domain_certificates c
 JOIN saas_target_handoff_domain_preparations p USING(node_id,principal,request_id)
 JOIN tasks t ON t.id=c.task_id AND t.resource_id=p.resource_id AND t.operation=?
 WHERE p.node_id=? AND p.principal=? AND p.site_id=? AND p.request_id=? AND c.domain=?`, api.TargetHandoffDomainCertificateOperation,
		key.Node, key.Principal, key.Site, key.Request, domain).
		Scan(&out.Task, &out.Version, &out.Admission, &out.State, &out.Leaf, &out.Expires)
	if errors.Is(err, sql.ErrNoRows) {
		return out, api.ErrActivationMissing
	}
	if err != nil {
		return out, err
	}
	if out.State == "succeeded" {
		out.State = "certificate_staged"
	}
	if !out.Valid(key, domain) {
		return api.TargetHandoffDomainCertificateReceipt{}, api.ErrActivationConflict
	}
	return out, nil
}

// Pin the exact completed preparation; a group cannot send a substitute
// signed claim or extend scope to a domain outside of its reserved names.
func (s *Store) targetDomainCertificateSite(ctx context.Context, tx *sql.Tx, key api.ActivationKey, domain string,
	exact *api.TargetHandoffDomainCertificateSpec, authorize api.DomainPreparationAuthorization) (model.Resource, api.ProvisionReceipt, error) {
	var expected *domainPreparation
	if exact != nil {
		proof, ok := exact.Digest(key)
		if !exact.Valid(key, domain) || !ok {
			return model.Resource{}, api.ProvisionReceipt{}, api.ErrActivationConflict
		}
		expected = &domainPreparation{exact.TargetHandoffDomainAdmission, proof}
	}
	receipt, err := s.readDomainPreparationTx(ctx, tx, key, expected, func(in api.TargetHandoffDomainInput, spec api.ProvisionSpec) bool {
		return (domain == "" || slices.Contains(in.Domains.Names(), domain)) && authorize != nil && authorize(in, spec)
	})
	if err != nil {
		return model.Resource{}, receipt, err
	}
	if receipt.State != "succeeded" || receipt.Reconcile || exact != nil && exact.ResourceVersion != receipt.Revision {
		return model.Resource{}, receipt, api.ErrActivationConflict
	}
	var siteID string
	if err := tx.QueryRowContext(ctx, `SELECT resource_id FROM saas_target_handoff_domain_preparations WHERE task_id=? AND effect_stage=3`, receipt.Task).Scan(&siteID); err != nil {
		return model.Resource{}, receipt, err
	}
	site, err := s.activationResource(ctx, tx, siteID)
	if err != nil || site.Revision != receipt.Revision || site.Status != "stopped" || !site.Config.Bool("disabled") ||
		site.Config.Bool("tls") || site.Config.String("saasManagedRevision") != "" || site.Config.String("configHash") == "" {
		return model.Resource{}, receipt, errors.Join(err, api.ErrActivationConflict)
	}
	if expected != nil {
		hold, err := readPreparationHold(ctx, tx, key, *expected)
		if err != nil || hold.Nginx != site.Config.String("instanceId") {
			return model.Resource{}, receipt, errors.Join(err, api.ErrActivationConflict)
		}
		if inst, err := s.saasProvisionInstance(ctx, tx, hold.Nginx, "nginx", hold.NginxRevision); err != nil || inst.Config.Int("port") != 80 {
			return model.Resource{}, receipt, errors.Join(err, api.ErrActivationConflict)
		}
	}
	return site, receipt, nil
}

func (s *Store) ReadSaaSTargetDomainCertificate(ctx context.Context, key api.ActivationKey, domain string,
	authorize api.DomainPreparationAuthorization) (api.TargetHandoffDomainCertificateReceipt, error) {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return api.TargetHandoffDomainCertificateReceipt{}, err
	}
	defer tx.Rollback()
	_, base, err := s.targetDomainCertificateSite(ctx, tx, key, domain, nil, authorize)
	if err != nil {
		return api.TargetHandoffDomainCertificateReceipt{}, err
	}
	out, err := readTargetDomainCertificate(ctx, tx, key, domain)
	if err == nil && (out.Version != base.Revision || out.Admission != base.DomainAdmission) {
		return api.TargetHandoffDomainCertificateReceipt{}, api.ErrActivationConflict
	}
	return out, err
}

func (s *Store) QueueSaaSTargetDomainCertificate(ctx context.Context, key api.ActivationKey, domain string, in api.TargetHandoffDomainCertificateSpec,
	grant api.ProvisionGrant, ip string, resume bool, authorize api.DomainPreparationAuthorization) (api.TargetHandoffDomainCertificateReceipt, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return api.TargetHandoffDomainCertificateReceipt{}, err
	}
	defer tx.Rollback()
	site, base, err := s.targetDomainCertificateSite(ctx, tx, key, domain, &in, authorize)
	if err != nil {
		return api.TargetHandoffDomainCertificateReceipt{}, err
	}
	out, err := readTargetDomainCertificate(ctx, tx, key, domain)
	if err == nil && (out.Version != base.Revision || out.Admission != base.DomainAdmission) {
		return api.TargetHandoffDomainCertificateReceipt{}, api.ErrActivationConflict
	}
	if err == nil && (!resume || out.State == "queued" || out.State == "running" || out.State == "certificate_staged") {
		return out, nil
	}
	if err != nil && (!errors.Is(err, api.ErrActivationMissing) || resume) {
		return out, err
	}
	param := model.Config{"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request, "domain": domain,
		"saasAdmission": in.TargetHandoffDomainAdmission, "saasCertificate": grant.Fingerprint, "saasCertificateExpiry": grant.Expires}
	op := model.Operation{Name: api.TargetHandoffDomainCertificateOperation, Resource: site, Params: param}
	action := "saas.handoff.target.domains.certificate:"
	if resume {
		var locked bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_resource_locks a JOIN task_resource_locks b ON a.resource_key=b.resource_key
 JOIN tasks t ON t.id=b.task_id WHERE a.task_id=? AND t.state IN ('queued','running'))`, out.Task).Scan(&locked); err != nil {
			return out, err
		}
		if locked {
			return out, api.ErrActivationBusy
		}
		err = activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state='queued',error='',payload=?,updated_at=?
 WHERE id=? AND operation=? AND state IN ('interrupted','failed','cancelled')`, s.encode(op), Now(), out.Task, op.Name))
		if err != nil {
			return out, err
		}
		out.State = "queued"
		action = "saas.handoff.target.domains.certificate.continue:"
	} else {
		task, err := s.enqueueTxWithDomainPreparation(tx, op, "", "", "", "", site.ID)
		if err != nil {
			return out, errors.Join(api.ErrActivationBusy, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO saas_target_handoff_domain_certificates
 (node_id,principal,request_id,domain,task_id,resource_version,admission_sha256) VALUES(?,?,?,?,?,?,?)`,
			key.Node, key.Principal, key.Request, domain, task.ID, base.Revision, base.DomainAdmission); err != nil {
			return out, err
		}
		out = api.TargetHandoffDomainCertificateReceipt{Node: key.Node, Site: key.Site, Request: key.Request, Domain: domain, Task: task.ID,
			Version: base.Revision, Admission: base.DomainAdmission, State: "queued"}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES(?,?,?,?)`, action+key.Principal, site.ID, ip, Now()); err != nil {
		return out, err
	}
	spec, ok := in.PreparationSpec(key)
	if !ok || authorize == nil || !authorize(in.TargetHandoffDomainInput, spec) {
		return out, api.ErrActivationDenied
	}
	return out, tx.Commit()
}

func (s *Store) ValidateSaaSTargetDomainCertificate(ctx context.Context, key api.ActivationKey, task, domain, siteID string,
	in api.TargetHandoffDomainCertificateSpec, authorize api.DomainPreparationAuthorization) (model.Resource, error) {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return model.Resource{}, err
	}
	defer tx.Rollback()
	site, base, err := s.targetDomainCertificateSite(ctx, tx, key, domain, &in, authorize)
	if err != nil {
		return site, err
	}
	out, err := readTargetDomainCertificate(ctx, tx, key, domain)
	if err != nil || out.Task != task || out.State != "running" || out.Version != base.Revision ||
		out.Admission != base.DomainAdmission || site.ID != siteID {
		return model.Resource{}, errors.Join(err, api.ErrActivationConflict)
	}
	return site, nil
}

func (s *Store) CompleteSaaSTargetDomainCertificate(ctx context.Context, key api.ActivationKey, site model.Resource,
	out api.TargetHandoffDomainCertificateReceipt, authorize func() bool) error {
	expires, err := time.Parse(time.RFC3339, out.Expires)
	if err != nil || !expires.After(time.Now()) || !out.Valid(key, out.Domain) || out.State != "certificate_staged" || authorize == nil || !authorize() {
		return api.ErrActivationConflict
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	err = activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_target_handoff_domain_certificates SET leaf_sha256=?,not_after=?
 WHERE task_id=? AND node_id=? AND principal=? AND request_id=? AND domain=? AND resource_version=? AND admission_sha256=?
  AND leaf_sha256='' AND not_after=''
  AND EXISTS(SELECT 1 FROM resources r WHERE r.id=? AND r.status='stopped' AND r.revision=resource_version)`,
		out.Leaf, out.Expires, out.Task, key.Node, key.Principal, key.Request, out.Domain, site.Revision, out.Admission, site.ID))
	if err != nil {
		return err
	}
	err = activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state='succeeded',error='',updated_at=? WHERE id=? AND resource_id=? AND operation=? AND state='running'`,
		Now(), out.Task, site.ID, api.TargetHandoffDomainCertificateOperation))
	if err != nil {
		return err
	}
	if !authorize() {
		return api.ErrActivationDenied
	}
	return tx.Commit()
}

// AssembleSaaSTargetDomainCertificates takes one database snapshot of every
// staged receipt. It is input for a later executor check, not an activation.
func (s *Store) AssembleSaaSTargetDomainCertificates(ctx context.Context, key api.ActivationKey,
	in api.TargetHandoffDomainCertificateSpec, authorize api.DomainPreparationAuthorization) (api.TargetHandoffDomainCertificateSet, error) {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return api.TargetHandoffDomainCertificateSet{}, err
	}
	defer tx.Rollback()
	if _, _, err := s.targetDomainCertificateSite(ctx, tx, key, in.Domains.Primary, &in, authorize); err != nil {
		return api.TargetHandoffDomainCertificateSet{}, err
	}
	return assembleTargetDomainCertificates(ctx, tx, key, in)
}

func assembleTargetDomainCertificates(ctx context.Context, tx *sql.Tx, key api.ActivationKey,
	in api.TargetHandoffDomainCertificateSpec) (api.TargetHandoffDomainCertificateSet, error) {
	names := in.Domains.Names()
	receipts := make([]api.TargetHandoffDomainCertificateReceipt, 0, len(names))
	for _, name := range names {
		out, err := readTargetDomainCertificate(ctx, tx, key, name)
		if err != nil {
			return api.TargetHandoffDomainCertificateSet{}, err
		}
		receipts = append(receipts, out)
	}
	return api.BindTargetHandoffDomainCertificateSet(key, in.TargetHandoffDomainAdmission, in.ResourceVersion, receipts, time.Now())
}
