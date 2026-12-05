package dao

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

const saasSitePolicyOperation = "site.saas-policy-apply"

func (s *Store) migrateV10() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`
CREATE TABLE IF NOT EXISTS saas_site_policy_requests (
 node_id TEXT NOT NULL, principal TEXT NOT NULL, site_id TEXT NOT NULL, request_id TEXT NOT NULL,
 resource_id TEXT NOT NULL, task_id TEXT NOT NULL UNIQUE, resource_version INTEGER NOT NULL, policy_version INTEGER NOT NULL,
 installed_revision TEXT NOT NULL, mode TEXT NOT NULL, result_version INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(node_id,principal,request_id)
);
CREATE INDEX IF NOT EXISTS saas_site_policy_resource ON saas_site_policy_requests(resource_id);
PRAGMA user_version=10;`); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) sitePolicyReceipt(ctx context.Context, q queryRower, key saasintegration.ActivationKey, resource string) (saasintegration.SitePolicyReceipt, error) {
	out := saasintegration.SitePolicyReceipt{Node: key.Node, Site: key.Site, ID: key.Request}
	var editName, editPayload string
	err := q.QueryRowContext(ctx, `SELECT p.task_id, COALESCE(t.state,'interrupted'), p.resource_version,
 p.policy_version, p.installed_revision, p.mode, p.result_version, p.edit_name, p.edit_payload
 FROM saas_site_policy_requests p LEFT JOIN tasks t ON t.id=p.task_id AND t.resource_id=p.resource_id AND t.operation=?
 WHERE p.node_id=? AND p.principal=? AND p.site_id=? AND p.request_id=? AND p.resource_id=?`,
		saasSitePolicyOperation, key.Node, key.Principal, key.Site, key.Request, resource).Scan(&out.Task, &out.State, &out.ResourceVersion,
		&out.PolicyVersion, &out.Installed, &out.Mode, &out.ResultVersion, &editName, &editPayload)
	if errors.Is(err, sql.ErrNoRows) {
		return out, saasintegration.ErrActivationMissing
	}
	if err == nil && (editName != "" || editPayload != "") {
		if s.decode(editPayload, &out.Settings) != nil || out.Settings.Name != editName || !out.ValidEdit() {
			return out, saasintegration.ErrActivationConflict
		}
	}
	if err == nil && out.State == "succeeded" {
		out.State = "recorded"
		if out.ResultVersion != out.PolicyVersion+1 {
			out.State = "reconcile"
		}
	}
	return out, err
}

func (s *Store) SitePolicyReceipt(ctx context.Context, key saasintegration.ActivationKey, resource string) (saasintegration.SitePolicyReceipt, error) {
	return s.sitePolicyReceipt(ctx, s.DB, key, resource)
}

func sitePolicyPending(ctx context.Context, q queryRower, resource string) (bool, error) {
	var yes bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_site_policy_requests p LEFT JOIN tasks t ON t.id=p.task_id
 WHERE p.resource_id=? AND p.result_version=0 AND (t.id IS NULL OR t.state NOT IN ('failed')))`, resource).Scan(&yes)
	return yes, err
}

func (s *Store) SitePolicyPending(ctx context.Context, resource string) (bool, error) {
	return sitePolicyPending(ctx, s.DB, resource)
}

// SitePolicyVersion is independent of the immutable publication revision.
func SitePolicyVersion(site model.Resource) int {
	if revision := site.Config.Int("saasPolicyVersion"); revision > 0 {
		return revision
	}
	return 1
}

func SitePolicyMode(site model.Resource) string {
	if mode := site.Config.String("saasPolicyMode"); mode != "" {
		return mode
	}
	return "enabled"
}

func SiteInitialPolicyVersion(site model.Resource) int {
	if v := site.Config.Int("saasPreparedEditVersion"); v > 1 {
		return v
	}
	return 1
}

func (s *Store) sitePolicyTarget(ctx context.Context, q queryRower, key saasintegration.ActivationKey, resource string, spec saasintegration.SitePolicySpec) (model.Resource, error) {
	if pending, err := certificateRenewalPending(ctx, q, resource); err != nil {
		return model.Resource{}, err
	} else if pending {
		return model.Resource{}, saasintegration.ErrActivationBusy
	}
	site, err := s.activationResource(ctx, q, resource)
	if err != nil {
		return site, errors.Join(saasintegration.ErrActivationConflict, err)
	}
	if spec.Edit() {
		if err := siteEditNameAvailable(ctx, q, spec.Settings.Name, resource); err != nil {
			return site, err
		}
		if spec.Installed == "" {
			if !samePreparedTLSBaseline(site, site, spec.ResourceVersion, site.Config.String("domains")) ||
				site.Config.Bool("expirySuspended") || site.Config.String("saasManagedRevision") != "" ||
				site.Config.String("saasPolicyDigest") != "" || SitePolicyVersion(site) != spec.PolicyVersion {
				return site, saasintegration.ErrActivationConflict
			}
			var pending bool
			if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_certificates c LEFT JOIN tasks t ON t.id=c.task_id
 WHERE c.resource_id=? AND c.installed_revision='' AND c.result_version=0 AND
 (t.id IS NULL OR t.state IN ('queued','running','interrupted') OR t.state='cancelled' AND c.started=1))`, resource).Scan(&pending); err != nil {
				return site, err
			}
			if pending {
				return site, saasintegration.ErrActivationBusy
			}
			return site, editPreparedOwner(ctx, q, key, resource, spec.ResourceVersion, site.Config.String("domains"))
		}
		if SitePolicyMode(site) != spec.Mode {
			return site, saasintegration.ErrActivationConflict
		}
	}
	if site.Revision != spec.ResourceVersion || site.Status != "ready" || !site.Config.Bool("tls") || site.Config.Bool("disabled") ||
		site.Config.String("saasManagedRevision") != spec.Installed || SitePolicyVersion(site) != spec.PolicyVersion ||
		!activationDigest.MatchString(site.Config.String("configHash")) ||
		(spec.PolicyVersion != SiteInitialPolicyVersion(site) || site.Config.String("saasPolicyDigest") != "") && !activationDigest.MatchString(site.Config.String("saasPolicyDigest")) {
		return site, saasintegration.ErrActivationConflict
	}
	active := key
	active.Request = spec.Installed
	seen, bound, _, err := readActivation(ctx, q, active)
	if err != nil || bound != resource || seen.State != "recorded" || seen.ResourceVersion != spec.ResourceVersion ||
		!activationDigest.MatchString(seen.Manifest) {
		return site, saasintegration.ErrActivationConflict
	}
	return site, nil
}

func (s *Store) SubmitSitePolicy(ctx context.Context, key saasintegration.ActivationKey, resource string, spec saasintegration.SitePolicySpec, grant saasintegration.ProvisionGrant, ip string, authorize func() bool) (saasintegration.SitePolicyReceipt, error) {
	var empty saasintegration.SitePolicyReceipt
	if !key.Valid() || !spec.ValidTask() || authorize == nil || !authorize() {
		return empty, saasintegration.ErrActivationDenied
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	original, err := s.sitePolicyReceipt(ctx, tx, key, resource)
	if err == nil {
		if original.SitePolicySpec != spec {
			return empty, saasintegration.ErrActivationConflict
		}
		return original, nil
	}
	if !errors.Is(err, saasintegration.ErrActivationMissing) {
		return empty, err
	}
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_site_policy_requests WHERE node_id=? AND principal=? AND request_id=?)`,
		key.Node, key.Principal, key.Request).Scan(&exists); err != nil {
		return empty, err
	}
	if exists {
		return empty, saasintegration.ErrActivationConflict
	}
	if err := fenceSaaSDatabaseRecycle(ctx, tx, resource); err != nil {
		return empty, err
	}
	site, err := s.sitePolicyTarget(ctx, tx, key, resource, spec)
	if err != nil {
		return empty, err
	}
	if spec.PolicyVersion >= 1_999_999_999 {
		return empty, saasintegration.ErrActivationConflict
	}
	if !spec.Edit() && spec.Mode != "disabled" {
		if expiry := site.Config.String("expiresAt"); expiry != "" {
			deadline, err := time.Parse(time.RFC3339, expiry)
			if err != nil || !deadline.After(time.Now()) {
				return empty, saasintegration.ErrActivationConflict
			}
		}
	}
	if pending, err := sitePolicyPending(ctx, tx, resource); err != nil {
		return empty, err
	} else if pending {
		return empty, saasintegration.ErrActivationBusy
	}
	if pending, err := activationPending(ctx, tx, resource); err != nil {
		return empty, err
	} else if pending {
		return empty, saasintegration.ErrActivationBusy
	}

	op := model.Operation{Name: saasSitePolicyOperation, Resource: site, Params: model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request,
		"installedRevision": spec.Installed, "basePolicyVersion": spec.PolicyVersion, "policyMode": spec.Mode,
		"saasCertificate": grant.Fingerprint, "saasCertificateExpiry": grant.Expires,
	}}
	editPayload := ""
	action := "saas.site-policy.submit"
	if spec.Edit() {
		editPayload = s.encode(spec.Settings)
		action = "saas.site-edit.submit"
		op.Params["editName"] = spec.Settings.Name
		op.Params["editNote"] = spec.Settings.Note
		op.Params["editExpiresAt"] = spec.Settings.ExpiresAt
	}
	task, err := s.enqueueTx(tx, op)
	if err != nil {
		return empty, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO saas_site_policy_requests
 (node_id,principal,site_id,request_id,resource_id,task_id,resource_version,policy_version,installed_revision,mode,edit_name,edit_payload)
 VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, key.Node, key.Principal, key.Site, key.Request, resource, task.ID, spec.ResourceVersion, spec.PolicyVersion, spec.Installed, spec.Mode,
		spec.Settings.Name, editPayload); err != nil {
		return empty, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES(?,?,?,?)`, action, resource, ip, Now()); err != nil {
		return empty, err
	}
	if !authorize() {
		return empty, saasintegration.ErrActivationDenied
	}
	return saasintegration.SitePolicyReceipt{Node: key.Node, Site: key.Site, ID: key.Request, Task: task.ID, State: "queued", SitePolicySpec: spec}, tx.Commit()
}

func (s *Store) ContinueSitePolicy(ctx context.Context, key saasintegration.ActivationKey, resource string, edit bool, grant saasintegration.ProvisionGrant, ip string, authorize func() bool) (saasintegration.SitePolicyReceipt, error) {
	var empty saasintegration.SitePolicyReceipt
	if !key.Valid() || authorize == nil || !authorize() {
		return empty, saasintegration.ErrActivationDenied
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	receipt, err := s.sitePolicyReceipt(ctx, tx, key, resource)
	if err != nil {
		return empty, err
	}
	if receipt.Edit() != edit {
		return empty, saasintegration.ErrActivationMissing
	}
	if receipt.State != "interrupted" || receipt.ResultVersion != 0 {
		return empty, saasintegration.ErrActivationConflict
	}
	if err := fenceSaaSDatabaseRecycle(ctx, tx, resource); err != nil {
		return empty, err
	}
	if _, err := s.sitePolicyTarget(ctx, tx, key, resource, receipt.SitePolicySpec); err != nil {
		return empty, err
	}
	var payload string
	if err := tx.QueryRowContext(ctx, `SELECT payload FROM tasks WHERE id=? AND resource_id=? AND operation=?`, receipt.Task, resource, saasSitePolicyOperation).Scan(&payload); err != nil {
		return empty, err
	}
	var op model.Operation
	if err := s.decode(payload, &op); err != nil || !validSitePolicyTask(op, key, resource, receipt.SitePolicySpec) {
		return empty, saasintegration.ErrActivationConflict
	}
	for _, lock := range s.taskKeys(tx, op) {
		var occupied bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_resource_locks l JOIN tasks t ON t.id=l.task_id
 WHERE l.resource_key=? AND t.state IN ('queued','running') AND t.id<>?)`, lock, receipt.Task).Scan(&occupied); err != nil {
			return empty, err
		}
		if occupied {
			return empty, saasintegration.ErrActivationBusy
		}
	}
	op.Params["saasCertificate"] = grant.Fingerprint
	op.Params["saasCertificateExpiry"] = grant.Expires
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state='queued',error='',payload=?,updated_at=? WHERE id=? AND state='interrupted'`,
		s.encode(op), Now(), receipt.Task)); err != nil {
		return empty, err
	}
	action := "saas.site-policy.continue"
	if edit {
		action = "saas.site-edit.continue"
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES(?,?,?,?)`, action, resource, ip, Now()); err != nil {
		return empty, err
	}
	if !authorize() {
		return empty, saasintegration.ErrActivationDenied
	}
	receipt.State = "queued"
	return receipt, tx.Commit()
}

func validSitePolicyTask(op model.Operation, key saasintegration.ActivationKey, resource string, spec saasintegration.SitePolicySpec) bool {
	p := op.Params
	return spec.ValidTask() && op.Name == saasSitePolicyOperation && op.Resource.ID == resource && op.Resource.Revision == spec.ResourceVersion &&
		p.String("saasNode") == key.Node && p.String("saasPrincipal") == key.Principal && p.String("saasSite") == key.Site && p.String("saasRequest") == key.Request &&
		p.Int("basePolicyVersion") == spec.PolicyVersion && p.String("installedRevision") == spec.Installed && p.String("policyMode") == spec.Mode &&
		spec.Settings == (saasintegration.SiteEditFields{Name: p.String("editName"), Note: p.String("editNote"), ExpiresAt: p.String("editExpiresAt")})
}

func sameSitePolicyTaskBase(current, original model.Resource) bool {
	return current.Name == original.Name && current.Config.String("note") == original.Config.String("note") &&
		current.Config.String("expiresAt") == original.Config.String("expiresAt") &&
		current.Config.String("configHash") == original.Config.String("configHash") &&
		current.Config.String("saasPolicyDigest") == original.Config.String("saasPolicyDigest") &&
		SitePolicyMode(current) == SitePolicyMode(original)
}

func (s *Store) ValidateSitePolicy(ctx context.Context, key saasintegration.ActivationKey, task model.Task, op model.Operation) error {
	receipt, err := s.sitePolicyReceipt(ctx, s.DB, key, op.Resource.ID)
	if err != nil || receipt.State != "running" || receipt.Task != task.ID || task.Operation != saasSitePolicyOperation || task.ResourceID != op.Resource.ID ||
		!validSitePolicyTask(op, key, op.Resource.ID, receipt.SitePolicySpec) {
		return saasintegration.ErrActivationConflict
	}
	site, err := s.sitePolicyTarget(ctx, s.DB, key, op.Resource.ID, receipt.SitePolicySpec)
	if err != nil || !sameSitePolicyTaskBase(site, op.Resource) {
		return saasintegration.ErrActivationConflict
	}
	return nil
}

func (s *Store) CompleteSitePolicy(ctx context.Context, key saasintegration.ActivationKey, task model.Task, op model.Operation, version int, digest string, authorize func() bool) error {
	if !key.Valid() || !activationDigest.MatchString(digest) || authorize == nil || !authorize() {
		return saasintegration.ErrActivationDenied
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	receipt, err := s.sitePolicyReceipt(ctx, tx, key, op.Resource.ID)
	if err != nil || receipt.State != "running" || receipt.Task != task.ID || !validSitePolicyTask(op, key, op.Resource.ID, receipt.SitePolicySpec) ||
		version != receipt.PolicyVersion+1 {
		return saasintegration.ErrActivationConflict
	}
	resource, err := s.sitePolicyTarget(ctx, tx, key, op.Resource.ID, receipt.SitePolicySpec)
	if err != nil || !sameSitePolicyTaskBase(resource, op.Resource) {
		return saasintegration.ErrActivationConflict
	}
	resource.Config["saasPolicyVersion"] = version
	if receipt.Installed != "" {
		resource.Config["saasPolicyMode"] = receipt.Mode
		resource.Config["saasPolicyDigest"] = digest
	} else {
		resource.Config["saasPreparedEditVersion"] = version
	}
	action := "saas.site-policy.applied"
	if receipt.Edit() {
		resource.Name = receipt.Settings.Name
		resource.Config["note"] = receipt.Settings.Note
		resource.Config["expiresAt"] = receipt.Settings.ExpiresAt
		action = "saas.site-edit.applied"
	}
	now := Now()
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE resources SET name=?,config=?,updated_at=? WHERE id=? AND revision=?`,
		resource.Name, s.encode(resource.Config), now, resource.ID, resource.Revision)); err != nil {
		return err
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state='succeeded',error='',updated_at=? WHERE id=? AND resource_id=? AND operation=? AND state='running'`,
		now, task.ID, resource.ID, saasSitePolicyOperation)); err != nil {
		return err
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_site_policy_requests SET result_version=? WHERE task_id=? AND result_version=0`,
		version, task.ID)); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES(?,?,'local-task',?)`, action, resource.ID, now); err != nil {
		return err
	}
	if !authorize() {
		return saasintegration.ErrActivationDenied
	}
	return tx.Commit()
}
