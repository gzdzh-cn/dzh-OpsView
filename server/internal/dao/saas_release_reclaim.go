package dao

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
	"opsview/internal/security"
)

const saasReleaseReclaimOperation = "site.saas-release-reclaim"

func (s *Store) migrateV23() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`
CREATE TABLE IF NOT EXISTS saas_release_reclaims (
 node_id TEXT NOT NULL, principal TEXT NOT NULL, site_id TEXT NOT NULL, request_id TEXT NOT NULL,
 resource_id TEXT NOT NULL, task_id TEXT NOT NULL UNIQUE, resource_version INTEGER NOT NULL, active_revision TEXT NOT NULL,
 target_revision TEXT NOT NULL, manifest TEXT NOT NULL, baseline TEXT NOT NULL,
 started INTEGER NOT NULL DEFAULT 0, held INTEGER NOT NULL DEFAULT 1, reclaimed_at TEXT NOT NULL DEFAULT '',
 PRIMARY KEY(node_id,principal,request_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS saas_release_reclaim_hold ON saas_release_reclaims(resource_id) WHERE held=1;
CREATE UNIQUE INDEX IF NOT EXISTS saas_release_reclaimed_manifest ON saas_release_reclaims(resource_id,manifest) WHERE reclaimed_at<>'';
CREATE TABLE IF NOT EXISTS saas_release_reclaim_confirmations (
 token_hash TEXT PRIMARY KEY, node_id TEXT NOT NULL, principal TEXT NOT NULL, request_id TEXT NOT NULL,
 baseline TEXT NOT NULL, expires INTEGER NOT NULL, UNIQUE(node_id,principal,request_id)
);
CREATE INDEX IF NOT EXISTS saas_release_reclaim_expiry ON saas_release_reclaim_confirmations(expires);
PRAGMA user_version=23;`)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func fenceSaaSReleaseReclaim(ctx context.Context, q queryRower, id, ownTask string) error {
	var exists bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_release_reclaims WHERE resource_id=? AND held=1 AND task_id<>?)`, id, ownTask).Scan(&exists)
	if err == nil && exists {
		return api.ErrActivationBusy
	}
	return err
}

func (s *Store) ReleaseManifestReclaimed(ctx context.Context, id, manifest string) (bool, error) {
	return releasedManifestReclaimed(ctx, s.DB, id, manifest)
}

func releasedManifestReclaimed(ctx context.Context, q queryRower, id, manifest string) (bool, error) {
	var exists bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_release_reclaims WHERE resource_id=? AND manifest=? AND reclaimed_at<>'')`,
		id, manifest).Scan(&exists)
	return exists, err
}

type reclaimRow struct {
	api.ReleaseReclaimReceipt
	baseline      string
	started, held bool
}

func readReleaseReclaim(ctx context.Context, q queryRower, key api.ActivationKey, id string) (reclaimRow, error) {
	out := reclaimRow{ReleaseReclaimReceipt: api.ReleaseReclaimReceipt{Node: key.Node, Site: key.Site, Request: key.Request}}
	err := q.QueryRowContext(ctx, `SELECT c.task_id,c.resource_version,c.active_revision,c.target_revision,c.manifest,c.baseline,c.started,
 c.held,c.reclaimed_at,COALESCE(t.state,'interrupted') FROM saas_release_reclaims c
 LEFT JOIN tasks t ON t.id=c.task_id AND t.resource_id=c.resource_id AND t.operation=?
 WHERE c.node_id=? AND c.principal=? AND c.site_id=? AND c.request_id=? AND c.resource_id=?`,
		saasReleaseReclaimOperation, key.Node, key.Principal, key.Site, key.Request, id).
		Scan(&out.Task, &out.Version, &out.Active, &out.Target, &out.Manifest, &out.baseline, &out.started, &out.held, &out.ReclaimedAt, &out.State)
	if errors.Is(err, sql.ErrNoRows) {
		err = api.ErrActivationMissing
	}
	if err == nil {
		out.CanCancel = out.State == "queued" && !out.started && out.held
		out.CanContinue = out.State == "interrupted" && out.held
		if out.State == "succeeded" {
			if out.ReclaimedAt == "" || out.held {
				return out, api.ErrActivationConflict
			}
			out.State = "reclaimed"
		}
	}
	return out, err
}

func (s *Store) ReleaseReclaim(ctx context.Context, key api.ActivationKey, id string) (api.ReleaseReclaimReceipt, error) {
	r, err := readReleaseReclaim(ctx, s.DB, key, id)
	return r.ReleaseReclaimReceipt, err
}

func (s *Store) reclaimBaseline(ctx context.Context, q queryRower, key api.ActivationKey, id string, spec api.ReleaseRetireSpec, own string) (ReleaseRetireBaseline, error) {
	var out ReleaseRetireBaseline
	if err := fenceSaaSReleaseReclaim(ctx, q, id, own); err != nil {
		return out, err
	}
	// The same version may be used as an active rollback alias. Reclamation
	// requires all successful uses of this manifest to be retired, not just
	// the receipt used to select it.
	base, err := s.retirementBaselineMode(ctx, q, key, id, spec, true)
	if err != nil {
		return out, err
	}
	if base.ActiveManifest == base.Manifest {
		return out, api.ErrActivationConflict
	}
	var used bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_activations a
 JOIN tasks t ON t.id=a.task_id AND t.resource_id=a.resource_id AND (t.operation=? OR EXISTS(
 SELECT 1 FROM saas_target_handoff_domain_adoptions d WHERE d.runtime_task_id=a.task_id AND d.resource_id=a.resource_id))
 LEFT JOIN saas_release_retirements r ON r.target_task=a.task_id AND r.resource_id=a.resource_id
 WHERE a.resource_id=? AND a.manifest_sha256=? AND a.result_version>0 AND t.state='succeeded'
 AND (r.target_task IS NULL OR a.node_id<>? OR a.principal<>? OR a.site_id<>?))`,
		saasActivationOperation, id, base.Manifest, key.Node, key.Principal, key.Site).Scan(&used); err != nil {
		return out, err
	}
	if used {
		return out, api.ErrActivationConflict
	}
	if exists, err := releasedManifestReclaimed(ctx, q, id, base.Manifest); err != nil || exists {
		return out, errors.Join(api.ErrActivationConflict, err)
	}
	return base, nil
}

func (s *Store) ReleaseReclaimBaseline(ctx context.Context, key api.ActivationKey, id string, spec api.ReleaseRetireSpec) (ReleaseRetireBaseline, error) {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return ReleaseRetireBaseline{}, err
	}
	defer tx.Rollback()
	return s.reclaimBaseline(ctx, tx, key, id, spec, "")
}

func releaseReclaimOperation(base ReleaseRetireBaseline, key api.ActivationKey, spec api.ReleaseRetireSpec, grant api.ProvisionGrant) model.Operation {
	return model.Operation{Name: saasReleaseReclaimOperation, Resource: base.Resource, Params: model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request,
		"saasRetiredRevision": spec.Target, "saasRetiredManifest": base.Manifest, "saasActiveManifest": base.ActiveManifest,
		"saasCertificate": grant.Fingerprint, "saasCertificateExpiry": grant.Expires,
	}}
}

func ReleaseReclaimCheckOperation(base ReleaseRetireBaseline, key api.ActivationKey, spec api.ReleaseRetireSpec) model.Operation {
	op := releaseReclaimOperation(base, key, spec, api.ProvisionGrant{})
	op.Name += "-check"
	return op
}

func (s *Store) IssueReleaseReclaim(ctx context.Context, key api.ActivationKey, id string, spec api.ReleaseRetireSpec, observed ReleaseRetireBaseline, auth func() bool) (api.ReleaseRetirePreview, error) {
	var out api.ReleaseRetirePreview
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	if auth == nil || !auth() {
		return out, api.ErrActivationDenied
	}
	b, err := s.reclaimBaseline(ctx, tx, key, id, spec, "")
	if err != nil {
		return out, err
	}
	if b.fingerprint != observed.fingerprint {
		return out, api.ErrActivationConflict
	}
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_release_reclaims WHERE node_id=? AND principal=? AND request_id=?)`,
		key.Node, key.Principal, key.Request).Scan(&exists); err != nil || exists {
		return out, errors.Join(api.ErrActivationConflict, err)
	}
	now := time.Now().UTC()
	token, expiry := security.ID(), now.Add(3*time.Minute)
	if _, err := tx.ExecContext(ctx, `DELETE FROM saas_release_reclaim_confirmations WHERE expires<=? OR (node_id=? AND principal=? AND request_id=?)`,
		now.Unix(), key.Node, key.Principal, key.Request); err != nil {
		return out, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO saas_release_reclaim_confirmations VALUES(?,?,?,?,?,?)`,
		security.Hash(token), key.Node, key.Principal, key.Request, b.fingerprint, expiry.Unix()); err != nil {
		return out, err
	}
	if !auth() {
		return out, api.ErrActivationDenied
	}
	out = api.ReleaseRetirePreview{Node: key.Node, Site: key.Site, Request: key.Request, ReleaseRetireSpec: spec,
		Manifest: b.Manifest, Confirmation: token, Expires: expiry.Format(time.RFC3339)}
	return out, tx.Commit()
}

func (s *Store) SubmitReleaseReclaim(ctx context.Context, key api.ActivationKey, id string, spec api.ReleaseRetireSpec, token, ip string, grant api.ProvisionGrant, auth func() bool) (api.ReleaseReclaimReceipt, error) {
	var out api.ReleaseReclaimReceipt
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	if auth == nil || !auth() {
		return out, api.ErrActivationDenied
	}
	previous, err := readReleaseReclaim(ctx, tx, key, id)
	if err == nil {
		if previous.ReleaseRetireSpec != spec {
			return out, api.ErrActivationConflict
		}
		return previous.ReleaseReclaimReceipt, nil
	}
	if !errors.Is(err, api.ErrActivationMissing) {
		return out, err
	}
	b, err := s.reclaimBaseline(ctx, tx, key, id, spec, "")
	if err != nil {
		return out, err
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `DELETE FROM saas_release_reclaim_confirmations
 WHERE token_hash=? AND node_id=? AND principal=? AND request_id=? AND baseline=? AND expires>?`,
		security.Hash(token), key.Node, key.Principal, key.Request, b.fingerprint, time.Now().Unix())); err != nil {
		return out, err
	}
	task, err := s.enqueueTx(tx, releaseReclaimOperation(b, key, spec, grant))
	if err != nil {
		return out, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO saas_release_reclaims(node_id,principal,site_id,request_id,resource_id,task_id,
 resource_version,active_revision,target_revision,manifest,baseline) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		key.Node, key.Principal, key.Site, key.Request, id, task.ID, spec.Version, spec.Active, spec.Target, b.Manifest, b.fingerprint); err != nil {
		return out, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES('saas.release.reclaim.submit',?,?,?)`, id, ip, Now()); err != nil {
		return out, err
	}
	if !auth() {
		return out, api.ErrActivationDenied
	}
	out = api.ReleaseReclaimReceipt{Node: key.Node, Site: key.Site, Request: key.Request, ReleaseRetireSpec: spec,
		Task: task.ID, State: "queued", Manifest: b.Manifest, CanCancel: true}
	return out, tx.Commit()
}

func (s *Store) CancelReleaseReclaim(ctx context.Context, key api.ActivationKey, id, ip string, auth func() bool) (api.ReleaseReclaimReceipt, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return api.ReleaseReclaimReceipt{}, err
	}
	defer tx.Rollback()
	row, err := readReleaseReclaim(ctx, tx, key, id)
	if err != nil {
		return row.ReleaseReclaimReceipt, err
	}
	if auth == nil || !auth() {
		return row.ReleaseReclaimReceipt, api.ErrActivationDenied
	}
	if row.State == "cancelled" && !row.held {
		return row.ReleaseReclaimReceipt, nil
	}
	if !row.CanCancel {
		return row.ReleaseReclaimReceipt, api.ErrActivationConflict
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_release_reclaims SET held=0 WHERE task_id=? AND held=1 AND started=0`, row.Task)); err != nil {
		return row.ReleaseReclaimReceipt, err
	}
	if err := s.cancelQueuedSaaSTask(ctx, tx, row.Task, id, saasReleaseReclaimOperation, "saas.release.reclaim.cancel", row.State, row.started, ip, auth); err != nil {
		return row.ReleaseReclaimReceipt, err
	}
	row.State, row.CanCancel = "cancelled", false
	return row.ReleaseReclaimReceipt, nil
}

func (s *Store) ContinueReleaseReclaim(ctx context.Context, key api.ActivationKey, id, ip string, grant api.ProvisionGrant, auth func() bool) (api.ReleaseReclaimReceipt, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return api.ReleaseReclaimReceipt{}, err
	}
	defer tx.Rollback()
	r, err := readReleaseReclaim(ctx, tx, key, id)
	if err != nil {
		return r.ReleaseReclaimReceipt, err
	}
	if auth == nil || !auth() {
		return r.ReleaseReclaimReceipt, api.ErrActivationDenied
	}
	if !r.CanContinue {
		return r.ReleaseReclaimReceipt, api.ErrActivationConflict
	}
	base, err := s.reclaimBaseline(ctx, tx, key, id, r.ReleaseRetireSpec, r.Task)
	if err != nil || base.fingerprint != r.baseline {
		return r.ReleaseReclaimReceipt, errors.Join(api.ErrActivationConflict, err)
	}
	op := releaseReclaimOperation(base, key, r.ReleaseRetireSpec, grant)
	for _, k := range s.taskKeys(tx, op) {
		var used bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_resource_locks l JOIN tasks t ON t.id=l.task_id
  WHERE l.resource_key=? AND t.state IN ('queued','running') AND t.id<>?)`, k, r.Task).Scan(&used); err != nil || used {
			return r.ReleaseReclaimReceipt, errors.Join(api.ErrActivationBusy, err)
		}
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state='queued',error='',payload=?,updated_at=? WHERE id=? AND state='interrupted'`,
		s.encode(op), Now(), r.Task)); err != nil {
		return r.ReleaseReclaimReceipt, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES('saas.release.reclaim.continue',?,?,?)`, id, ip, Now()); err != nil {
		return r.ReleaseReclaimReceipt, err
	}
	if !auth() {
		return r.ReleaseReclaimReceipt, api.ErrActivationDenied
	}
	r.State, r.CanContinue = "queued", false
	r.CanCancel = !r.started
	return r.ReleaseReclaimReceipt, tx.Commit()
}

func (s *Store) validateReleaseReclaim(ctx context.Context, q queryRower, key api.ActivationKey, task model.Task, op model.Operation) (reclaimRow, error) {
	r, err := readReleaseReclaim(ctx, q, key, op.Resource.ID)
	if err != nil {
		return r, err
	}
	if r.State != "running" || !r.started || !r.held || r.Task != task.ID || task.ResourceID != op.Resource.ID ||
		task.Operation != saasReleaseReclaimOperation || op.Name != saasReleaseReclaimOperation {
		return r, api.ErrActivationConflict
	}
	b, err := s.reclaimBaseline(ctx, q, key, op.Resource.ID, r.ReleaseRetireSpec, r.Task)
	if err != nil {
		return r, err
	}
	p := op.Params
	if b.fingerprint != r.baseline || b.Manifest != p.String("saasRetiredManifest") || b.ActiveManifest != p.String("saasActiveManifest") ||
		b.Resource.ID != op.Resource.ID || b.Resource.Revision != op.Resource.Revision ||
		b.Resource.Config.String("configHash") != op.Resource.Config.String("configHash") ||
		b.Resource.Config.String("saasManagedRevision") != op.Resource.Config.String("saasManagedRevision") ||
		b.Resource.Config.String("domains") != op.Resource.Config.String("domains") || r.Target != p.String("saasRetiredRevision") {
		return r, api.ErrActivationConflict
	}
	return r, nil
}

func (s *Store) ValidateReleaseReclaim(ctx context.Context, key api.ActivationKey, t model.Task, op model.Operation) error {
	_, err := s.validateReleaseReclaim(ctx, s.DB, key, t, op)
	return err
}

func (s *Store) CompleteReleaseReclaim(ctx context.Context, key api.ActivationKey, task model.Task, op model.Operation, auth func() bool) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if auth == nil || !auth() {
		return api.ErrActivationDenied
	}
	_, err = s.validateReleaseReclaim(ctx, tx, key, task, op)
	if err != nil {
		return err
	}
	at := Now()
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_release_reclaims SET reclaimed_at=?,held=0 WHERE task_id=? AND started=1 AND held=1`, at, task.ID)); err != nil {
		return err
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state='succeeded',error='',updated_at=? WHERE id=? AND state='running'`, at, task.ID)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES('saas.release.reclaim.complete',?,'local-task',?)`, op.Resource.ID, at); err != nil {
		return err
	}
	if !auth() {
		return api.ErrActivationDenied
	}
	return tx.Commit()
}
