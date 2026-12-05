package dao

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
	"opsview/internal/security"
)

func (s *Store) migrateV22() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`
CREATE TABLE IF NOT EXISTS saas_release_retirements (
 node_id TEXT NOT NULL, principal TEXT NOT NULL, site_id TEXT NOT NULL, request_id TEXT NOT NULL,
 resource_id TEXT NOT NULL, target_task TEXT NOT NULL UNIQUE, active_revision TEXT NOT NULL,
 target_revision TEXT NOT NULL, resource_version INTEGER NOT NULL, manifest TEXT NOT NULL,
 retired_at TEXT NOT NULL, PRIMARY KEY(node_id,principal,request_id)
);
CREATE TABLE IF NOT EXISTS saas_release_retirement_confirmations (
 token_hash TEXT PRIMARY KEY, node_id TEXT NOT NULL, principal TEXT NOT NULL, request_id TEXT NOT NULL,
 baseline TEXT NOT NULL, expires INTEGER NOT NULL, UNIQUE(node_id,principal,request_id)
);
CREATE INDEX IF NOT EXISTS saas_release_retirement_expiry ON saas_release_retirement_confirmations(expires);
PRAGMA user_version=22;`)
	if err != nil {
		return err
	}
	return tx.Commit()
}

type ReleaseRetireBaseline struct {
	Resource       model.Resource
	Manifest       string
	ActiveManifest string
	targetTask     string
	fingerprint    string
}

func (s *Store) retirementBaseline(ctx context.Context, q queryRower, key api.ActivationKey, id string, spec api.ReleaseRetireSpec) (ReleaseRetireBaseline, error) {
	if err := fenceSaaSReleaseReclaim(ctx, q, id, ""); err != nil {
		return ReleaseRetireBaseline{}, err
	}
	return s.retirementBaselineMode(ctx, q, key, id, spec, false)
}

func (s *Store) retirementBaselineMode(ctx context.Context, q queryRower, key api.ActivationKey, id string, spec api.ReleaseRetireSpec, requireRetired bool) (ReleaseRetireBaseline, error) {
	var out ReleaseRetireBaseline
	if err := fenceSaaSSiteDetached(ctx, q, id); err != nil {
		return out, err
	}
	if err := fenceSaaSSiteEdit(ctx, q, id, ""); err != nil {
		return out, err
	}
	if !spec.Valid(key) {
		return out, api.ErrActivationConflict
	}
	if err := fenceSaaSSiteLifecycle(ctx, q, id); err != nil {
		return out, err
	}
	for _, pending := range []func(context.Context, queryRower, string) (bool, error){activationPending, certificateRenewalPending, sitePolicyPending} {
		busy, err := pending(ctx, q, id)
		if err != nil {
			return out, err
		}
		if busy {
			return out, api.ErrActivationBusy
		}
	}
	ref, err := s.activationResource(ctx, q, id)
	if err != nil {
		return out, err
	}
	if ref.Revision != spec.Version || ref.Status != "ready" || ref.Config.Bool("disabled") || !activationSiteAvailable(ref) ||
		ref.Config.String("saasManagedRevision") != spec.Active || !activationDigest.MatchString(ref.Config.String("configHash")) {
		return out, api.ErrActivationConflict
	}
	activeKey := key
	activeKey.Request = spec.Active
	active, activeResource, _, err := readActivation(ctx, q, activeKey)
	if err != nil {
		return out, err
	}
	oldKey := key
	oldKey.Request = spec.Target
	old, oldResource, _, err := readActivation(ctx, q, oldKey)
	if err != nil {
		return out, err
	}
	if activeResource != id || oldResource != id || active.State != "recorded" || old.State != "recorded" ||
		active.ResourceVersion != ref.Revision || old.ResourceVersion >= active.ResourceVersion ||
		!activationDigest.MatchString(active.Manifest) || !activationDigest.MatchString(old.Manifest) {
		return out, api.ErrActivationConflict
	}
	retired, err := saasVersionRetired(ctx, q, old.Task)
	if err != nil {
		return out, err
	}
	if retired != requireRetired {
		return out, api.ErrActivationConflict
	}
	body, err := json.Marshal([]any{key, id, spec, active.Task, active.Manifest, old.Task, old.Manifest, ref.Config.String("configHash")})
	if err != nil {
		return out, err
	}
	return ReleaseRetireBaseline{Resource: ref, Manifest: old.Manifest, ActiveManifest: active.Manifest,
		targetTask: old.Task, fingerprint: security.Hash(string(body))}, nil
}

func (s *Store) ReleaseRetirementBaseline(ctx context.Context, key api.ActivationKey, id string, spec api.ReleaseRetireSpec) (ReleaseRetireBaseline, error) {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return ReleaseRetireBaseline{}, err
	}
	defer tx.Rollback()
	return s.retirementBaseline(ctx, tx, key, id, spec)
}

func readReleaseRetirement(ctx context.Context, q queryRower, key api.ActivationKey, id string) (api.ReleaseRetireReceipt, error) {
	out := api.ReleaseRetireReceipt{Node: key.Node, Site: key.Site, Request: key.Request}
	err := q.QueryRowContext(ctx, `SELECT active_revision,target_revision,resource_version,manifest,retired_at
 FROM saas_release_retirements WHERE node_id=? AND principal=? AND site_id=? AND request_id=? AND resource_id=?`,
		key.Node, key.Principal, key.Site, key.Request, id).Scan(&out.Active, &out.Target, &out.Version, &out.Manifest, &out.RetiredAt)
	if errors.Is(err, sql.ErrNoRows) {
		err = api.ErrActivationMissing
	}
	return out, err
}

func (s *Store) ReleaseRetirement(ctx context.Context, key api.ActivationKey, id string) (api.ReleaseRetireReceipt, error) {
	return readReleaseRetirement(ctx, s.DB, key, id)
}

func (s *Store) IssueReleaseRetirement(ctx context.Context, key api.ActivationKey, id string, spec api.ReleaseRetireSpec, observed ReleaseRetireBaseline, auth func() bool) (api.ReleaseRetirePreview, error) {
	var out api.ReleaseRetirePreview
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	if auth == nil || !auth() {
		return out, api.ErrActivationDenied
	}
	base, err := s.retirementBaseline(ctx, tx, key, id, spec)
	if err != nil {
		return out, err
	}
	if base.fingerprint != observed.fingerprint {
		return out, api.ErrActivationConflict
	}
	if _, err := readReleaseRetirement(ctx, tx, key, id); !errors.Is(err, api.ErrActivationMissing) {
		if err == nil {
			err = api.ErrActivationConflict
		}
		return out, err
	}
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_release_retirements WHERE node_id=? AND principal=? AND request_id=?)`,
		key.Node, key.Principal, key.Request).Scan(&exists); err != nil {
		return out, err
	}
	if exists {
		return out, api.ErrActivationConflict
	}
	now := time.Now().UTC()
	token, expiry := security.ID(), now.Add(3*time.Minute)
	if _, err := tx.ExecContext(ctx, `DELETE FROM saas_release_retirement_confirmations WHERE expires<=? OR (node_id=? AND principal=? AND request_id=?)`,
		now.Unix(), key.Node, key.Principal, key.Request); err != nil {
		return out, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO saas_release_retirement_confirmations VALUES(?,?,?,?,?,?)`,
		security.Hash(token), key.Node, key.Principal, key.Request, base.fingerprint, expiry.Unix()); err != nil {
		return out, err
	}
	if !auth() {
		return out, api.ErrActivationDenied
	}
	out = api.ReleaseRetirePreview{Node: key.Node, Site: key.Site, Request: key.Request, ReleaseRetireSpec: spec,
		Manifest: base.Manifest, Confirmation: token, Expires: expiry.Format(time.RFC3339)}
	return out, tx.Commit()
}

func (s *Store) CommitReleaseRetirement(ctx context.Context, key api.ActivationKey, id string, spec api.ReleaseRetireSpec, confirmation, ip string, observed ReleaseRetireBaseline, auth func() bool) (api.ReleaseRetireReceipt, error) {
	var out api.ReleaseRetireReceipt
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	if auth == nil || !auth() {
		return out, api.ErrActivationDenied
	}
	old, err := readReleaseRetirement(ctx, tx, key, id)
	if err == nil {
		if old.ReleaseRetireSpec != spec {
			return out, api.ErrActivationConflict
		}
		return old, nil
	}
	if !errors.Is(err, api.ErrActivationMissing) {
		return out, err
	}
	base, err := s.retirementBaseline(ctx, tx, key, id, spec)
	if err != nil {
		return out, err
	}
	if base.fingerprint != observed.fingerprint {
		return out, api.ErrActivationConflict
	}
	now := time.Now().UTC()
	res, err := tx.ExecContext(ctx, `DELETE FROM saas_release_retirement_confirmations
 WHERE token_hash=? AND node_id=? AND principal=? AND request_id=? AND baseline=? AND expires>?`,
		security.Hash(confirmation), key.Node, key.Principal, key.Request, base.fingerprint, now.Unix())
	if err != nil {
		return out, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return out, errors.Join(api.ErrActivationConflict, err)
	}
	retired := now.Format(time.RFC3339)
	if _, err := tx.ExecContext(ctx, `INSERT INTO saas_release_retirements VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		key.Node, key.Principal, key.Site, key.Request, id, base.targetTask, spec.Active, spec.Target, spec.Version, base.Manifest, retired); err != nil {
		return out, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES('saas.release.retire',?,?,?)`, id, ip, retired); err != nil {
		return out, err
	}
	if !auth() {
		return out, api.ErrActivationDenied
	}
	out = api.ReleaseRetireReceipt{Node: key.Node, Site: key.Site, Request: key.Request, ReleaseRetireSpec: spec,
		Manifest: base.Manifest, RetiredAt: retired}
	return out, tx.Commit()
}

func saasVersionRetired(ctx context.Context, q queryRower, task string) (bool, error) {
	var exists bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_release_retirements WHERE target_task=?)`, task).Scan(&exists)
	return exists, err
}
