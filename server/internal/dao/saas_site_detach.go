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

func (s *Store) migrateV25() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`
CREATE TABLE IF NOT EXISTS saas_site_detachments (
 node_id TEXT NOT NULL, principal TEXT NOT NULL, site_id TEXT NOT NULL, request_id TEXT NOT NULL,
 resource_id TEXT NOT NULL UNIQUE, domain TEXT NOT NULL, resource_version INTEGER NOT NULL,
 policy_version INTEGER NOT NULL, installed_revision TEXT NOT NULL, detached_at TEXT NOT NULL,
 PRIMARY KEY(node_id,principal,request_id), UNIQUE(node_id,site_id)
);
CREATE TABLE IF NOT EXISTS saas_site_detach_confirmations (
 node_id TEXT NOT NULL, principal TEXT NOT NULL, site_id TEXT NOT NULL, request_id TEXT NOT NULL,
 token_hash TEXT NOT NULL UNIQUE, baseline TEXT NOT NULL, expires INTEGER NOT NULL,
 PRIMARY KEY(node_id,principal,request_id)
);
CREATE INDEX IF NOT EXISTS saas_site_detach_confirmation_expiry ON saas_site_detach_confirmations(expires);
PRAGMA user_version=25;`)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// This fence applies even if the control API is disabled or an operator later
// accidentally restores an old allowlist. Detach preserves owner identity and
// prevents reassignment to another machine ID.
func isSaaSSiteDetached(ctx context.Context, q queryRower, node, site, resource string) (bool, error) {
	var found bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_site_detachments
 WHERE (node_id=? AND site_id=?) OR (resource_id<>'' AND resource_id=?))`, node, site, resource).Scan(&found)
	return found, err
}

func (s *Store) IsSaaSSiteDetached(ctx context.Context, node, site, resource string) (bool, error) {
	return isSaaSSiteDetached(ctx, s.DB, node, site, resource)
}

func fenceSaaSSiteDetached(ctx context.Context, q queryRower, id string) error {
	found, err := isSaaSSiteDetached(ctx, q, "", "", id)
	if err == nil && found {
		return api.ErrActivationDenied
	}
	return err
}

func readSiteDetach(ctx context.Context, q queryRower, key api.ActivationKey) (api.SiteDetachReceipt, api.SiteDetachBinding, error) {
	if !key.Valid() {
		return api.SiteDetachReceipt{}, api.SiteDetachBinding{}, api.ErrActivationConflict
	}
	out := api.SiteDetachReceipt{Node: key.Node, Site: key.Site, Request: key.Request, State: "detached", Retained: true}
	var bind api.SiteDetachBinding
	err := q.QueryRowContext(ctx, `SELECT resource_id,domain,resource_version,policy_version,installed_revision,detached_at
 FROM saas_site_detachments WHERE node_id=? AND principal=? AND site_id=? AND request_id=?`,
		key.Node, key.Principal, key.Site, key.Request).Scan(&bind.Resource, &bind.Domain, &out.Version, &out.PolicyVersion, &out.Installed, &out.DetachedAt)
	if errors.Is(err, sql.ErrNoRows) {
		err = api.ErrActivationMissing
	}
	return out, bind, err
}

func (s *Store) ReadSaaSSiteDetach(ctx context.Context, key api.ActivationKey) (api.SiteDetachReceipt, api.SiteDetachBinding, error) {
	return readSiteDetach(ctx, s.DB, key)
}

type siteDetachBaseline struct {
	Mode, Seal string
}

func (s *Store) siteDetachBaseline(ctx context.Context, q queryRower, key api.ActivationKey, bind api.SiteDetachBinding, spec api.SiteDetachSpec) (siteDetachBaseline, error) {
	var out siteDetachBaseline
	if !key.Valid() || !spec.Valid() || bind.Resource == "" || bind.Domain == "" {
		return out, api.ErrActivationConflict
	}
	if detached, err := isSaaSSiteDetached(ctx, q, key.Node, key.Site, bind.Resource); err != nil || detached {
		return out, errors.Join(api.ErrActivationConflict, err)
	}
	for _, fence := range []func(context.Context, queryRower, string) error{fenceSaaSSiteLifecycle, fenceSaaSDatabaseRecycle, fenceSaaSDomainSite, fenceSaaSBoundAliases} {
		if err := fence(ctx, q, bind.Resource); err != nil {
			return out, err
		}
	}
	var busy bool
	// Includes unrelated panel operations and incomplete machine issuance,
	// while permitting terminal history belonging to this site.
	err := q.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT 1 FROM tasks t LEFT JOIN task_resource_locks l ON l.task_id=t.id
 WHERE (t.resource_id=? OR l.resource_key=?) AND t.state IN('queued','running')
 UNION ALL SELECT 1 FROM saas_certificates c LEFT JOIN tasks t ON t.id=c.task_id
 WHERE c.resource_id=? AND c.result_version=0 AND (t.id IS NULL OR t.state='interrupted' OR t.state='cancelled' AND c.started=1)
 )`, bind.Resource, bind.Resource, bind.Resource).Scan(&busy)
	if err != nil {
		return out, err
	}
	if busy {
		return out, api.ErrActivationBusy
	}
	for _, pending := range []func(context.Context, queryRower, string) (bool, error){sitePolicyPending, activationPending} {
		if held, err := pending(ctx, q, bind.Resource); err != nil || held {
			return out, errors.Join(api.ErrActivationBusy, err)
		}
	}
	site, err := s.activationResource(ctx, q, bind.Resource)
	if err != nil || site.Config.String("domains") != bind.Domain || site.Revision != spec.Version ||
		SitePolicyVersion(site) != spec.PolicyVersion || site.Config.String("saasManagedRevision") != spec.Installed ||
		!activationDigest.MatchString(site.Config.String("configHash")) || site.Config.Bool("expirySuspended") {
		return out, errors.Join(api.ErrActivationConflict, err)
	}
	if err := fenceSaaSReleaseReclaim(ctx, q, bind.Resource, ""); err != nil {
		return out, err
	}
	if err := detachedDatabaseIdle(ctx, q, site); err != nil {
		return out, err
	}
	out.Mode = SitePolicyMode(site)
	if spec.Installed == "" {
		if !samePreparedTLSBaseline(site, site, spec.Version, bind.Domain) ||
			editPreparedOwner(ctx, q, key, bind.Resource, spec.Version, bind.Domain) != nil {
			return out, api.ErrActivationConflict
		}
		out.Mode = "prepared"
	} else {
		keyInstalled := key
		keyInstalled.Request = spec.Installed
		current, resource, _, err := readActivation(ctx, q, keyInstalled)
		if err != nil || resource != bind.Resource || current.State != "recorded" || current.ResourceVersion != spec.Version ||
			site.Status != "ready" || !site.Config.Bool("tls") {
			return out, api.ErrActivationConflict
		}
	}
	raw, err := json.Marshal([]any{bind, spec, out.Mode, site.Config.String("configHash"), site.Config.String("saasPolicyDigest"),
		site.Config.String("saasTLSFingerprint"), site.Config.String("certificateExpires"), site.Config.String("databaseId")})
	if err != nil {
		return out, err
	}
	out.Seal = security.Hash(string(raw))
	return out, nil
}

func detachedDatabaseIdle(ctx context.Context, q queryRower, site model.Resource) error {
	id := site.Config.String("databaseId")
	if id == "" {
		return nil
	}
	var pending bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_database_mutations m LEFT JOIN tasks t ON t.id=m.task_id
 WHERE m.database_id=? AND m.result_version=0 AND
 (t.id IS NULL OR t.state IN ('queued','running','interrupted') OR t.state='cancelled' AND m.started))`, id).Scan(&pending)
	if err != nil {
		return err
	}
	if pending {
		return api.ErrActivationBusy
	}
	return nil
}

func (s *Store) IssueSaaSSiteDetach(ctx context.Context, key api.ActivationKey, bind api.SiteDetachBinding, spec api.SiteDetachSpec, mode string, authorize func() bool) (api.SiteDetachPreview, error) {
	var out api.SiteDetachPreview
	if authorize == nil || !authorize() {
		return out, api.ErrActivationDenied
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	base, err := s.siteDetachBaseline(ctx, tx, key, bind, spec)
	if err != nil || mode != base.Mode {
		return out, errors.Join(api.ErrActivationConflict, err)
	}
	now := time.Now().UTC()
	expires := now.Add(3 * time.Minute).Truncate(time.Second)
	if _, err := tx.ExecContext(ctx, `DELETE FROM saas_site_detach_confirmations WHERE expires<=?`, now.Unix()); err != nil {
		return out, err
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM saas_site_detach_confirmations WHERE node_id=? AND principal=? AND request_id<>?`,
		key.Node, key.Principal, key.Request).Scan(&count); err != nil {
		return out, err
	}
	if count >= 128 {
		return out, api.ErrActivationBusy
	}
	token := security.ID()
	if err := activationWriteOne(tx.ExecContext(ctx, `INSERT INTO saas_site_detach_confirmations VALUES(?,?,?,?,?,?,?)
 ON CONFLICT(node_id,principal,request_id) DO UPDATE SET token_hash=excluded.token_hash,baseline=excluded.baseline,expires=excluded.expires
 WHERE site_id=excluded.site_id`, key.Node, key.Principal, key.Site, key.Request, security.Hash(token), base.Seal, expires.Unix())); err != nil {
		return out, err
	}
	if !authorize() {
		return out, api.ErrActivationDenied
	}
	out = api.SiteDetachPreview{Node: key.Node, Site: key.Site, Request: key.Request, Domain: bind.Domain, Mode: base.Mode,
		Token: token, Expires: expires.Format(time.RFC3339), Retained: true, SiteDetachSpec: spec}
	return out, tx.Commit()
}

func (s *Store) ApplySaaSSiteDetach(ctx context.Context, key api.ActivationKey, bind api.SiteDetachBinding, spec api.SiteDetachSpec, token, mode, ip string, authorize func() bool) (api.SiteDetachReceipt, error) {
	var out api.SiteDetachReceipt
	if authorize == nil || !authorize() {
		return out, api.ErrActivationDenied
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	old, original, err := readSiteDetach(ctx, tx, key)
	if err == nil && old.SiteDetachSpec == spec && original == bind {
		if !authorize() {
			return out, api.ErrActivationDenied
		}
		return old, nil
	}
	if !errors.Is(err, api.ErrActivationMissing) {
		return out, errors.Join(api.ErrActivationConflict, err)
	}
	base, err := s.siteDetachBaseline(ctx, tx, key, bind, spec)
	if err != nil || mode != base.Mode {
		return out, errors.Join(api.ErrActivationConflict, err)
	}
	now := time.Now().UTC()
	if err := activationWriteOne(tx.ExecContext(ctx, `DELETE FROM saas_site_detach_confirmations
 WHERE node_id=? AND principal=? AND site_id=? AND request_id=? AND token_hash=? AND baseline=? AND expires>?`,
		key.Node, key.Principal, key.Site, key.Request, security.Hash(token), base.Seal, now.Unix())); err != nil {
		return out, errors.Join(api.ErrActivationConflict, err)
	}
	stamp := now.Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, `INSERT INTO saas_site_detachments VALUES(?,?,?,?,?,?,?,?,?,?)`, key.Node, key.Principal, key.Site,
		key.Request, bind.Resource, bind.Domain, spec.Version, spec.PolicyVersion, spec.Installed, stamp); err != nil {
		return out, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES(?,?,?,?)`, "saas.site.detach:"+key.Principal, bind.Resource, ip, stamp); err != nil {
		return out, err
	}
	if !authorize() {
		return out, api.ErrActivationDenied
	}
	out = api.SiteDetachReceipt{Node: key.Node, Site: key.Site, Request: key.Request, State: "detached",
		DetachedAt: stamp, Retained: true, SiteDetachSpec: spec}
	return out, tx.Commit()
}
