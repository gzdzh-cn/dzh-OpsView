package dao

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"time"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
)

const saasSiteAliasOperation = "site.saas-alias-change"

func (s *Store) migrateV30() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`
CREATE TABLE IF NOT EXISTS saas_site_alias_requests (
 node_id TEXT NOT NULL, principal TEXT NOT NULL, site_id TEXT NOT NULL, request_id TEXT NOT NULL,
 resource_id TEXT NOT NULL, task_id TEXT NOT NULL UNIQUE REFERENCES tasks(id),
 canonical_domain TEXT NOT NULL, base_version INTEGER NOT NULL CHECK(base_version>0),
 active_revision TEXT NOT NULL, manifest_sha256 TEXT NOT NULL,
 previous_domain TEXT NOT NULL, binding_version INTEGER NOT NULL CHECK(binding_version>=0),
 domain TEXT NOT NULL, redirect_http INTEGER NOT NULL CHECK(redirect_http IN (0,1)),
 state TEXT NOT NULL CHECK(state IN ('reserved','started','applied','cancelled')),
 result_version INTEGER NOT NULL DEFAULT 0 CHECK(result_version>=0),
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
 PRIMARY KEY(node_id,principal,request_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS saas_pending_alias_site ON saas_site_alias_requests(resource_id) WHERE state IN ('reserved','started');
CREATE UNIQUE INDEX IF NOT EXISTS saas_pending_alias_domain ON saas_site_alias_requests(domain) WHERE state IN ('reserved','started') AND domain<>'';
CREATE TABLE IF NOT EXISTS saas_site_alias_bindings (
 domain TEXT PRIMARY KEY, resource_id TEXT NOT NULL REFERENCES resources(id),
 node_id TEXT NOT NULL, principal TEXT NOT NULL, site_id TEXT NOT NULL, request_id TEXT NOT NULL,
 version INTEGER NOT NULL CHECK(version>0), redirect_http INTEGER NOT NULL CHECK(redirect_http IN (0,1)),
 certificate_sha256 TEXT NOT NULL, certificate_not_after TEXT NOT NULL, ingress_sha256 TEXT NOT NULL,
 FOREIGN KEY(node_id,principal,request_id) REFERENCES saas_site_alias_requests(node_id,principal,request_id)
);
CREATE INDEX IF NOT EXISTS saas_site_alias_resources ON saas_site_alias_bindings(resource_id);
CREATE INDEX IF NOT EXISTS saas_alias_request_versions ON saas_site_alias_requests(resource_id,result_version);
PRAGMA user_version=30;`); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) migrateV31() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM pragma_table_info('saas_site_alias_requests') WHERE name='previous_certificate_sha256')").Scan(&exists); err != nil {
		return err
	}
	if !exists {
		if _, err := tx.Exec("ALTER TABLE saas_site_alias_requests ADD COLUMN previous_certificate_sha256 TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
	}
	if _, err := tx.Exec("PRAGMA user_version=31"); err != nil {
		return err
	}
	return tx.Commit()
}

func readSaaSSiteAliasRequest(ctx context.Context, q queryRower, key api.ActivationKey, resource string) (api.SiteAliasReservation, error) {
	out := api.SiteAliasReservation{Node: key.Node, Site: key.Site, Request: key.Request}
	var phase, updated string
	err := q.QueryRowContext(ctx, `SELECT a.canonical_domain,a.base_version,a.active_revision,a.manifest_sha256,a.previous_domain,
 a.binding_version,a.domain,a.redirect_http,a.previous_certificate_sha256,a.state,a.task_id,a.result_version,t.state,t.updated_at
 FROM saas_site_alias_requests a JOIN tasks t ON t.id=a.task_id AND t.resource_id=a.resource_id AND t.operation=?
 WHERE a.node_id=? AND a.principal=? AND a.site_id=? AND a.request_id=? AND a.resource_id=?`,
		saasSiteAliasOperation, key.Node, key.Principal, key.Site, key.Request, resource).
		Scan(&out.Canonical, &out.Version, &out.Active, &out.Manifest, &out.Previous, &out.BindingVersion, &out.Domain,
			&out.RedirectHTTP, &out.RenewSHA, &phase, &out.Task, &out.ResultVersion, &out.State, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return api.SiteAliasReservation{}, api.ErrActivationMissing
	}
	if err != nil {
		return out, err
	}
	out.CanCancel = phase == "reserved" && (out.State == "queued" || out.State == "interrupted")
	out.CanContinue = (phase == "reserved" || phase == "started") && out.State == "interrupted" ||
		phase == "started" && out.State == "cancelled"
	if phase == "applied" && out.State == "succeeded" && out.ResultVersion > 0 {
		out.State = "recorded"
	} else if phase == "applied" || out.State == "succeeded" || out.ResultVersion != 0 {
		return out, api.ErrActivationConflict
	}
	out.Fault = api.NewTaskFault(out.Task, out.State, "domain_alias", "DOMAIN_BINDING_FAILED", "", updated)
	return out, nil
}

func (s *Store) SaaSSiteAliasRequest(ctx context.Context, key api.ActivationKey, resource string) (api.SiteAliasReservation, error) {
	if !key.Valid() {
		return api.SiteAliasReservation{}, api.ErrActivationMissing
	}
	return readSaaSSiteAliasRequest(ctx, s.DB, key, resource)
}

// CheckSaaSSiteAliasBaseline is read-only. Submit must repeat the
// check in the same transaction as the original request and reservation.
func (s *Store) CheckSaaSSiteAliasBaseline(ctx context.Context, key api.ActivationKey, resource string, spec api.SiteAliasChange,
	taken func(model.Config, int, string) (bool, bool)) (model.Resource, error) {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return model.Resource{}, err
	}
	defer tx.Rollback()
	return s.checkSaaSSiteAliasTx(ctx, tx, key, resource, spec, taken)
}

func (s *Store) checkSaaSSiteAliasTx(ctx context.Context, tx *sql.Tx, key api.ActivationKey, resource string, spec api.SiteAliasChange,
	taken func(model.Config, int, string) (bool, bool)) (model.Resource, error) {
	var none model.Resource
	if !key.Valid() || !spec.Valid() || key.Request == spec.Active || taken == nil {
		return none, api.ErrActivationConflict
	}
	active := key
	active.Request = spec.Active
	site, err := s.checkSaaSActiveDomainBaselineTx(ctx, tx, active, resource, spec.Version, spec.Manifest)
	if err != nil {
		return none, err
	}
	canonical := site.Config.String("domains")
	if !(api.DomainChangeSpec{Version: spec.Version, Active: spec.Active, Manifest: spec.Manifest, Domain: canonical}).Valid() ||
		site.Status != "ready" || !site.Config.Bool("tls") || site.Config.Bool("disabled") || canonical == spec.Domain || canonical == spec.Previous {
		return none, api.ErrActivationConflict
	}
	if err := fenceSaaSSiteEdit(ctx, tx, resource, ""); err != nil {
		return none, err
	}
	for _, fence := range []func(context.Context, queryRower, string) error{
		fenceSaaSDomainSite, fenceSaaSSiteDetached, fenceSaaSSiteLifecycle,
	} {
		if err := fence(ctx, tx, resource); err != nil {
			return none, err
		}
	}
	if spec.Previous != "" {
		var current int
		var redirect bool
		var fingerprint string
		err := tx.QueryRowContext(ctx, `SELECT version,redirect_http,certificate_sha256 FROM saas_site_alias_bindings
 WHERE domain=? AND resource_id=? AND node_id=? AND principal=? AND site_id=?`, spec.Previous, resource, key.Node, key.Principal, key.Site).Scan(&current, &redirect, &fingerprint)
		if errors.Is(err, sql.ErrNoRows) || err == nil && (current != spec.BindingVersion || spec.Previous == spec.Domain && !validAliasReplacement(spec, redirect, fingerprint)) {
			return none, api.ErrActivationConflict
		}
		if err != nil {
			return none, err
		}
	} else {
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM saas_site_alias_bindings WHERE resource_id=?`, resource).Scan(&count); err != nil {
			return none, err
		}
		if count >= saasruntime.LocalAliasLimit {
			return none, api.ErrActivationConflict
		}
	}
	if spec.Domain != "" {
		// A canonical or panel binding cannot share an alias even if it is
		// a wildcard, has another port, or belongs to this same resource.
		check := s.checkSaaSAuthority
		if spec.Domain == spec.Previous {
			check = s.checkSaaSRegisteredAuthority // the original alias is already owned and versioned above
		}
		if err := check(ctx, tx, 80, spec.Domain, "", taken); err != nil {
			if errors.Is(err, api.ErrProvisionConflict) {
				return none, api.ErrDomainTaken
			}
			return none, err
		}
	}
	return site, nil
}

func validAliasReplacement(spec api.SiteAliasChange, redirect bool, fingerprint string) bool {
	if spec.RenewSHA != "" {
		return spec.RenewSHA == fingerprint && spec.RedirectHTTP == redirect
	}
	return spec.RedirectHTTP != redirect
}

// SubmitSaaSSiteAlias atomically records the original request, task and
// authority reservation. It does not publish a binding.
func (s *Store) SubmitSaaSSiteAlias(ctx context.Context, key api.ActivationKey, resource string, spec api.SiteAliasChange,
	grant api.ProvisionGrant, ip string, taken func(model.Config, int, string) (bool, bool), authorize func() bool) (api.SiteAliasReservation, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return api.SiteAliasReservation{}, err
	}
	defer tx.Rollback()
	if authorize == nil || !authorize() {
		return api.SiteAliasReservation{}, api.ErrActivationDenied
	}
	if !key.Valid() || !spec.Valid() || key.Request == spec.Active {
		return api.SiteAliasReservation{}, api.ErrActivationConflict
	}
	prior, err := readSaaSSiteAliasRequest(ctx, tx, key, resource)
	if err == nil {
		if spec != prior.SiteAliasChange {
			return api.SiteAliasReservation{}, api.ErrActivationConflict
		}
		return prior, nil
	}
	if !errors.Is(err, api.ErrActivationMissing) {
		return api.SiteAliasReservation{}, err
	}
	var used bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_site_alias_requests WHERE node_id=? AND principal=? AND request_id=?)`,
		key.Node, key.Principal, key.Request).Scan(&used); err != nil {
		return api.SiteAliasReservation{}, err
	}
	if used {
		return api.SiteAliasReservation{}, api.ErrActivationConflict
	}
	site, err := s.checkSaaSSiteAliasTx(ctx, tx, key, resource, spec, taken)
	if err != nil {
		return api.SiteAliasReservation{}, err
	}
	if !authorize() {
		return api.SiteAliasReservation{}, api.ErrActivationDenied
	}
	canonical, now := site.Config.String("domains"), Now()
	op := model.Operation{Name: saasSiteAliasOperation, Resource: site, Params: model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request,
		"saasCertificate": grant.Fingerprint, "saasCertificateExpiry": grant.Expires,
	}}
	task, err := s.enqueueTx(tx, op)
	if err != nil {
		return api.SiteAliasReservation{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO saas_site_alias_requests(node_id,principal,site_id,request_id,resource_id,task_id,canonical_domain,base_version,active_revision,manifest_sha256,previous_domain,binding_version,domain,redirect_http,previous_certificate_sha256,state,created_at,updated_at)
 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'reserved',?,?)`, key.Node, key.Principal, key.Site, key.Request, resource, task.ID, canonical,
		spec.Version, spec.Active, spec.Manifest, spec.Previous, spec.BindingVersion, spec.Domain, spec.RedirectHTTP, spec.RenewSHA, now, now); err != nil {
		return api.SiteAliasReservation{}, err
	}
	if err := auditSaaSSiteAlias(ctx, tx, resource, "submit", ip); err != nil {
		return api.SiteAliasReservation{}, err
	}
	if !authorize() {
		return api.SiteAliasReservation{}, api.ErrActivationDenied
	}
	return api.SiteAliasReservation{Node: key.Node, Site: key.Site, Request: key.Request, Task: task.ID, Canonical: canonical,
		State: "queued", CanCancel: true, SiteAliasChange: spec}, tx.Commit()
}

func auditSaaSSiteAlias(ctx context.Context, tx *sql.Tx, resource, action, ip string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES(?,?,?,?)`, "saas.site.alias."+action, resource, ip, Now())
	return err
}

func (s *Store) CancelSaaSSiteAlias(ctx context.Context, key api.ActivationKey, resource, ip string, authorize func() bool) (api.SiteAliasReservation, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return api.SiteAliasReservation{}, err
	}
	defer tx.Rollback()
	if authorize == nil || !authorize() {
		return api.SiteAliasReservation{}, api.ErrActivationDenied
	}
	rec, err := readSaaSSiteAliasRequest(ctx, tx, key, resource)
	if err != nil {
		return rec, err
	}
	if rec.State == "cancelled" && !rec.CanContinue {
		return rec, nil
	}
	if !rec.CanCancel {
		return rec, api.ErrActivationConflict
	}
	now := Now()
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_site_alias_requests SET state='cancelled',updated_at=? WHERE task_id=? AND state='reserved'`, now, rec.Task)); err != nil {
		return rec, err
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state='cancelled',updated_at=? WHERE id=? AND operation=? AND state=?`, now, rec.Task, saasSiteAliasOperation, rec.State)); err != nil {
		return rec, err
	}
	if err := auditSaaSSiteAlias(ctx, tx, resource, "cancel", ip); err != nil {
		return rec, err
	}
	if !authorize() {
		return rec, api.ErrActivationDenied
	}
	rec.State, rec.CanCancel = "cancelled", false
	return rec, tx.Commit()
}

func saasSiteAliasPending(ctx context.Context, q queryRower, resource string) (bool, error) {
	var pending bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_site_alias_requests
  WHERE resource_id=? AND state IN ('reserved','started'))`, resource).Scan(&pending)
	return pending, err
}

func fenceSaaSBoundAliases(ctx context.Context, q queryRower, resource string) error {
	var bound bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_site_alias_bindings WHERE resource_id=?)`, resource).Scan(&bound)
	if err != nil {
		return err
	}
	if bound {
		return api.ErrActivationBusy
	}
	return nil
}

// validateSaaSSiteAliasTask rechecks the primary and registered authorities
// without treating its own unresolved reservation as a competing operation.
func (s *Store) validateSaaSSiteAliasTask(ctx context.Context, tx *sql.Tx, key api.ActivationKey, op model.Operation,
	rec api.SiteAliasReservation, taken func(model.Config, int, string) (bool, bool)) error {
	resource := op.Resource.ID
	if !key.Valid() || !rec.SiteAliasChange.Valid() || taken == nil || op.Name != saasSiteAliasOperation ||
		op.Params.String("saasNode") != key.Node || op.Params.String("saasPrincipal") != key.Principal ||
		op.Params.String("saasSite") != key.Site || op.Params.String("saasRequest") != key.Request {
		return api.ErrActivationConflict
	}
	base := key
	base.Request = rec.Active
	site, err := s.readSaaSActiveDomainBaselineTx(ctx, tx, base, resource, rec.Version, rec.Manifest)
	if err != nil {
		return err
	}
	if site.Status != "ready" || site.Config.Bool("disabled") || site.Config.String("domains") != rec.Canonical ||
		op.Resource.Revision != site.Revision || op.Resource.Config.String("configHash") != site.Config.String("configHash") {
		return api.ErrActivationConflict
	}
	for _, fence := range []func(context.Context, queryRower, string) error{fenceSaaSSiteDetached, fenceSaaSDatabaseRecycle} {
		if err := fence(ctx, tx, resource); err != nil {
			return err
		}
	}
	if err := fenceSaaSSiteLifecycle(ctx, tx, resource); err != nil {
		return err
	}
	if rec.Previous != "" {
		var version int
		var redirect bool
		var fingerprint string
		err := tx.QueryRowContext(ctx, `SELECT version,redirect_http,certificate_sha256 FROM saas_site_alias_bindings
 WHERE domain=? AND resource_id=? AND node_id=? AND principal=? AND site_id=?`,
			rec.Previous, resource, key.Node, key.Principal, key.Site).Scan(&version, &redirect, &fingerprint)
		if errors.Is(err, sql.ErrNoRows) || err == nil && (version != rec.BindingVersion || rec.Previous == rec.Domain && !validAliasReplacement(rec.SiteAliasChange, redirect, fingerprint)) {
			return api.ErrActivationConflict
		}
		if err != nil {
			return err
		}
	}
	if rec.Domain != "" {
		if err := s.checkSaaSRegisteredAuthority(ctx, tx, 80, rec.Domain, "", taken); err != nil {
			if errors.Is(err, api.ErrProvisionConflict) {
				return api.ErrDomainTaken
			}
			return err
		}
	}
	return nil
}

func (s *Store) ValidateSaaSSiteAliasTask(ctx context.Context, key api.ActivationKey, task model.Task, op model.Operation,
	taken func(model.Config, int, string) (bool, bool)) (api.SiteAliasReservation, error) {
	rec, _, err := s.PlanSaaSSiteAliasTask(ctx, key, task, op, taken)
	return rec, err
}

func (s *Store) PlanSaaSSiteAliasTask(ctx context.Context, key api.ActivationKey, task model.Task, op model.Operation,
	taken func(model.Config, int, string) (bool, bool)) (api.SiteAliasReservation, api.SiteAliasPlan, error) {
	var plan api.SiteAliasPlan
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return api.SiteAliasReservation{}, plan, err
	}
	defer tx.Rollback()
	rec, err := readSaaSSiteAliasRequest(ctx, tx, key, task.ResourceID)
	if err != nil {
		return rec, plan, err
	}
	if rec.Task != task.ID || rec.State != "running" || task.Operation != saasSiteAliasOperation || task.ResourceID != op.Resource.ID {
		return rec, plan, api.ErrActivationConflict
	}
	if err := s.validateSaaSSiteAliasTask(ctx, tx, key, op, rec, taken); err != nil {
		return rec, plan, err
	}
	plan, err = readSaaSAliasPlan(ctx, tx, key, task.ResourceID)
	if err == nil && plan.Generation >= math.MaxInt32 {
		err = api.ErrActivationConflict
	}
	return rec, plan, err
}

// SaaSSiteAliasRegistry is an internal authorization-bound read for release
// execution and observation. The on-disk registry must match its generation
// even when both the previous and current alias lists are empty.
func (s *Store) SaaSSiteAliasRegistry(ctx context.Context, key api.ActivationKey, resource string) (api.SiteAliasPlan, error) {
	if !key.Valid() {
		return api.SiteAliasPlan{}, api.ErrActivationConflict
	}
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return api.SiteAliasPlan{}, err
	}
	defer tx.Rollback()
	return readSaaSAliasPlan(ctx, tx, key, resource)
}

func saasAliasGeneration(ctx context.Context, tx *sql.Tx, resource string) (int, error) {
	var generation int
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version),0) FROM (
 SELECT result_version AS version FROM saas_site_alias_requests WHERE resource_id=?
 UNION ALL SELECT alias_generation FROM saas_target_handoff_domain_adoptions WHERE resource_id=?)`, resource, resource).Scan(&generation)
	return generation, err
}

func readSaaSAliasPlan(ctx context.Context, tx *sql.Tx, key api.ActivationKey, resource string) (api.SiteAliasPlan, error) {
	generation, err := saasAliasGeneration(ctx, tx, resource)
	plan := api.SiteAliasPlan{Generation: generation}
	if err != nil {
		return plan, err
	}
	if plan.Generation < 0 || plan.Generation > math.MaxInt32 {
		return plan, api.ErrActivationConflict
	}
	rows, err := tx.QueryContext(ctx, `SELECT domain,version,redirect_http,certificate_sha256,certificate_not_after,node_id,principal,site_id
 FROM saas_site_alias_bindings WHERE resource_id=? ORDER BY domain`, resource)
	if err != nil {
		return plan, err
	}
	defer rows.Close()
	for rows.Next() {
		var binding api.SiteAliasBinding
		var node, principal, site string
		if err := rows.Scan(&binding.Domain, &binding.Version, &binding.RedirectHTTP, &binding.CertificateHash, &binding.CertificateEnd,
			&node, &principal, &site); err != nil {
			return plan, err
		}
		if node != key.Node || principal != key.Principal || site != key.Site || binding.Version < 1 || binding.Version > plan.Generation ||
			len(plan.Bindings) >= saasruntime.LocalAliasLimit {
			return plan, api.ErrActivationConflict
		}
		plan.Bindings = append(plan.Bindings, binding)
	}
	return plan, rows.Err()
}

// FinishSaaSSiteAlias releases the reservation only after the executor
// verifies rollback. Unknown results retain the original task and name.
func (s *Store) FinishSaaSSiteAlias(ctx context.Context, task string, rolledBack bool, message string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var resource string
	if err := tx.QueryRowContext(ctx, "SELECT resource_id FROM tasks WHERE id=? AND operation=?", task, saasSiteAliasOperation).Scan(&resource); err != nil {
		return err
	}
	state := "interrupted"
	if rolledBack {
		state = "failed"
		if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_site_alias_requests SET state='cancelled',updated_at=?
 WHERE task_id=? AND state='started' AND result_version=0`, Now(), task)); err != nil {
			return err
		}
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state=?,error=?,updated_at=? WHERE id=? AND operation=? AND state='running'`,
		state, message, Now(), task, saasSiteAliasOperation)); err != nil {
		return err
	}
	if err := auditSaaSSiteAlias(ctx, tx, resource, state, "local-task"); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ContinueSaaSSiteAlias(ctx context.Context, key api.ActivationKey, resource string, grant api.ProvisionGrant, ip string,
	taken func(model.Config, int, string) (bool, bool), authorize func() bool) (api.SiteAliasReservation, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return api.SiteAliasReservation{}, err
	}
	defer tx.Rollback()
	if authorize == nil || !authorize() {
		return api.SiteAliasReservation{}, api.ErrActivationDenied
	}
	rec, err := readSaaSSiteAliasRequest(ctx, tx, key, resource)
	if err != nil || !rec.CanContinue {
		return rec, err
	}
	var locked bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT 1 FROM tasks WHERE resource_id=? AND state IN ('queued','running') AND id<>?
 UNION ALL SELECT 1 FROM task_resource_locks own JOIN task_resource_locks other ON other.resource_key=own.resource_key
 JOIN tasks t ON other.task_id=t.id WHERE own.task_id=? AND t.id<>? AND t.state IN ('queued','running'))`,
		resource, rec.Task, rec.Task, rec.Task).Scan(&locked)
	if err != nil {
		return rec, err
	}
	if locked {
		return rec, api.ErrActivationBusy
	}
	var op model.Operation
	if err := s.loadSaaSAliasOperation(ctx, tx, rec.Task, &op); err != nil {
		return rec, err
	}
	if resource != op.Resource.ID {
		return rec, api.ErrActivationConflict
	}
	if err := s.validateSaaSSiteAliasTask(ctx, tx, key, op, rec, taken); err != nil {
		return rec, err
	}
	op.Params["saasCertificate"], op.Params["saasCertificateExpiry"], op.Params["saasResume"] = grant.Fingerprint, grant.Expires, true
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state='queued',error='',payload=?,updated_at=? WHERE id=? AND operation=? AND state=?`,
		s.encode(op), Now(), rec.Task, saasSiteAliasOperation, rec.State)); err != nil {
		return rec, err
	}
	if err := auditSaaSSiteAlias(ctx, tx, resource, "continue", ip); err != nil {
		return rec, err
	}
	if !authorize() {
		return rec, api.ErrActivationDenied
	}
	rec.State, rec.CanContinue = "queued", false
	return rec, tx.Commit()
}

func (s *Store) loadSaaSAliasOperation(ctx context.Context, tx *sql.Tx, task string, op *model.Operation) error {
	var data string
	if err := tx.QueryRowContext(ctx, `SELECT payload FROM tasks WHERE id=? AND operation=?`, task, saasSiteAliasOperation).Scan(&data); err != nil {
		return err
	}
	return s.decode(data, op)
}

// CompleteSaaSSiteAlias records an already observed executor result. Alias
// revisions are never reused, including when a removed name is added again.
func (s *Store) CompleteSaaSSiteAlias(ctx context.Context, key api.ActivationKey, resource, task string, proof api.SiteAliasObservation,
	taken func(model.Config, int, string) (bool, bool), authorize func() bool) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if authorize == nil || !authorize() {
		return api.ErrActivationDenied
	}
	rec, err := readSaaSSiteAliasRequest(ctx, tx, key, resource)
	if err != nil {
		return err
	}
	if rec.Task != task || rec.State != "running" || proof.Request != key.Request || proof.Active != rec.Active ||
		proof.Manifest != rec.Manifest || proof.Previous != rec.Previous || proof.Domain != rec.Domain ||
		proof.RedirectHTTP != rec.RedirectHTTP || proof.PreviousRemoved != (rec.Previous != "" && rec.Previous != rec.Domain) {
		return api.ErrActivationConflict
	}
	var op model.Operation
	if err := s.loadSaaSAliasOperation(ctx, tx, task, &op); err != nil {
		return err
	}
	if op.Resource.ID != resource || proof.PrimaryHash != op.Resource.Config.String("configHash") {
		return api.ErrActivationConflict
	}
	if err := s.validateSaaSSiteAliasTask(ctx, tx, key, op, rec, taken); err != nil {
		return err
	}
	if rec.Domain == "" {
		if proof.IngressHash != "" || proof.CertificateHash != "" || proof.CertificateEnd != "" {
			return api.ErrActivationConflict
		}
	} else {
		expiry, err := time.Parse(time.RFC3339, proof.CertificateEnd)
		if err != nil || !expiry.After(time.Now()) || !activationDigest.MatchString(proof.IngressHash) || !activationDigest.MatchString(proof.CertificateHash) {
			return api.ErrActivationConflict
		}
	}
	if rec.Previous != "" && rec.Previous == rec.Domain {
		var oldHash, oldEnd string
		if err := tx.QueryRowContext(ctx, `SELECT certificate_sha256,certificate_not_after FROM saas_site_alias_bindings WHERE domain=? AND resource_id=? AND version=?`,
			rec.Previous, resource, rec.BindingVersion).Scan(&oldHash, &oldEnd); err != nil {
			return err
		}
		if rec.RenewSHA != "" {
			if oldHash != rec.RenewSHA || !rec.AcceptsRenewal(oldEnd, proof.CertificateHash, proof.CertificateEnd) {
				return api.ErrActivationConflict
			}
		} else if proof.CertificateHash != oldHash || proof.CertificateEnd != oldEnd {
			return api.ErrActivationConflict
		}
	}
	version, err := saasAliasGeneration(ctx, tx, resource)
	if err != nil {
		return err
	}
	if version < 0 || version >= math.MaxInt32 || proof.ResultVersion != version+1 {
		return api.ErrActivationConflict
	}
	version++
	if rec.Previous != "" {
		if err := activationWriteOne(tx.ExecContext(ctx, `DELETE FROM saas_site_alias_bindings WHERE domain=? AND version=?
 AND resource_id=? AND node_id=? AND principal=? AND site_id=?`, rec.Previous, rec.BindingVersion, resource, key.Node, key.Principal, key.Site)); err != nil {
			return err
		}
	}
	if rec.Domain != "" {
		if _, err := tx.ExecContext(ctx, `INSERT INTO saas_site_alias_bindings(domain,resource_id,node_id,principal,site_id,request_id,
 version,redirect_http,certificate_sha256,certificate_not_after,ingress_sha256) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			rec.Domain, resource, key.Node, key.Principal, key.Site, key.Request, version, rec.RedirectHTTP, proof.CertificateHash, proof.CertificateEnd, proof.IngressHash); err != nil {
			return err
		}
	}
	now := Now()
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_site_alias_requests SET state='applied',result_version=?,updated_at=?
 WHERE task_id=? AND state='started' AND result_version=0`, version, now, task)); err != nil {
		return err
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state='succeeded',error='',updated_at=? WHERE id=? AND operation=? AND state='running'`,
		now, task, saasSiteAliasOperation)); err != nil {
		return err
	}
	if err := auditSaaSSiteAlias(ctx, tx, resource, "recorded", "local-task"); err != nil {
		return err
	}
	if !authorize() {
		return api.ErrActivationDenied
	}
	return tx.Commit()
}
