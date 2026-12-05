package dao

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
	"opsview/internal/security"
)

const saasSiteRecycleOperation = "site.saas-recycle"
const saasSiteRestoreOperation = "site.saas-recover"
const saasSourceHandoffOperation = "site.saas-source-handoff"

func (s *Store) migrateV21() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`
CREATE TABLE IF NOT EXISTS saas_site_lifecycle_requests (
 node_id TEXT NOT NULL, principal TEXT NOT NULL, site_id TEXT NOT NULL, request_id TEXT NOT NULL,
 resource_id TEXT NOT NULL, task_id TEXT NOT NULL UNIQUE, operation TEXT NOT NULL, spec TEXT NOT NULL, started INTEGER NOT NULL DEFAULT 0,
 archive_sha TEXT NOT NULL DEFAULT '', archive_bytes INTEGER NOT NULL DEFAULT 0, archive_created TEXT NOT NULL DEFAULT '', ingress_sha TEXT NOT NULL DEFAULT '',
 PRIMARY KEY(node_id,principal,request_id)
);
CREATE INDEX IF NOT EXISTS saas_site_lifecycle_history ON saas_site_lifecycle_requests(resource_id);
CREATE TABLE IF NOT EXISTS saas_site_lifecycle_holds (
 resource_id TEXT PRIMARY KEY, database_id TEXT NOT NULL, recycle_task TEXT NOT NULL, current_task TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS saas_site_lifecycle_database ON saas_site_lifecycle_holds(database_id) WHERE database_id<>'';
CREATE TABLE IF NOT EXISTS saas_site_lifecycle_confirmations (
 token_hash TEXT PRIMARY KEY, node_id TEXT NOT NULL, principal TEXT NOT NULL, site_id TEXT NOT NULL, request_id TEXT NOT NULL,
 resource_id TEXT NOT NULL, operation TEXT NOT NULL, baseline_sha TEXT NOT NULL, expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS saas_site_lifecycle_confirmation_expiry ON saas_site_lifecycle_confirmations(expires_at);
PRAGMA user_version=21;`)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) migrateV28() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`
CREATE TABLE IF NOT EXISTS saas_source_mysql_handoff_proofs (
 task_id TEXT PRIMARY KEY REFERENCES saas_site_lifecycle_requests(task_id),
 attestation TEXT NOT NULL CHECK(attestation<>'')
);
PRAGMA user_version=28;`); err != nil {
		return err
	}
	return tx.Commit()
}

func siteLifecycleOperation(scope string) string {
	switch scope {
	case api.SiteRecycleScope:
		return saasSiteRecycleOperation
	case api.SiteRestoreScope:
		return saasSiteRestoreOperation
	case api.SiteSourceHandoffScope:
		return saasSourceHandoffOperation
	}
	return ""
}

func fenceSaaSSiteLifecycle(ctx context.Context, q queryRower, id string) error {
	return fenceSaaSSiteLifecycleExcept(ctx, q, id, "")
}

func fenceSaaSSiteLifecycleExcept(ctx context.Context, q queryRower, id, ownResource string) error {
	return fenceSaaSSiteLifecycleWithTarget(ctx, q, id, ownResource, "")
}

func fenceSaaSSiteLifecycleWithTarget(ctx context.Context, q queryRower, id, ownResource, ownTarget string) error {
	var held bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_site_lifecycle_holds WHERE resource_id<>? AND (resource_id=? OR (database_id<>'' AND database_id=?)))
 OR EXISTS(SELECT 1 FROM saas_target_handoffs h LEFT JOIN saas_target_handoff_databases d ON h.receipt_id=d.receipt_id
  WHERE (h.resource_id=? OR d.database_id=?) AND h.state!='activated' AND h.receipt_id<>?)`, ownResource, id, id, id, id, ownTarget).Scan(&held)
	if err == nil && held {
		return api.ErrActivationBusy
	}
	return err
}

type siteLifecycleRow struct {
	api.SiteLifecycleReceipt
	started bool
	ingress string
}

func readSiteLifecycle(ctx context.Context, q queryRower, key api.ActivationKey, resource, scope string) (siteLifecycleRow, error) {
	out := siteLifecycleRow{SiteLifecycleReceipt: api.SiteLifecycleReceipt{Node: key.Node, Site: key.Site, Request: key.Request}}
	var spec, mysqlProof string
	var backup api.DatabaseArtifact
	err := q.QueryRowContext(ctx, `SELECT l.task_id,l.spec,l.started,COALESCE(t.state,'interrupted'),l.archive_sha,l.archive_bytes,l.archive_created,l.ingress_sha,COALESCE(m.attestation,'')
 FROM saas_site_lifecycle_requests l LEFT JOIN tasks t ON t.id=l.task_id AND t.resource_id=l.resource_id AND t.operation=l.operation
 LEFT JOIN saas_source_mysql_handoff_proofs m ON m.task_id=l.task_id
 WHERE l.node_id=? AND l.principal=? AND l.site_id=? AND l.request_id=? AND l.resource_id=? AND l.operation=?`,
		key.Node, key.Principal, key.Site, key.Request, resource, siteLifecycleOperation(scope)).
		Scan(&out.Task, &spec, &out.started, &out.State, &backup.SHA256, &backup.Bytes, &backup.CreatedAt, &out.ingress, &mysqlProof)
	if errors.Is(err, sql.ErrNoRows) {
		return out, api.ErrActivationMissing
	}
	if err != nil {
		return out, err
	}
	if json.Unmarshal([]byte(spec), &out.SiteLifecycleSpec) != nil || !out.SiteLifecycleSpec.Valid(key, scope) {
		return out, api.ErrActivationConflict
	}
	if mysqlProof != "" && (out.State != "succeeded" || !out.SourceMySQL.Valid()) {
		return out, api.ErrActivationConflict
	}
	if out.State == "succeeded" {
		if !activationDigest.MatchString(backup.SHA256) || !activationDigest.MatchString(out.ingress) || backup.Bytes <= 0 || backup.CreatedAt == "" {
			return out, api.ErrActivationConflict
		}
		if scope == api.SiteSourceHandoffScope {
			if backup.Bytes > saasruntime.MaxPortableSQLiteStateBytes {
				return out, api.ErrActivationConflict
			}
			if out.SourceMySQL.Valid() {
				var a api.MySQLHandoffAttestation
				if json.Unmarshal([]byte(mysqlProof), &a) != nil || !api.ValidateMySQLSourceHandoffResult(key, out.SiteLifecycleSpec, out.ingress, a) ||
					a.Payload.SHA256 != backup.SHA256 || a.Payload.Bytes != backup.Bytes || a.SealedAt != backup.CreatedAt {
					return out, api.ErrActivationConflict
				}
				out.MySQLAttestation = &a
			} else {
				out.SQLite = &saasruntime.PortableSQLiteState{Format: 1, Site: key.Site, SHA256: backup.SHA256, Bytes: backup.Bytes}
			}
			out.SealedAt = backup.CreatedAt
		} else {
			out.Backup = &backup
		}
		out.State = "recorded"
	}
	out.CanCancel = out.State == "queued" && !out.started
	out.CanContinue = out.State == "interrupted"
	return out, nil
}

func (s *Store) lifecycleBaseline(ctx context.Context, tx *sql.Tx, key api.ActivationKey, resource, scope string, spec api.SiteLifecycleSpec, ownTask string) (model.Resource, string, error) {
	var none model.Resource
	if !spec.Valid(key, scope) {
		return none, "", api.ErrActivationConflict
	}
	recycleTask, currentTask := "", ""
	err := tx.QueryRowContext(ctx, `SELECT recycle_task,current_task FROM saas_site_lifecycle_holds WHERE resource_id=?`, resource).Scan(&recycleTask, &currentTask)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return none, "", err
	}
	var archive, tombstone string
	if scope == api.SiteRecycleScope {
		if currentTask != ownTask || recycleTask != ownTask {
			return none, "", api.ErrActivationBusy
		}
	} else {
		orig := key
		orig.Request = spec.Recycle
		old, err := readSiteLifecycle(ctx, tx, orig, resource, api.SiteRecycleScope)
		if err != nil || old.State != "recorded" || old.Backup.SHA256 != spec.Archive ||
			old.SiteRecycleBaseline != spec.SiteRecycleBaseline || old.Task != recycleTask {
			return none, "", api.ErrActivationConflict
		}
		if ownTask != "" && currentTask != ownTask || ownTask == "" && currentTask != old.Task {
			return none, "", api.ErrActivationBusy
		}
		archive, tombstone = old.Backup.SHA256, old.ingress
	}
	active := key
	active.Request = spec.Stopped.Installed
	site, err := s.siteRecycleBaselineTx(ctx, tx, active, resource, spec.SiteRecycleBaseline)
	if err != nil {
		return none, "", err
	}
	if scope == api.SiteSourceHandoffScope {
		if pending, err := saasSiteAliasPending(ctx, tx, resource); err != nil || pending {
			return none, "", errors.Join(api.ErrActivationBusy, err)
		}
		if err := s.checkSourceMySQLBinding(ctx, tx, key, site, spec.SourceMySQL); err != nil {
			return none, "", err
		}
	}
	if db := site.Config.String("databaseId"); db != "" {
		if pending, err := databaseMutationPending(ctx, tx, db); err != nil {
			return none, "", err
		} else if pending {
			return none, "", api.ErrActivationBusy
		}
	}
	baseline := []any{spec, resource, site.Config.String("configHash"), site.Config.String("saasPolicyDigest"),
		site.Config.String("saasTLSFingerprint"), site.Config.String("domains"), site.Config.String("instanceId"), site.Config.String("databaseId"), archive}
	if scope == api.SiteSourceHandoffScope {
		baseline = append(baseline, tombstone)
	}
	aliases, err := readSaaSAliasPlan(ctx, tx, key, resource)
	if err != nil {
		return none, "", err
	}
	if scope == api.SiteSourceHandoffScope {
		if digest, ok := aliases.PortableDomainDigest(site.Config.String("domains")); !ok || digest != spec.HandoffDomains {
			return none, "", api.ErrActivationConflict
		}
	}
	if len(aliases.Bindings) != 0 {
		baseline = append(baseline, aliases)
	}
	raw, _ := json.Marshal(baseline)
	return site, security.Hash(string(raw)), nil
}

func (s *Store) checkSourceMySQLBinding(ctx context.Context, tx *sql.Tx, key api.ActivationKey, site model.Resource, binding api.MySQLHandoffSourceBinding) error {
	if binding == (api.MySQLHandoffSourceBinding{}) {
		if site.Config.Bool("saasMySQLMessages") || site.Config.String("databaseId") != "" {
			return api.ErrActivationConflict
		}
		return nil
	}
	if !binding.Valid() || site.Config.String("databaseId") != binding.Database || site.Config.Bool("saasMySQLMessages") != binding.Messages {
		return api.ErrActivationConflict
	}
	owner := api.ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site}
	db, err := s.saasDedicatedDatabaseTx(ctx, tx, owner, site.ID)
	if err != nil || db.ID != binding.Database || db.Revision != binding.Version ||
		db.Config.String("instanceId") != binding.Instance || db.Config.Bool("saasMySQLMessages") != binding.Messages {
		return errors.Join(api.ErrActivationConflict, err)
	}
	if pending, err := databaseMigrationPending(ctx, tx, site.ID); err != nil {
		return err
	} else if pending {
		return api.ErrActivationBusy
	}
	return nil
}

func (s *Store) SiteLifecycleBaseline(ctx context.Context, key api.ActivationKey, resource, scope string, spec api.SiteLifecycleSpec) (model.Resource, string, error) {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return model.Resource{}, "", err
	}
	defer tx.Rollback()
	return s.lifecycleBaseline(ctx, tx, key, resource, scope, spec, "")
}

func (s *Store) IssueSiteLifecycleConfirmation(ctx context.Context, key api.ActivationKey, resource, scope string, spec api.SiteLifecycleSpec, observed string, authorize func() bool) (api.SiteLifecycleConfirmation, error) {
	var out api.SiteLifecycleConfirmation
	if authorize == nil || !authorize() {
		return out, api.ErrActivationDenied
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	if _, err := readSiteLifecycle(ctx, tx, key, resource, scope); !errors.Is(err, api.ErrActivationMissing) {
		if err == nil {
			err = api.ErrActivationConflict
		}
		return out, err
	}
	site, digest, err := s.lifecycleBaseline(ctx, tx, key, resource, scope, spec, "")
	if err != nil {
		return out, err
	}
	if digest != observed {
		return out, api.ErrActivationConflict
	}
	token, expiry := security.ID(), time.Now().UTC().Add(3*time.Minute)
	if _, err := tx.ExecContext(ctx, `DELETE FROM saas_site_lifecycle_confirmations WHERE expires_at<=? OR (node_id=? AND principal=? AND request_id=?)`,
		time.Now().Unix(), key.Node, key.Principal, key.Request); err != nil {
		return out, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO saas_site_lifecycle_confirmations VALUES(?,?,?,?,?,?,?,?,?)`,
		security.Hash(token), key.Node, key.Principal, key.Site, key.Request, resource, siteLifecycleOperation(scope), digest, expiry.Unix()); err != nil {
		return out, err
	}
	if !authorize() {
		return out, api.ErrActivationDenied
	}
	out = api.SiteLifecycleConfirmation{Node: key.Node, Site: key.Site, Request: key.Request, Confirmation: token, Expires: expiry.Format(time.RFC3339), Database: "none"}
	if site.Config.String("databaseId") != "" {
		out.Database = "retained"
	}
	return out, tx.Commit()
}

func sourceHandoffTombstone(ctx context.Context, tx *sql.Tx, key api.ActivationKey, resource string, spec api.SiteLifecycleSpec) (string, error) {
	key.Request = spec.Recycle
	row, err := readSiteLifecycle(ctx, tx, key, resource, api.SiteRecycleScope)
	if err != nil || row.State != "recorded" || row.Backup == nil || row.Backup.SHA256 != spec.Archive {
		return "", api.ErrActivationConflict
	}
	return row.ingress, nil
}

func siteLifecycleTask(ctx context.Context, tx *sql.Tx, site model.Resource, key api.ActivationKey, scope string, spec api.SiteLifecycleSpec, grant api.ProvisionGrant) (model.Operation, error) {
	op := model.Operation{Name: siteLifecycleOperation(scope), Resource: site, Params: model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request,
		"saasCertificate": grant.Fingerprint, "saasCertificateExpiry": grant.Expires, "saasManifest": spec.Manifest, "saasRecycleRequest": spec.Recycle, "saasArchiveSHA": spec.Archive,
	}}
	if scope == api.SiteSourceHandoffScope || scope == api.SiteRestoreScope {
		tombstone, err := sourceHandoffTombstone(ctx, tx, key, site.ID, spec)
		if err != nil {
			return model.Operation{}, err
		}
		op.Params["saasExpectedTombstone"] = tombstone
	}
	if scope == api.SiteSourceHandoffScope {
		if spec.HandoffDomains != "" {
			op.Params["saasSourceDomainsSHA"] = spec.HandoffDomains
		}
		op.Params["saasTargetNode"] = spec.TargetNode
		op.Params["saasTargetRequest"] = spec.TargetRequest
		spec.SourceMySQL.PutParams(op.Params)
		if spec.SourceMySQL.Valid() {
			var name string
			if err := tx.QueryRowContext(ctx, `SELECT database_name FROM database_bindings WHERE resource_id=? AND instance_id=? AND imported=0`,
				spec.SourceMySQL.Database, spec.SourceMySQL.Instance).Scan(&name); err != nil {
				return model.Operation{}, err
			}
			op.Params["saasSourceDatabaseName"] = name
		}
	}
	return op, nil
}

func (s *Store) SubmitSiteLifecycle(ctx context.Context, key api.ActivationKey, resource, scope string, spec api.SiteLifecycleSpec, confirmation string, grant api.ProvisionGrant, ip string, authorize func() bool) (api.SiteLifecycleReceipt, error) {
	var out api.SiteLifecycleReceipt
	if !spec.Valid(key, scope) || authorize == nil || !authorize() {
		return out, api.ErrActivationDenied
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	row, err := readSiteLifecycle(ctx, tx, key, resource, scope)
	if err == nil {
		if row.SiteLifecycleSpec != spec {
			return out, api.ErrActivationConflict
		}
		// Authenticated status must observe the actual entrance before reporting success.
		if row.State == "recorded" {
			row.State = "reconcile"
			row.SQLite, row.MySQLAttestation, row.SealedAt = nil, nil, ""
		}
		return row.SiteLifecycleReceipt, nil
	}
	if !errors.Is(err, api.ErrActivationMissing) {
		return out, err
	}
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_site_lifecycle_requests WHERE node_id=? AND principal=? AND request_id=?)`,
		key.Node, key.Principal, key.Request).Scan(&exists); err != nil {
		return out, err
	}
	if exists {
		return out, api.ErrActivationConflict
	}
	site, digest, err := s.lifecycleBaseline(ctx, tx, key, resource, scope, spec, "")
	if err != nil {
		return out, err
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `DELETE FROM saas_site_lifecycle_confirmations WHERE token_hash=? AND node_id=? AND principal=? AND site_id=? AND request_id=?
 AND resource_id=? AND operation=? AND baseline_sha=? AND expires_at>?`, security.Hash(confirmation), key.Node, key.Principal, key.Site, key.Request, resource, siteLifecycleOperation(scope), digest, time.Now().Unix())); err != nil {
		return out, err
	}
	op, err := siteLifecycleTask(ctx, tx, site, key, scope, spec, grant)
	if err != nil {
		return out, err
	}
	var bypass string
	if scope != api.SiteRecycleScope {
		bypass = resource
	}
	t, err := s.enqueueTxWithHolds(tx, op, "", "", bypass, "")
	if err != nil {
		return out, err
	}
	raw, _ := json.Marshal(spec)
	if _, err := tx.ExecContext(ctx, `INSERT INTO saas_site_lifecycle_requests (node_id,principal,site_id,request_id,resource_id,task_id,operation,spec)
 VALUES(?,?,?,?,?,?,?,?)`, key.Node, key.Principal, key.Site, key.Request, resource, t.ID, op.Name, string(raw)); err != nil {
		return out, err
	}
	if scope == api.SiteRecycleScope {
		if _, err := tx.ExecContext(ctx, `INSERT INTO saas_site_lifecycle_holds VALUES(?,?,?,?)`, resource, site.Config.String("databaseId"), t.ID, t.ID); err != nil {
			return out, err
		}
	} else if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_site_lifecycle_holds SET current_task=? WHERE resource_id=? AND current_task=recycle_task`, t.ID, resource)); err != nil {
		return out, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM saas_site_lifecycle_confirmations WHERE resource_id=?`, resource); err != nil {
		return out, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES(?,?,?,?)`, "saas."+scope+".submit", resource, ip, Now()); err != nil {
		return out, err
	}
	if !authorize() {
		return out, api.ErrActivationDenied
	}
	return api.SiteLifecycleReceipt{Node: key.Node, Site: key.Site, Request: key.Request, Task: t.ID, State: "queued", SiteLifecycleSpec: spec, CanCancel: true}, tx.Commit()
}

func releaseSiteLifecycleHold(ctx context.Context, tx *sql.Tx, resource, task, scope string, restored bool) error {
	if scope == api.SiteRecycleScope || restored {
		return activationWriteOne(tx.ExecContext(ctx, `DELETE FROM saas_site_lifecycle_holds WHERE resource_id=? AND current_task=?`, resource, task))
	}
	return activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_site_lifecycle_holds SET current_task=recycle_task WHERE resource_id=? AND current_task=?`, resource, task))
}

func (s *Store) CancelSiteLifecycle(ctx context.Context, key api.ActivationKey, resource, scope, ip string, authorize func() bool) (api.SiteLifecycleReceipt, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return api.SiteLifecycleReceipt{}, err
	}
	defer tx.Rollback()
	row, err := readSiteLifecycle(ctx, tx, key, resource, scope)
	if err != nil {
		return row.SiteLifecycleReceipt, err
	}
	if row.CanCancel {
		if err := releaseSiteLifecycleHold(ctx, tx, resource, row.Task, scope, false); err != nil {
			return row.SiteLifecycleReceipt, err
		}
	}
	if err := s.cancelQueuedSaaSTask(ctx, tx, row.Task, resource, siteLifecycleOperation(scope), "saas."+scope+".cancel", row.State, row.started, ip, authorize); err != nil {
		return row.SiteLifecycleReceipt, err
	}
	row.State, row.CanCancel = "cancelled", false
	return row.SiteLifecycleReceipt, nil
}

func (s *Store) ContinueSiteLifecycle(ctx context.Context, key api.ActivationKey, resource, scope string, grant api.ProvisionGrant, ip string, authorize func() bool) (api.SiteLifecycleReceipt, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return api.SiteLifecycleReceipt{}, err
	}
	defer tx.Rollback()
	row, err := readSiteLifecycle(ctx, tx, key, resource, scope)
	if err != nil {
		return row.SiteLifecycleReceipt, err
	}
	if !row.CanContinue {
		return row.SiteLifecycleReceipt, api.ErrActivationConflict
	}
	if authorize == nil || !authorize() {
		return row.SiteLifecycleReceipt, api.ErrActivationDenied
	}
	site, _, err := s.lifecycleBaseline(ctx, tx, key, resource, scope, row.SiteLifecycleSpec, row.Task)
	if err != nil {
		return row.SiteLifecycleReceipt, err
	}
	op, err := siteLifecycleTask(ctx, tx, site, key, scope, row.SiteLifecycleSpec, grant)
	if err != nil {
		return row.SiteLifecycleReceipt, err
	}
	var saved string
	var previous model.Operation
	if err := tx.QueryRowContext(ctx, `SELECT payload FROM tasks WHERE id=? AND resource_id=? AND operation=?`, row.Task, resource, op.Name).Scan(&saved); err != nil ||
		s.decode(saved, &previous) != nil || !sameSiteLifecycleTask(previous, site, key, scope, row.SiteLifecycleSpec) ||
		!sameSourceHandoffTaskBinding(previous, op) {
		return row.SiteLifecycleReceipt, api.ErrActivationConflict
	}
	for _, lock := range s.taskKeys(tx, op) {
		var pending bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_resource_locks l JOIN tasks t ON t.id=l.task_id WHERE l.resource_key=? AND t.state IN ('queued','running') AND t.id<>?)`, lock, row.Task).Scan(&pending); err != nil {
			return row.SiteLifecycleReceipt, err
		}
		if pending {
			return row.SiteLifecycleReceipt, api.ErrActivationBusy
		}
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state='queued',error='',payload=?,updated_at=? WHERE id=? AND state='interrupted'`, s.encode(op), Now(), row.Task)); err != nil {
		return row.SiteLifecycleReceipt, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES(?,?,?,?)`, "saas."+scope+".continue", resource, ip, Now()); err != nil {
		return row.SiteLifecycleReceipt, err
	}
	if !authorize() {
		return row.SiteLifecycleReceipt, api.ErrActivationDenied
	}
	row.State, row.CanContinue, row.CanCancel = "queued", false, !row.started
	return row.SiteLifecycleReceipt, tx.Commit()
}

func sameSiteLifecycleTask(op model.Operation, site model.Resource, key api.ActivationKey, scope string, spec api.SiteLifecycleSpec) bool {
	p := op.Params
	if op.Name != siteLifecycleOperation(scope) || op.Resource.ID != site.ID || op.Resource.Kind != site.Kind || op.Resource.Revision != site.Revision ||
		SitePolicyVersion(op.Resource) != SitePolicyVersion(site) || SitePolicyMode(op.Resource) != SitePolicyMode(site) ||
		p.String("saasNode") != key.Node || p.String("saasPrincipal") != key.Principal || p.String("saasSite") != key.Site || p.String("saasRequest") != key.Request ||
		p.String("saasManifest") != spec.Manifest || p.String("saasRecycleRequest") != spec.Recycle || p.String("saasArchiveSHA") != spec.Archive ||
		p.String("saasTargetNode") != spec.TargetNode || p.String("saasTargetRequest") != spec.TargetRequest ||
		p.String("saasSourceDomainsSHA") != spec.HandoffDomains || api.SourceMySQLBinding(p) != spec.SourceMySQL || op.Resource.Config.Bool("saasMySQLMessages") != site.Config.Bool("saasMySQLMessages") {
		return false
	}
	for _, k := range []string{"saasManagedRevision", "configHash", "saasPolicyDigest", "saasTLSFingerprint", "domains", "instanceId", "databaseId"} {
		if op.Resource.Config.String(k) != site.Config.String(k) {
			return false
		}
	}
	return true
}

func sameSourceHandoffTaskBinding(a, b model.Operation) bool {
	return a.Params.String("saasExpectedTombstone") == b.Params.String("saasExpectedTombstone") &&
		a.Params.String("saasSourceDatabaseName") == b.Params.String("saasSourceDatabaseName")
}

func (s *Store) validateSiteLifecycle(ctx context.Context, tx *sql.Tx, key api.ActivationKey, task model.Task, op model.Operation, scope string) (siteLifecycleRow, error) {
	row, err := readSiteLifecycle(ctx, tx, key, op.Resource.ID, scope)
	if err != nil || row.Task != task.ID || row.State != "running" || !row.started || task.ResourceID != op.Resource.ID || task.Operation != op.Name {
		return row, api.ErrActivationConflict
	}
	site, _, err := s.lifecycleBaseline(ctx, tx, key, op.Resource.ID, scope, row.SiteLifecycleSpec, row.Task)
	if err != nil || !sameSiteLifecycleTask(op, site, key, scope, row.SiteLifecycleSpec) {
		return row, api.ErrActivationConflict
	}
	if scope == api.SiteSourceHandoffScope {
		expected, err := siteLifecycleTask(ctx, tx, site, key, scope, row.SiteLifecycleSpec, api.ProvisionGrant{})
		if err != nil || !sameSourceHandoffTaskBinding(expected, op) {
			return row, api.ErrActivationConflict
		}
	}
	return row, nil
}

func (s *Store) ValidateSiteLifecycle(ctx context.Context, key api.ActivationKey, task model.Task, op model.Operation, scope string) error {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = s.validateSiteLifecycle(ctx, tx, key, task, op, scope)
	return err
}

func (s *Store) CompleteSiteLifecycle(ctx context.Context, key api.ActivationKey, task model.Task, op model.Operation, scope string, result model.Config, authorize func() bool) error {
	if authorize == nil || !authorize() {
		return api.ErrActivationDenied
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	row, err := s.validateSiteLifecycle(ctx, tx, key, task, op, scope)
	if err != nil {
		return err
	}
	returned := result.String("state")
	final := "succeeded"
	var arch, ingress, created, mysqlProof string
	var size int
	if scope == api.SiteSourceHandoffScope && row.SourceMySQL.Valid() {
		var proof api.MySQLHandoffAttestation
		mysqlProof = result.String("mysql_attestation")
		ingress = op.Params.String("saasExpectedTombstone")
		if returned != "sealed" || json.Unmarshal([]byte(mysqlProof), &proof) != nil ||
			!api.ValidateMySQLSourceHandoffResult(key, row.SiteLifecycleSpec, ingress, proof) {
			return api.ErrActivationConflict
		}
		arch, size, created = proof.Payload.SHA256, int(proof.Payload.Bytes), proof.SealedAt
	} else if scope == api.SiteSourceHandoffScope {
		payload, err := api.ValidateSourceHandoffResult(key, row.SiteLifecycleSpec, op.Params.String("saasExpectedTombstone"), result)
		if err != nil {
			return err
		}
		arch, size, created, ingress = payload.SHA256, int(payload.Bytes), result.String("sealed_at"), result.String("entrance_sha256")
	} else {
		state, original := "recycled", key.Request
		if scope == api.SiteRestoreScope {
			state, original = "restored", row.Recycle
		}
		arch, ingress, created, size = result.String("sha256"), result.String("config_hash"), result.String("created_at"), result.Int("bytes")
		if _, err := time.Parse(time.RFC3339Nano, created); err != nil || !activationDigest.MatchString(arch) || !activationDigest.MatchString(ingress) || size <= 0 ||
			result.String("request_id") != key.Request || result.String("recycle_request_id") != original ||
			result.String("installed_revision") != row.Stopped.Installed || result.String("manifest_sha256") != row.Manifest ||
			scope == api.SiteRestoreScope && arch != row.Archive {
			return api.ErrActivationConflict
		}
		if returned == "rolled_back" {
			final = "failed"
		} else if returned != state {
			return api.ErrActivationConflict
		}
		if scope == api.SiteRecycleScope && returned == "rolled_back" || scope == api.SiteRestoreScope && returned == "restored" {
			if ingress != op.Resource.Config.String("configHash") {
				return api.ErrActivationConflict
			}
		}
		if returned == "rolled_back" || scope == api.SiteRestoreScope {
			if err := releaseSiteLifecycleHold(ctx, tx, op.Resource.ID, row.Task, scope, returned == "restored"); err != nil {
				return err
			}
		}
	}
	if final == "succeeded" {
		if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_site_lifecycle_requests SET archive_sha=?,archive_bytes=?,archive_created=?,ingress_sha=? WHERE task_id=? AND archive_sha=''`,
			arch, size, created, ingress, row.Task)); err != nil {
			return err
		}
		if mysqlProof != "" {
			if _, err := tx.ExecContext(ctx, `INSERT INTO saas_source_mysql_handoff_proofs (task_id,attestation) VALUES(?,?)`, row.Task, mysqlProof); err != nil {
				return err
			}
		}
	}
	now := Now()
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state=?,updated_at=? WHERE id=? AND resource_id=? AND operation=? AND state='running'`, final, now, row.Task, op.Resource.ID, op.Name)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES(?,?,'local-task',?)`, "saas."+scope+"."+returned, op.Resource.ID, now); err != nil {
		return err
	}
	if !authorize() {
		return api.ErrActivationDenied
	}
	return tx.Commit()
}

func (s *Store) ReadSiteLifecycle(ctx context.Context, key api.ActivationKey, resource, scope string) (api.SiteLifecycleReceipt, model.Operation, string, error) {
	var op model.Operation
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return api.SiteLifecycleReceipt{}, op, "", err
	}
	defer tx.Rollback()
	row, err := readSiteLifecycle(ctx, tx, key, resource, scope)
	if err != nil || row.State != "recorded" {
		return row.SiteLifecycleReceipt, op, "", err
	}
	var latest string
	err = tx.QueryRowContext(ctx, `SELECT l.task_id FROM saas_site_lifecycle_requests l JOIN tasks t ON t.id=l.task_id
 WHERE l.resource_id=? AND t.state='succeeded' ORDER BY l.rowid DESC LIMIT 1`, resource).Scan(&latest)
	if err != nil {
		return row.SiteLifecycleReceipt, op, "", err
	}
	if latest != row.Task {
		row.State = "superseded"
		return row.SiteLifecycleReceipt, op, "", nil
	}
	var held string
	err = tx.QueryRowContext(ctx, `SELECT current_task FROM saas_site_lifecycle_holds WHERE resource_id=?`, resource).Scan(&held)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return row.SiteLifecycleReceipt, op, "", err
	}
	if scope != api.SiteRestoreScope && held != row.Task || scope == api.SiteRestoreScope && held != "" {
		row.State = "reconcile"
		return row.SiteLifecycleReceipt, op, "", nil
	}
	site, err := s.activationResource(ctx, tx, resource)
	if err != nil {
		return row.SiteLifecycleReceipt, op, "", err
	}
	var saved string
	if err := tx.QueryRowContext(ctx, `SELECT payload FROM tasks WHERE id=?`, row.Task).Scan(&saved); err != nil || s.decode(saved, &op) != nil {
		return row.SiteLifecycleReceipt, op, "", api.ErrActivationConflict
	}
	if !sameSiteLifecycleTask(op, site, key, scope, row.SiteLifecycleSpec) {
		row.State = "superseded"
		return row.SiteLifecycleReceipt, model.Operation{}, "", nil
	}
	if scope == api.SiteSourceHandoffScope {
		if err := s.checkSourceMySQLBinding(ctx, tx, key, site, row.SourceMySQL); err != nil {
			return api.SiteLifecycleReceipt{}, model.Operation{}, "", err
		}
		expected, err := siteLifecycleTask(ctx, tx, site, key, scope, row.SiteLifecycleSpec, api.ProvisionGrant{})
		if err != nil || row.ingress != expected.Params.String("saasExpectedTombstone") || !sameSourceHandoffTaskBinding(expected, op) {
			return row.SiteLifecycleReceipt, model.Operation{}, "", api.ErrActivationConflict
		}
	}
	return row.SiteLifecycleReceipt, op, row.ingress, nil
}

// SiteLifecycleRegistration is a bounded inventory projection. It cannot
// verify that Nginx currently serves the recorded state.
func (s *Store) SiteLifecycleRegistration(ctx context.Context, resource string) (string, error) {
	var current, recycle, taskState, archive, operation string
	err := s.DB.QueryRowContext(ctx, `SELECT h.current_task,h.recycle_task,COALESCE(t.state,''),COALESCE(l.archive_sha,''),COALESCE(l.operation,'')
 FROM saas_site_lifecycle_holds h LEFT JOIN saas_site_lifecycle_requests l ON l.resource_id=h.resource_id AND l.task_id=h.current_task
 LEFT JOIN tasks t ON t.id=l.task_id AND t.resource_id=h.resource_id AND t.operation=l.operation WHERE h.resource_id=?`, resource).
		Scan(&current, &recycle, &taskState, &archive, &operation)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	switch {
	case operation == saasSourceHandoffOperation:
		if taskState == "succeeded" && activationDigest.MatchString(archive) {
			return "source_handoff_recorded", nil
		}
		return "source_handoff_pending", nil
	case current != recycle:
		return "restore_pending", nil
	case taskState == "succeeded" && activationDigest.MatchString(archive):
		return "recycle_recorded", nil
	default:
		return "recycle_pending", nil
	}
}
