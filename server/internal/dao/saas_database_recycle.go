package dao

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/security"
)

func (s *Store) migrateV17() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`CREATE TABLE IF NOT EXISTS saas_database_recycle_preflights (
 token_hash TEXT PRIMARY KEY, node_id TEXT NOT NULL, principal TEXT NOT NULL, site_id TEXT NOT NULL, request_id TEXT NOT NULL,
 site_resource TEXT NOT NULL, database_id TEXT NOT NULL, baseline_sha256 TEXT NOT NULL, executor_proof TEXT NOT NULL, expires_at INTEGER NOT NULL
 );
 CREATE INDEX IF NOT EXISTS saas_database_recycle_preflight_expiry ON saas_database_recycle_preflights(expires_at);
 CREATE INDEX IF NOT EXISTS saas_database_recycle_site ON saas_database_mutations(site_resource) WHERE operation='dbadmin.saas-recycle-job';
 PRAGMA user_version=17;`)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func managedRecycleHolds(ctx context.Context, q queryRower, resource string) (bool, error) {
	var held bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_database_mutations m
 LEFT JOIN tasks t ON t.id=m.task_id LEFT JOIN resources d ON d.id=m.database_id
 WHERE m.operation='dbadmin.saas-recycle-job' AND (m.database_id=? OR m.site_resource=?) AND
 ((m.result_version=0 AND (t.id IS NULL OR t.state IN ('queued','running','interrupted') OR t.state='cancelled' AND m.started))
 OR (m.result_version>0 AND d.status IN ('recycled','purged'))))`, resource, resource).Scan(&held)
	return held, err
}

func fenceSaaSDatabaseRecycle(ctx context.Context, q queryRower, resource string) error {
	if err := fenceSaaSReleaseReclaim(ctx, q, resource, ""); err != nil {
		return err
	}
	if moving, err := databaseMigrationPending(ctx, q, resource); err != nil {
		return err
	} else if moving {
		return saasintegration.ErrActivationBusy
	}
	held, err := managedRecycleHolds(ctx, q, resource)
	if err != nil {
		return err
	}
	if held {
		return saasintegration.ErrActivationBusy
	}
	return nil
}

func saasDatabaseRecycleBaselineHash(site, db model.Resource) string {
	b, _ := json.Marshal(struct {
		Site, Database, Nginx, MySQL, Installed, Ingress, Policy string
		SiteVersion, PolicyVersion, DatabaseVersion              int
	}{site.ID, db.ID, site.Config.String("instanceId"), db.Config.String("instanceId"), site.Config.String("saasManagedRevision"),
		site.Config.String("configHash"), site.Config.String("saasPolicyDigest"), site.Revision, SitePolicyVersion(site), db.Revision})
	return security.Hash(string(b))
}

// IssueSaaSDatabaseRecyclePreflight seals a recently checked site and
// database for the same owner/request. Only the one-time token leaves the
// panel. Re-read the baseline after the potentially long live check.
func (s *Store) IssueSaaSDatabaseRecyclePreflight(ctx context.Context, key saasintegration.ActivationKey, observedSite, observedDB model.Resource, proof string, authorized func() bool) (string, time.Time, error) {
	if !activationDigest.MatchString(proof) || authorized == nil || !authorized() {
		return "", time.Time{}, saasintegration.ErrActivationDenied
	}
	stopped := saasintegration.SitePolicySpec{ResourceVersion: observedSite.Revision, PolicyVersion: SitePolicyVersion(observedSite),
		Installed: observedSite.Config.String("saasManagedRevision"), Mode: SitePolicyMode(observedSite)}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", time.Time{}, err
	}
	defer tx.Rollback()
	site, db, err := s.saasDatabaseRecycleAvailable(ctx, tx, key, observedSite.ID, observedDB.Revision, stopped, false)
	if err != nil {
		return "", time.Time{}, err
	}
	baseline := saasDatabaseRecycleBaselineHash(site, db)
	if baseline != saasDatabaseRecycleBaselineHash(observedSite, observedDB) {
		return "", time.Time{}, saasintegration.ErrActivationConflict
	}
	token, expiry, err := issueSaaSDatabasePreflight(ctx, tx, key, site.ID, db.ID, baseline, proof)
	if err != nil {
		return "", time.Time{}, err
	}
	if !authorized() {
		return "", time.Time{}, saasintegration.ErrActivationDenied
	}
	return token, expiry, tx.Commit()
}

func issueSaaSDatabasePreflight(ctx context.Context, tx *sql.Tx, key saasintegration.ActivationKey, site, database, baseline, proof string) (string, time.Time, error) {
	now := time.Now()
	if _, err := tx.ExecContext(ctx, `DELETE FROM saas_database_recycle_preflights WHERE expires_at<=?`, now.Unix()); err != nil {
		return "", time.Time{}, err
	}
	var total, issued int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*),COALESCE(SUM(node_id=? AND principal=?),0) FROM saas_database_recycle_preflights`, key.Node, key.Principal).
		Scan(&total, &issued); err != nil {
		return "", time.Time{}, err
	}
	if total >= 2048 || issued >= 128 {
		return "", time.Time{}, saasintegration.ErrActivationBusy
	}
	token, expiry := security.ID(), now.Add(2*time.Minute).UTC().Truncate(time.Second)
	if _, err := tx.ExecContext(ctx, `INSERT INTO saas_database_recycle_preflights VALUES(?,?,?,?,?,?,?,?,?,?)`,
		security.Hash(token), key.Node, key.Principal, key.Site, key.Request, site, database, baseline, proof, expiry.Unix()); err != nil {
		return "", time.Time{}, err
	}
	return token, expiry, nil
}

func saasDatabaseRecycleProof(ctx context.Context, tx *sql.Tx, key saasintegration.ActivationKey, site, db model.Resource, token string) (string, error) {
	return saasDatabasePreflightProof(ctx, tx, key, site.ID, db.ID, saasDatabaseRecycleBaselineHash(site, db), token)
}

func saasDatabasePreflightProof(ctx context.Context, tx *sql.Tx, key saasintegration.ActivationKey, site, database, baseline, token string) (string, error) {
	if !key.Valid() || !(saasintegration.ActivationKey{Node: key.Node, Principal: key.Principal, Site: key.Site, Request: token}).Valid() {
		return "", saasintegration.ErrActivationConflict
	}
	var proof string
	err := tx.QueryRowContext(ctx, `SELECT executor_proof FROM saas_database_recycle_preflights
 WHERE token_hash=? AND node_id=? AND principal=? AND site_id=? AND request_id=? AND site_resource=? AND database_id=? AND baseline_sha256=? AND expires_at>?`,
		security.Hash(token), key.Node, key.Principal, key.Site, key.Request, site, database, baseline, time.Now().Unix()).Scan(&proof)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !activationDigest.MatchString(proof) {
		return "", saasintegration.ErrActivationConflict
	}
	return proof, err
}

// SaaSDatabaseRecycleBaseline binds the independently registered database to
// the exact installed revision and explicitly disabled ingress. Use it for
// local impact preflight; task submission must repeat these checks in its
// own transaction and the executor must verify the real installed state.
func (s *Store) SaaSDatabaseRecycleBaseline(ctx context.Context, key saasintegration.ActivationKey, resource string, dbVersion int, stopped saasintegration.SitePolicySpec) (site, db model.Resource, err error) {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return site, db, err
	}
	defer tx.Rollback()
	site, db, err = s.saasDatabaseRecycleAvailable(ctx, tx, key, resource, dbVersion, stopped, false)
	if err != nil {
		return model.Resource{}, model.Resource{}, err
	}
	if err := tx.Commit(); err != nil {
		return model.Resource{}, model.Resource{}, err
	}
	return site, db, nil
}

func (s *Store) saasDatabaseRecycleAvailable(ctx context.Context, tx *sql.Tx, key saasintegration.ActivationKey, resource string, dbVersion int, stopped saasintegration.SitePolicySpec, restore bool) (site, db model.Resource, err error) {
	site, db, err = s.saasDatabaseRecycleBaseline(ctx, tx, key, resource, dbVersion, stopped, restore)
	if err != nil {
		return model.Resource{}, model.Resource{}, err
	}
	if pending, err := databaseMutationPending(ctx, tx, db.ID); err != nil {
		return model.Resource{}, model.Resource{}, err
	} else if pending {
		return model.Resource{}, model.Resource{}, saasintegration.ErrActivationBusy
	}
	var occupied bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_resource_locks l JOIN tasks t ON t.id=l.task_id
 WHERE l.resource_key IN (?,?,?,?) AND t.state IN ('queued','running'))`, site.ID, site.Config.String("instanceId"), db.ID, db.Config.String("instanceId")).Scan(&occupied); err != nil {
		return model.Resource{}, model.Resource{}, err
	}
	if occupied {
		return model.Resource{}, model.Resource{}, saasintegration.ErrActivationBusy
	}
	return site, db, nil
}

func (s *Store) saasDatabaseRecycleBaseline(ctx context.Context, tx *sql.Tx, key saasintegration.ActivationKey, resource string, dbVersion int, stopped saasintegration.SitePolicySpec, restore bool) (site, db model.Resource, err error) {
	if !key.Valid() || dbVersion < 1 || !stopped.Valid() || stopped.Mode != "disabled" {
		return site, db, saasintegration.ErrActivationConflict
	}
	db, err = s.saasDedicatedDatabaseBindingTx(ctx, tx, saasintegration.ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site}, resource, restore)
	if errors.Is(err, sql.ErrNoRows) {
		return site, db, saasintegration.ErrActivationMissing
	}
	if err != nil {
		return site, db, err
	}
	if db.Revision != dbVersion || restore && db.Status != "recycled" {
		return site, db, saasintegration.ErrActivationConflict
	}
	site, err = s.sitePolicyTarget(ctx, tx, key, resource, stopped)
	if err != nil {
		return site, db, err
	}
	if site.Config.String("databaseId") != db.ID || SitePolicyMode(site) != "disabled" ||
		stopped.PolicyVersion < 2 || !activationDigest.MatchString(site.Config.String("saasPolicyDigest")) {
		return site, db, saasintegration.ErrActivationConflict
	}
	if pending, err := sitePolicyPending(ctx, tx, resource); err != nil {
		return site, db, err
	} else if pending {
		return site, db, saasintegration.ErrActivationBusy
	}
	if pending, err := activationPending(ctx, tx, resource); err != nil {
		return site, db, err
	} else if pending {
		return site, db, saasintegration.ErrActivationBusy
	}
	return site, db, nil
}

func (s *Store) SaaSDedicatedDatabaseRecycle(ctx context.Context, key saasintegration.ActivationKey, resource string, instances []string, action string, in *saasintegration.DatabaseRecycleSpec, grant saasintegration.ProvisionGrant, ip string, authorized func() bool) (saasintegration.DatabaseTaskReceipt, error) {
	var none saasintegration.DatabaseTaskReceipt
	if !key.Valid() || authorized == nil || !authorized() {
		return none, saasintegration.ErrActivationDenied
	}
	var digest string
	if action == "submit" {
		if in == nil || !in.Valid() {
			return none, saasintegration.ErrActivationConflict
		}
		b, _ := json.Marshal(in)
		digest = security.Hash(string(b))
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return none, err
	}
	defer tx.Rollback()
	db, err := s.saasDedicatedDatabaseBindingTx(ctx, tx, saasintegration.ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site}, resource, true)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !slices.Contains(instances, db.Config.String("instanceId")) {
		return none, saasintegration.ErrActivationMissing
	}
	if err != nil {
		return none, err
	}
	row, err := saasDatabaseMutationRecord(ctx, tx, key)
	if err == nil {
		if row.operation != saasDatabaseRecycleOperation || row.Site != key.Site || row.siteResource != resource || row.database != db.ID {
			if action == "submit" {
				return none, saasintegration.ErrActivationConflict
			}
			return none, saasintegration.ErrActivationMissing
		}
		switch action {
		case "submit":
			if row.expected != digest {
				return none, saasintegration.ErrActivationConflict
			}
			return row.DatabaseTaskReceipt, nil
		case "status":
			return row.DatabaseTaskReceipt, nil
		case "cancel":
			err := s.cancelQueuedSaaSTask(ctx, tx, row.Task, db.ID, row.operation, "saas.site.database.recycle.cancel", row.State, row.started, ip, authorized)
			if err != nil {
				return none, err
			}
			row.State, row.CanCancel = "cancelled", false
			return row.DatabaseTaskReceipt, nil
		case "continue":
			if !row.CanContinue || db.Status != "ready" || db.Revision != row.BaseVersion {
				return none, saasintegration.ErrActivationConflict
			}
			return s.continueSaaSDatabaseRecycle(ctx, tx, key, row, grant, ip, authorized)
		default:
			return none, saasintegration.ErrActivationConflict
		}
	}
	if !errors.Is(err, saasintegration.ErrActivationMissing) || action != "submit" {
		return none, err
	}
	site, db, err := s.saasDatabaseRecycleAvailable(ctx, tx, key, resource, in.Version, in.Stopped, false)
	if err != nil {
		return none, err
	}
	proof, err := saasDatabaseRecycleProof(ctx, tx, key, site, db, in.Token)
	if err != nil {
		return none, err
	}
	// The task keeps the proof and public resource revisions. Resolve all
	// internal resource configuration afresh at execution time.
	op := model.Operation{Name: saasDatabaseRecycleOperation,
		Resource: model.Resource{ID: db.ID, Name: db.Name, Kind: db.Kind, Revision: db.Revision, Config: model.Config{"instanceId": db.Config.String("instanceId")}},
		Params: model.Config{"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request,
			"siteResource": resource, "siteVersion": site.Revision, "policyVersion": in.Stopped.PolicyVersion, "installedRevision": in.Stopped.Installed,
			"baseline": saasDatabaseRecycleBaselineHash(site, db), "expected": digest, "recycleProof": proof,
			"saasCertificate": grant.Fingerprint, "saasCertificateExpiry": grant.Expires}}
	task, err := s.enqueueTx(tx, op)
	if err != nil {
		return none, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO saas_database_mutations(node_id,principal,site_id,request_id,site_resource,database_id,task_id,base_version,expected,target,operation)
 VALUES(?,?,?,?,?,?,?,?,?,'',?)`, key.Node, key.Principal, key.Site, key.Request, resource, db.ID, task.ID, db.Revision, digest, op.Name); err != nil {
		return none, err
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `DELETE FROM saas_database_recycle_preflights WHERE token_hash=? AND expires_at>?`, security.Hash(in.Token), time.Now().Unix())); err != nil {
		return none, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES('saas.site.database.recycle.submit',?,?,?)`, db.ID, ip, Now()); err != nil {
		return none, err
	}
	if !authorized() {
		return none, saasintegration.ErrActivationDenied
	}
	if err := tx.Commit(); err != nil {
		return none, err
	}
	return saasintegration.DatabaseTaskReceipt{Node: key.Node, Site: key.Site, Request: key.Request, Task: task.ID,
		BaseVersion: db.Revision, Version: db.Revision, State: "queued", CanCancel: true}, nil
}

func (s *Store) saasDatabaseRecycleTaskSite(ctx context.Context, tx *sql.Tx, key saasintegration.ActivationKey, row saasDatabaseMutationRow, op model.Operation) (model.Resource, error) {
	p := op.Params
	stop := saasintegration.SitePolicySpec{ResourceVersion: p.Int("siteVersion"), PolicyVersion: p.Int("policyVersion"), Installed: p.String("installedRevision"), Mode: "disabled"}
	site, db, err := s.saasDatabaseRecycleBaseline(ctx, tx, key, row.siteResource, row.BaseVersion, stop, false)
	if err != nil {
		return model.Resource{}, err
	}
	if db.ID != row.database || row.expected != p.String("expected") || !activationDigest.MatchString(p.String("recycleProof")) ||
		saasDatabaseRecycleBaselineHash(site, db) != p.String("baseline") {
		return model.Resource{}, saasintegration.ErrActivationConflict
	}
	return site, nil
}

func (s *Store) continueSaaSDatabaseRecycle(ctx context.Context, tx *sql.Tx, key saasintegration.ActivationKey, row saasDatabaseMutationRow, grant saasintegration.ProvisionGrant, ip string, authorized func() bool) (saasintegration.DatabaseTaskReceipt, error) {
	var none saasintegration.DatabaseTaskReceipt
	var payload string
	if err := tx.QueryRowContext(ctx, `SELECT payload FROM tasks WHERE id=? AND resource_id=? AND operation=? AND state=?`,
		row.Task, row.database, row.operation, row.State).Scan(&payload); err != nil {
		return none, err
	}
	var op model.Operation
	if err := s.decode(payload, &op); err != nil || op.Name != row.operation || op.Resource.ID != row.database || op.Resource.Revision != row.BaseVersion ||
		op.Params.String("siteResource") != row.siteResource || op.Params.String("saasNode") != key.Node || op.Params.String("saasPrincipal") != key.Principal ||
		op.Params.String("saasSite") != key.Site || op.Params.String("saasRequest") != key.Request {
		return none, saasintegration.ErrActivationConflict
	}
	if row.operation == saasDatabaseMigrationCleanupOperation {
		if err := s.saasMigrationCleanupTaskSite(ctx, tx, key, row, op); err != nil {
			return none, err
		}
	} else if row.operation == saasDatabaseMigrationOperation {
		if _, err := s.saasDatabaseMigrationTaskSite(ctx, tx, key, row, op); err != nil {
			return none, err
		}
	} else if usesRecycledDatabase(row.operation) {
		if _, err := s.saasDatabaseRestoreTaskSite(ctx, tx, key, row, op); err != nil {
			return none, err
		}
	} else if _, err := s.saasDatabaseRecycleTaskSite(ctx, tx, key, row, op); err != nil {
		return none, err
	}
	var inUse bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_resource_locks original JOIN task_resource_locks active ON original.resource_key=active.resource_key
 JOIN tasks t ON t.id=active.task_id WHERE original.task_id=? AND t.state IN ('queued','running'))`, row.Task).Scan(&inUse); err != nil {
		return none, err
	}
	if inUse {
		return none, saasintegration.ErrActivationBusy
	}
	op.Params["saasCertificate"], op.Params["saasCertificateExpiry"] = grant.Fingerprint, grant.Expires
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state='queued',error='',updated_at=?,payload=? WHERE id=? AND state=?`, Now(), s.encode(op), row.Task, row.State)); err != nil {
		return none, err
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_database_mutations SET blocker='' WHERE task_id=? AND result_version=0`, row.Task)); err != nil {
		return none, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES(?,?,?,?)`, "saas."+databaseTaskScope(row.operation)+".continue", row.database, ip, Now()); err != nil {
		return none, err
	}
	if !authorized() {
		return none, saasintegration.ErrActivationDenied
	}
	if err := tx.Commit(); err != nil {
		return none, err
	}
	row.State, row.Blocker, row.CanCancel, row.CanContinue = "queued", "", !row.started, false
	return row.DatabaseTaskReceipt, nil
}
