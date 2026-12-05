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

const saasDatabaseMigrationCleanupOperation = "dbadmin.saas-migrate-cleanup-job"

func (s *Store) migrateV19() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`
CREATE TABLE IF NOT EXISTS saas_database_move_cleanups (
 task_id TEXT PRIMARY KEY REFERENCES saas_database_mutations(task_id),
 move_task TEXT NOT NULL REFERENCES saas_database_moves(task_id),
 active_instance TEXT NOT NULL, active_version INTEGER NOT NULL, source_version INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS saas_database_move_cleanups_move ON saas_database_move_cleanups(move_task);
DROP VIEW IF EXISTS saas_database_move_reservations;
CREATE VIEW saas_database_move_reservations AS
 SELECT m.database_id,d.target_instance AS instance_id,d.target_name AS name,d.target_account AS account,0 AS retired
 FROM saas_database_moves d JOIN saas_database_mutations m ON m.task_id=d.task_id LEFT JOIN tasks t ON t.id=d.task_id
 WHERE m.result_version=0 AND (t.id IS NULL OR t.state IN ('queued','running','interrupted') OR t.state='cancelled' AND m.started)
 UNION ALL
 SELECT m.database_id,d.source_instance,d.source_name,d.source_account,1
 FROM saas_database_moves d JOIN saas_database_mutations m ON m.task_id=d.task_id
 WHERE m.result_version>0 AND NOT EXISTS (
 SELECT 1 FROM saas_database_move_cleanups c JOIN saas_database_mutations u ON u.task_id=c.task_id
 JOIN tasks t ON t.id=c.task_id AND t.operation=u.operation AND t.state='succeeded'
 WHERE c.move_task=d.task_id AND u.operation='dbadmin.saas-migrate-cleanup-job' AND u.database_id=m.database_id AND u.result_version>0
 );
PRAGMA user_version=19;`)
	if err != nil {
		return err
	}
	return tx.Commit()
}

type SaaSMigrationSource struct {
	Task, Request, Name, Instance string
	ActiveInstance                string
	SourceVersion, ActiveVersion  int
	Backup                        saasintegration.DatabaseArtifact
}

func (b SaaSMigrationSource) baseline(site, db model.Resource) string {
	raw, _ := json.Marshal(b)
	return security.Hash("opsview/saas/database-move-cleanup/v1:" + saasDatabaseRecycleBaselineHash(site, db) + ":" + string(raw))
}

func (m SaaSMigrationSource) receipt(row saasintegration.DatabaseTaskReceipt) saasintegration.DatabaseMigrationCleanupReceipt {
	return saasintegration.DatabaseMigrationCleanupReceipt{DatabaseTaskReceipt: row, MoveRequest: m.Request, SourceName: m.Name, SourceInstance: m.Instance, ActiveInstance: m.ActiveInstance}
}

func (s *Store) migrationSource(ctx context.Context, tx *sql.Tx, key saasintegration.ActivationKey, resource, db string, spec saasintegration.DatabaseMigrationCleanupPreviewSpec) (SaaSMigrationSource, error) {
	var src SaaSMigrationSource
	old := key
	old.Request = spec.MoveRequest
	row, err := saasDatabaseMutationRecord(ctx, tx, old)
	if err != nil {
		return src, err
	}
	if row.operation != saasDatabaseMigrationOperation || row.State != "succeeded" || row.Site != key.Site || row.siteResource != resource || row.database != db ||
		!row.Backup.Valid() || row.Backup.SHA256 != spec.ArchiveSHA256 {
		return src, saasintegration.ErrActivationConflict
	}
	m, err := saasDatabaseMoveRecord(ctx, tx, row.Task)
	if err != nil {
		return src, err
	}
	return SaaSMigrationSource{Task: row.Task, Request: old.Request, Name: m.SourceName, Instance: m.Source, Backup: *row.Backup}, nil
}

func (s *Store) saasMigrationCleanupAvailable(ctx context.Context, tx *sql.Tx, key saasintegration.ActivationKey, resource string,
	spec saasintegration.DatabaseMigrationCleanupPreviewSpec, instances []string, available bool) (site, db model.Resource, src SaaSMigrationSource, err error) {
	if !spec.Valid(key.Request) {
		err = saasintegration.ErrActivationConflict
		return
	}
	if available {
		site, db, err = s.saasDatabaseRecycleAvailable(ctx, tx, key, resource, spec.Version, spec.Stopped, false)
	} else {
		site, db, err = s.saasDatabaseRecycleBaseline(ctx, tx, key, resource, spec.Version, spec.Stopped, false)
	}
	if err != nil {
		return
	}
	src, err = s.migrationSource(ctx, tx, key, resource, db.ID, spec)
	if err != nil {
		return
	}
	src.ActiveInstance = db.Config.String("instanceId")
	if !slices.Contains(instances, src.Instance) || !slices.Contains(instances, src.ActiveInstance) {
		err = saasintegration.ErrActivationMissing
		return
	}
	if src.Instance == src.ActiveInstance && src.Name == db.Name {
		err = saasintegration.ErrActivationConflict
		return
	}
	var cleaned bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_database_move_cleanups c JOIN saas_database_mutations m ON m.task_id=c.task_id
 WHERE c.move_task=? AND m.result_version>0)`, src.Task).Scan(&cleaned)
	if err != nil {
		return
	}
	if cleaned {
		err = saasintegration.ErrActivationConflict
		return
	}
	for _, instance := range []struct {
		id  string
		rev *int
	}{{src.Instance, &src.SourceVersion}, {src.ActiveInstance, &src.ActiveVersion}} {
		err = tx.QueryRowContext(ctx, `SELECT revision FROM resources WHERE id=? AND kind='instance'`, instance.id).Scan(instance.rev)
		if err != nil {
			return
		}
		_, err = s.saasProvisionInstance(ctx, tx, instance.id, "mysql", *instance.rev)
		if errors.Is(err, saasintegration.ErrProvisionPreflight) {
			err = saasintegration.ErrActivationConflict
		}
		if err != nil {
			return
		}
		if available {
			var busy bool
			busy, err = databaseMigrationPending(ctx, tx, instance.id)
			if err != nil {
				return
			}
			if !busy {
				err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_resource_locks l JOIN tasks t ON t.id=l.task_id
 WHERE l.resource_key=? AND t.state IN ('queued','running'))`, instance.id).Scan(&busy)
				if err != nil {
					return
				}
			}
			if busy {
				err = saasintegration.ErrActivationBusy
				return
			}
		}
	}
	return
}

func (s *Store) SaaSMigrationCleanupBaseline(ctx context.Context, key saasintegration.ActivationKey, resource string,
	spec saasintegration.DatabaseMigrationCleanupPreviewSpec, instances []string) (site, db model.Resource, src SaaSMigrationSource, err error) {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return
	}
	defer tx.Rollback()
	site, db, src, err = s.saasMigrationCleanupAvailable(ctx, tx, key, resource, spec, instances, true)
	if err == nil {
		err = tx.Commit()
	}
	return
}

func (s *Store) IssueSaaSMigrationCleanupPreflight(ctx context.Context, key saasintegration.ActivationKey, resource string,
	spec saasintegration.DatabaseMigrationCleanupPreviewSpec, instances []string, observedSite, observedDB model.Resource, observedSource SaaSMigrationSource,
	proof string, authorized func() bool) (string, time.Time, error) {
	if !activationDigest.MatchString(proof) || authorized == nil || !authorized() {
		return "", time.Time{}, saasintegration.ErrActivationDenied
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", time.Time{}, err
	}
	defer tx.Rollback()
	site, db, src, err := s.saasMigrationCleanupAvailable(ctx, tx, key, resource, spec, instances, true)
	if err != nil {
		return "", time.Time{}, err
	}
	baseline := src.baseline(site, db)
	if baseline != observedSource.baseline(observedSite, observedDB) {
		return "", time.Time{}, saasintegration.ErrActivationConflict
	}
	token, expiry, err := issueSaaSDatabasePreflight(ctx, tx, key, resource, db.ID, baseline, proof)
	if err != nil {
		return "", time.Time{}, err
	}
	if !authorized() {
		return "", time.Time{}, saasintegration.ErrActivationDenied
	}
	return token, expiry, tx.Commit()
}

func (s *Store) SaaSDedicatedDatabaseMigrationCleanup(ctx context.Context, key saasintegration.ActivationKey, resource string, instances []string,
	action string, spec *saasintegration.DatabaseMigrationCleanupSpec, grant saasintegration.ProvisionGrant, ip string, authorized func() bool) (saasintegration.DatabaseMigrationCleanupReceipt, error) {
	var none saasintegration.DatabaseMigrationCleanupReceipt
	if !key.Valid() || authorized == nil || !authorized() {
		return none, saasintegration.ErrActivationDenied
	}
	var digest string
	if action == "submit" {
		if spec == nil || !spec.Valid(key.Request) {
			return none, saasintegration.ErrActivationConflict
		}
		bits, _ := json.Marshal(spec)
		digest = security.Hash(string(bits))
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return none, err
	}
	defer tx.Rollback()
	db, err := s.saasDedicatedDatabaseBindingTx(ctx, tx, saasintegration.ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site}, resource, true)
	if errors.Is(err, sql.ErrNoRows) {
		return none, saasintegration.ErrActivationMissing
	}
	if err != nil {
		return none, err
	}
	row, err := saasDatabaseMutationRecord(ctx, tx, key)
	if err == nil {
		if row.operation != saasDatabaseMigrationCleanupOperation || row.Site != key.Site || row.siteResource != resource || row.database != db.ID {
			if action == "submit" {
				return none, saasintegration.ErrActivationConflict
			}
			return none, saasintegration.ErrActivationMissing
		}
		var src SaaSMigrationSource
		err = tx.QueryRowContext(ctx, `SELECT m.request_id,d.source_name,d.source_instance,c.active_instance FROM saas_database_move_cleanups c
 JOIN saas_database_moves d ON d.task_id=c.move_task JOIN saas_database_mutations m ON m.task_id=d.task_id
 WHERE c.task_id=? AND m.node_id=? AND m.principal=? AND m.site_id=? AND m.site_resource=? AND m.database_id=?`,
			row.Task, key.Node, key.Principal, key.Site, resource, db.ID).Scan(&src.Request, &src.Name, &src.Instance, &src.ActiveInstance)
		if err != nil {
			return none, err
		}
		if !slices.Contains(instances, src.Instance) || !slices.Contains(instances, src.ActiveInstance) {
			return none, saasintegration.ErrActivationMissing
		}
		switch action {
		case "status":
			return src.receipt(row.DatabaseTaskReceipt), nil
		case "submit":
			if row.expected != digest {
				return none, saasintegration.ErrActivationConflict
			}
			return src.receipt(row.DatabaseTaskReceipt), nil
		case "continue":
			if !row.CanContinue || db.Revision != row.BaseVersion || db.Status != "ready" {
				return none, saasintegration.ErrActivationConflict
			}
			out, err := s.continueSaaSDatabaseRecycle(ctx, tx, key, row, grant, ip, authorized)
			return src.receipt(out), err
		case "cancel":
			if err := s.cancelQueuedSaaSTask(ctx, tx, row.Task, db.ID, row.operation, "saas."+saasintegration.DatabaseMigrationCleanupScope+".cancel", row.State, row.started, ip, authorized); err != nil {
				return none, err
			}
			row.State, row.CanCancel = "cancelled", false
			return src.receipt(row.DatabaseTaskReceipt), nil
		default:
			return none, saasintegration.ErrActivationConflict
		}
	}
	if !errors.Is(err, saasintegration.ErrActivationMissing) || action != "submit" {
		return none, err
	}
	site, db, src, err := s.saasMigrationCleanupAvailable(ctx, tx, key, resource, spec.DatabaseMigrationCleanupPreviewSpec, instances, true)
	if err != nil {
		return none, err
	}
	baseline := src.baseline(site, db)
	proof, err := saasDatabasePreflightProof(ctx, tx, key, resource, db.ID, baseline, spec.Token)
	if err != nil {
		return none, err
	}
	op := model.Operation{Name: saasDatabaseMigrationCleanupOperation,
		Resource: model.Resource{ID: db.ID, Name: db.Name, Kind: db.Kind, Revision: db.Revision, Config: model.Config{"instanceId": src.ActiveInstance}},
		Params: model.Config{"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request,
			"siteResource": resource, "siteVersion": site.Revision, "policyVersion": spec.Stopped.PolicyVersion, "installedRevision": spec.Stopped.Installed,
			"baseline": baseline, "expected": digest, "cleanupProof": proof, "moveTask": src.Task, "moveRequest": src.Request, "moveArchive": src.Backup.SHA256, "sourceInstance": src.Instance,
			"saasCertificate": grant.Fingerprint, "saasCertificateExpiry": grant.Expires}}
	task, err := s.enqueueTx(tx, op)
	if err != nil {
		return none, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO saas_database_mutations(node_id,principal,site_id,request_id,site_resource,database_id,task_id,base_version,expected,target,operation)
 VALUES(?,?,?,?,?,?,?,?,?,'',?)`, key.Node, key.Principal, key.Site, key.Request, resource, db.ID, task.ID, db.Revision, digest, op.Name); err != nil {
		return none, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO saas_database_move_cleanups VALUES(?,?,?,?,?)`, task.ID, src.Task, src.ActiveInstance, src.ActiveVersion, src.SourceVersion); err != nil {
		return none, err
	}
	if err = activationWriteOne(tx.ExecContext(ctx, `DELETE FROM saas_database_recycle_preflights WHERE token_hash=? AND expires_at>?`, security.Hash(spec.Token), time.Now().Unix())); err != nil {
		return none, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES(?,?,?,?)`, "saas."+saasintegration.DatabaseMigrationCleanupScope+".submit", db.ID, ip, Now()); err != nil {
		return none, err
	}
	if !authorized() {
		return none, saasintegration.ErrActivationDenied
	}
	return src.receipt(saasintegration.DatabaseTaskReceipt{Node: key.Node, Site: key.Site, Request: key.Request, Task: task.ID, BaseVersion: db.Revision, Version: db.Revision, State: "queued", CanCancel: true}), tx.Commit()
}

func (s *Store) saasMigrationCleanupTaskSite(ctx context.Context, tx *sql.Tx, key saasintegration.ActivationKey, row saasDatabaseMutationRow, op model.Operation) error {
	p := op.Params
	spec := saasintegration.DatabaseMigrationCleanupPreviewSpec{DatabaseRecyclePreviewSpec: saasintegration.DatabaseRecyclePreviewSpec{Version: row.BaseVersion,
		Stopped: saasintegration.SitePolicySpec{ResourceVersion: p.Int("siteVersion"), PolicyVersion: p.Int("policyVersion"), Installed: p.String("installedRevision"), Mode: "disabled"}},
		MoveRequest: p.String("moveRequest"), ArchiveSHA256: p.String("moveArchive")}
	site, db, src, err := s.saasMigrationCleanupAvailable(ctx, tx, key, row.siteResource, spec, []string{p.String("sourceInstance"), op.Resource.Config.String("instanceId")}, false)
	if err != nil {
		return err
	}
	var task, instance string
	var activeVersion, sourceVersion int
	err = tx.QueryRowContext(ctx, `SELECT move_task,active_instance,active_version,source_version FROM saas_database_move_cleanups WHERE task_id=?`, row.Task).
		Scan(&task, &instance, &activeVersion, &sourceVersion)
	if err != nil {
		return err
	}
	if src.Task != task || src.Task != p.String("moveTask") || src.Instance != p.String("sourceInstance") || src.ActiveInstance != instance || src.ActiveVersion != activeVersion ||
		src.SourceVersion != sourceVersion || op.Resource.Name != db.Name || db.ID != row.database || row.expected != p.String("expected") ||
		!activationDigest.MatchString(p.String("cleanupProof")) || src.baseline(site, db) != p.String("baseline") {
		return saasintegration.ErrActivationConflict
	}
	return nil
}

func (s *Store) CompleteSaaSMigrationCleanup(ctx context.Context, t model.Task, op model.Operation, key saasintegration.ActivationKey, result model.Config, authorized func() bool) error {
	if op.Name != saasDatabaseMigrationCleanupOperation || result.String("state") != "ready" || result.String("request_id") != key.Request ||
		result.String("move_request_id") != op.Params.String("moveRequest") || authorized == nil || !authorized() {
		return saasintegration.ErrActivationDenied
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	db, err := s.validateSaaSDatabaseMutation(ctx, tx, t, op, key)
	if err != nil {
		return err
	}
	if err = activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state='succeeded',error='',updated_at=? WHERE id=? AND state='running'`, Now(), t.ID)); err != nil {
		return err
	}
	if err = activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_database_mutations SET result_version=?,blocker='' WHERE task_id=? AND result_version=0`, db.Revision, t.ID)); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES(?,?,'local-task',?)`, "saas."+saasintegration.DatabaseMigrationCleanupScope+".completed", db.ID, Now()); err != nil {
		return err
	}
	if !authorized() {
		return saasintegration.ErrActivationDenied
	}
	return tx.Commit()
}
