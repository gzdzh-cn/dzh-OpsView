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

const saasDatabaseMigrationOperation = "dbadmin.saas-migrate-job"

func (s *Store) migrateV18() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`
CREATE TABLE IF NOT EXISTS saas_database_moves(
 task_id TEXT PRIMARY KEY REFERENCES saas_database_mutations(task_id),
 source_instance TEXT NOT NULL, source_version INTEGER NOT NULL, source_name TEXT NOT NULL, source_account TEXT NOT NULL,
 target_instance TEXT NOT NULL, target_version INTEGER NOT NULL, target_name TEXT NOT NULL, target_account TEXT NOT NULL,
 target_label TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS saas_database_moves_source ON saas_database_moves(source_instance,source_name);
CREATE INDEX IF NOT EXISTS saas_database_moves_target ON saas_database_moves(target_instance,target_name);
CREATE VIEW IF NOT EXISTS saas_database_move_reservations AS
 SELECT m.database_id,d.target_instance AS instance_id,d.target_name AS name,d.target_account AS account,0 AS retired
 FROM saas_database_moves d JOIN saas_database_mutations m ON m.task_id=d.task_id LEFT JOIN tasks t ON t.id=d.task_id
 WHERE m.result_version=0 AND (t.id IS NULL OR t.state IN ('queued','running','interrupted') OR t.state='cancelled' AND m.started)
 UNION ALL
 SELECT m.database_id,d.source_instance,d.source_name,d.source_account,1
 FROM saas_database_moves d JOIN saas_database_mutations m ON m.task_id=d.task_id
 WHERE m.result_version>0;
CREATE TRIGGER IF NOT EXISTS saas_database_move_reserve_insert BEFORE INSERT ON database_bindings WHEN EXISTS(
 SELECT 1 FROM saas_database_move_reservations r WHERE r.instance_id=NEW.instance_id
 AND (r.name=NEW.database_name COLLATE NOCASE OR r.account=NEW.account_name COLLATE NOCASE)
 AND (r.retired OR r.database_id!=NEW.resource_id))
 BEGIN SELECT RAISE(ABORT,'SaaS database migration reserves this schema or account'); END;
CREATE TRIGGER IF NOT EXISTS saas_database_move_reserve_update BEFORE UPDATE ON database_bindings WHEN EXISTS(
 SELECT 1 FROM saas_database_move_reservations r WHERE r.instance_id=NEW.instance_id
 AND (r.name=NEW.database_name COLLATE NOCASE OR r.account=NEW.account_name COLLATE NOCASE)
 AND (r.retired OR r.database_id!=NEW.resource_id))
 BEGIN SELECT RAISE(ABORT,'SaaS database migration reserves this schema or account'); END;
PRAGMA user_version=18;`)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func databaseMigrationPending(ctx context.Context, q queryRower, resource string) (bool, error) {
	var pending bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_database_moves d
 JOIN saas_database_mutations m ON m.task_id=d.task_id LEFT JOIN tasks t ON t.id=d.task_id
 WHERE ? IN (m.database_id,m.site_resource,d.source_instance,d.target_instance)
 AND m.result_version=0 AND (t.id IS NULL OR t.state IN ('queued','running','interrupted') OR t.state='cancelled' AND m.started))
 OR EXISTS(SELECT 1 FROM saas_database_move_cleanups c JOIN saas_database_moves d ON d.task_id=c.move_task
 JOIN saas_database_mutations m ON m.task_id=c.task_id LEFT JOIN tasks t ON t.id=c.task_id
 WHERE ? IN (m.database_id,m.site_resource,d.source_instance,c.active_instance)
 AND m.result_version=0 AND (t.id IS NULL OR t.state IN ('queued','running','interrupted') OR t.state='cancelled' AND m.started))`, resource, resource).Scan(&pending)
	return pending, err
}

func hasSaaSMigratedBinding(ctx context.Context, q queryRower, resource string) (bool, error) {
	var migrated bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_database_mutations
 WHERE database_id=? AND operation=? AND result_version>0)`, resource, saasDatabaseMigrationOperation).Scan(&migrated)
	return migrated, err
}

func fenceSaaSMigratedBinding(ctx context.Context, q queryRower, resource string) error {
	if held, err := hasSaaSMigratedBinding(ctx, q, resource); err != nil {
		return err
	} else if held {
		return errors.New("该数据库属于 SaaS 迁库绑定，请通过对应的受管数据库操作处理")
	}
	return nil
}

func retiredMigrationInstance(ctx context.Context, q queryRower, resource string) (bool, error) {
	var reserved bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_database_move_reservations WHERE instance_id=? AND retired=1)`, resource).Scan(&reserved)
	return reserved, err
}

type saasDatabaseMove struct {
	Source, Target                                              string
	SourceVersion, TargetVersion                                int
	SourceName, SourceAccount, TargetName, TargetAccount, Label string
}

func (m saasDatabaseMove) receipt(row saasintegration.DatabaseTaskReceipt) saasintegration.DatabaseMigrationReceipt {
	return saasintegration.DatabaseMigrationReceipt{DatabaseTaskReceipt: row, SourceInstance: m.Source, SourceName: m.SourceName, TargetInstance: m.Target, TargetName: m.TargetName}
}

func saasDatabaseMoveRecord(ctx context.Context, q queryRower, task string) (saasDatabaseMove, error) {
	var m saasDatabaseMove
	err := q.QueryRowContext(ctx, `SELECT source_instance,source_version,source_name,source_account,target_instance,target_version,target_name,target_account,target_label
 FROM saas_database_moves WHERE task_id=?`, task).Scan(&m.Source, &m.SourceVersion, &m.SourceName, &m.SourceAccount, &m.Target, &m.TargetVersion, &m.TargetName, &m.TargetAccount, &m.Label)
	return m, err
}

func saasDatabaseMoveBaseline(site, db model.Resource, m saasDatabaseMove) string {
	bits, _ := json.Marshal(m)
	return security.Hash("opsview/saas/database-move/v1:" + saasDatabaseRecycleBaselineHash(site, db) + ":" + string(bits))
}

func (s *Store) saasDatabaseMoveTarget(ctx context.Context, tx *sql.Tx, key saasintegration.ActivationKey, db model.Resource,
	target string, targetVersion int, label string, admitted bool) (saasDatabaseMove, error) {
	m := saasDatabaseMove{Source: db.Config.String("instanceId"), Target: target, TargetVersion: targetVersion, SourceName: db.Name, SourceAccount: db.Config.String("username"), Label: label}
	m.TargetName, m.TargetAccount = saasintegration.MigrationDatabaseNames(key.Site, label, key.Request)
	if m.TargetName == "" || m.Source == target && m.SourceName == m.TargetName {
		return m, saasintegration.ErrActivationConflict
	}
	if err := tx.QueryRowContext(ctx, `SELECT revision FROM resources WHERE id=? AND kind='instance'`, m.Source).Scan(&m.SourceVersion); err != nil {
		return m, err
	}
	for _, i := range []struct {
		id      string
		version int
	}{{m.Source, m.SourceVersion}, {m.Target, m.TargetVersion}} {
		if _, err := s.saasProvisionInstance(ctx, tx, i.id, "mysql", i.version); err != nil {
			if errors.Is(err, saasintegration.ErrProvisionPreflight) {
				return m, saasintegration.ErrActivationConflict
			}
			return m, err
		}
	}
	var occupied bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM database_bindings WHERE instance_id=?
 AND (database_name=? COLLATE NOCASE OR account_name=? COLLATE NOCASE))
 OR EXISTS(SELECT 1 FROM saas_database_move_reservations WHERE instance_id=?
 AND (name=? COLLATE NOCASE OR account=? COLLATE NOCASE) AND (retired=1 OR database_id!=? OR NOT ?))`,
		target, m.TargetName, m.TargetAccount, target, m.TargetName, m.TargetAccount, db.ID, admitted).Scan(&occupied)
	if err != nil {
		return m, err
	}
	if occupied {
		return m, saasintegration.ErrActivationConflict
	}
	return m, nil
}

func (s *Store) saasDatabaseMoveAvailable(ctx context.Context, tx *sql.Tx, key saasintegration.ActivationKey, resource string, spec saasintegration.DatabaseMigrationPreviewSpec, instances []string) (site, db model.Resource, m saasDatabaseMove, err error) {
	if !spec.Valid(key.Site, key.Request) {
		return site, db, m, saasintegration.ErrActivationConflict
	}
	site, db, err = s.saasDatabaseRecycleAvailable(ctx, tx, key, resource, spec.Version, spec.Stopped, false)
	if err != nil {
		return
	}
	if !slices.Contains(instances, db.Config.String("instanceId")) || !slices.Contains(instances, spec.TargetInstance) {
		return site, db, m, saasintegration.ErrActivationMissing
	}
	m, err = s.saasDatabaseMoveTarget(ctx, tx, key, db, spec.TargetInstance, spec.TargetVersion, spec.TargetLabel, false)
	if err != nil {
		return
	}
	for _, id := range []string{m.Source, m.Target} {
		if pending, e := databaseMigrationPending(ctx, tx, id); e != nil {
			return site, db, m, e
		} else if pending {
			return site, db, m, saasintegration.ErrActivationBusy
		}
	}
	var occupied bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_resource_locks l JOIN tasks t ON t.id=l.task_id
 WHERE l.resource_key=? AND t.state IN ('queued','running'))`, m.Target).Scan(&occupied)
	if err == nil && occupied {
		err = saasintegration.ErrActivationBusy
	}
	return
}

func (s *Store) SaaSDatabaseMigrationBaseline(ctx context.Context, key saasintegration.ActivationKey, resource string, spec saasintegration.DatabaseMigrationPreviewSpec, instances []string) (site, db model.Resource, baseline string, err error) {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return
	}
	defer tx.Rollback()
	site, db, m, err := s.saasDatabaseMoveAvailable(ctx, tx, key, resource, spec, instances)
	if err != nil {
		return site, db, "", err
	}
	return site, db, saasDatabaseMoveBaseline(site, db, m), tx.Commit()
}

func (s *Store) IssueSaaSDatabaseMigrationPreflight(ctx context.Context, key saasintegration.ActivationKey, resource string, spec saasintegration.DatabaseMigrationPreviewSpec, instances []string, baseline, proof string, authorized func() bool) (string, time.Time, error) {
	if !activationDigest.MatchString(proof) || authorized == nil || !authorized() {
		return "", time.Time{}, saasintegration.ErrActivationDenied
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", time.Time{}, err
	}
	defer tx.Rollback()
	site, db, m, err := s.saasDatabaseMoveAvailable(ctx, tx, key, resource, spec, instances)
	if err != nil {
		return "", time.Time{}, err
	}
	if saasDatabaseMoveBaseline(site, db, m) != baseline {
		return "", time.Time{}, saasintegration.ErrActivationConflict
	}
	token, expires, err := issueSaaSDatabasePreflight(ctx, tx, key, resource, db.ID, baseline, proof)
	if err != nil {
		return "", time.Time{}, err
	}
	if !authorized() {
		return "", time.Time{}, saasintegration.ErrActivationDenied
	}
	return token, expires, tx.Commit()
}

func (s *Store) SaaSDedicatedDatabaseMigration(ctx context.Context, key saasintegration.ActivationKey, resource string, instances []string, action string,
	spec *saasintegration.DatabaseMigrationSpec, grant saasintegration.ProvisionGrant, ip string, authorized func() bool) (saasintegration.DatabaseMigrationReceipt, error) {
	var none saasintegration.DatabaseMigrationReceipt
	if !key.Valid() || authorized == nil || !authorized() {
		return none, saasintegration.ErrActivationDenied
	}
	var digest string
	if action == "submit" {
		if spec == nil || !spec.Valid(key.Site, key.Request) {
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
		if row.operation != saasDatabaseMigrationOperation || row.Site != key.Site || row.siteResource != resource || row.database != db.ID {
			if action == "submit" {
				return none, saasintegration.ErrActivationConflict
			}
			return none, saasintegration.ErrActivationMissing
		}
		m, err := saasDatabaseMoveRecord(ctx, tx, row.Task)
		if err != nil {
			return none, err
		}
		if !slices.Contains(instances, m.Source) || !slices.Contains(instances, m.Target) {
			return none, saasintegration.ErrActivationMissing
		}
		switch action {
		case "status":
			return m.receipt(row.DatabaseTaskReceipt), nil
		case "submit":
			if row.expected != digest {
				return none, saasintegration.ErrActivationConflict
			}
			return m.receipt(row.DatabaseTaskReceipt), nil
		case "continue":
			if !row.CanContinue || db.Revision != row.BaseVersion || db.Status != "ready" {
				return none, saasintegration.ErrActivationConflict
			}
			out, err := s.continueSaaSDatabaseRecycle(ctx, tx, key, row, grant, ip, authorized)
			return m.receipt(out), err
		case "cancel":
			if err := s.cancelQueuedSaaSTask(ctx, tx, row.Task, db.ID, row.operation, "saas.site.database.migrate.cancel", row.State, row.started, ip, authorized); err != nil {
				return none, err
			}
			row.State, row.CanCancel = "cancelled", false
			return m.receipt(row.DatabaseTaskReceipt), nil
		default:
			return none, saasintegration.ErrActivationConflict
		}
	}
	if !errors.Is(err, saasintegration.ErrActivationMissing) || action != "submit" {
		return none, err
	}
	site, db, m, err := s.saasDatabaseMoveAvailable(ctx, tx, key, resource, spec.DatabaseMigrationPreviewSpec, instances)
	if err != nil {
		return none, err
	}
	baseline := saasDatabaseMoveBaseline(site, db, m)
	proof, err := saasDatabasePreflightProof(ctx, tx, key, resource, db.ID, baseline, spec.Token)
	if err != nil {
		return none, err
	}
	op := model.Operation{Name: saasDatabaseMigrationOperation,
		Resource: model.Resource{ID: db.ID, Name: db.Name, Kind: db.Kind, Revision: db.Revision, Config: model.Config{"instanceId": m.Source}},
		Params: model.Config{"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request,
			"siteResource": resource, "siteVersion": site.Revision, "policyVersion": spec.Stopped.PolicyVersion, "installedRevision": spec.Stopped.Installed,
			"baseline": baseline, "expected": digest, "moveProof": proof, "targetInstance": m.Target, "targetVersion": m.TargetVersion, "targetLabel": m.Label,
			"saasCertificate": grant.Fingerprint, "saasCertificateExpiry": grant.Expires}}
	task, err := s.enqueueTx(tx, op)
	if err != nil {
		return none, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO saas_database_mutations(node_id,principal,site_id,request_id,site_resource,database_id,task_id,base_version,expected,target,operation)
 VALUES(?,?,?,?,?,?,?,?,?,'',?)`, key.Node, key.Principal, key.Site, key.Request, resource, db.ID, task.ID, db.Revision, digest, op.Name); err != nil {
		return none, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO saas_database_moves VALUES(?,?,?,?,?,?,?,?,?,?)`, task.ID, m.Source, m.SourceVersion, m.SourceName, m.SourceAccount, m.Target, m.TargetVersion, m.TargetName, m.TargetAccount, m.Label); err != nil {
		return none, err
	}
	if err = activationWriteOne(tx.ExecContext(ctx, `DELETE FROM saas_database_recycle_preflights WHERE token_hash=? AND expires_at>?`, security.Hash(spec.Token), time.Now().Unix())); err != nil {
		return none, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES('saas.site.database.migrate.submit',?,?,?)`, db.ID, ip, Now()); err != nil {
		return none, err
	}
	if !authorized() {
		return none, saasintegration.ErrActivationDenied
	}
	return m.receipt(saasintegration.DatabaseTaskReceipt{Node: key.Node, Site: key.Site, Request: key.Request, Task: task.ID, BaseVersion: db.Revision, Version: db.Revision, State: "queued", CanCancel: true}), tx.Commit()
}

func (s *Store) saasDatabaseMigrationTaskSite(ctx context.Context, tx *sql.Tx, key saasintegration.ActivationKey, row saasDatabaseMutationRow, op model.Operation) (saasDatabaseMove, error) {
	var none saasDatabaseMove
	p := op.Params
	stop := saasintegration.SitePolicySpec{ResourceVersion: p.Int("siteVersion"), PolicyVersion: p.Int("policyVersion"), Installed: p.String("installedRevision"), Mode: "disabled"}
	site, db, err := s.saasDatabaseRecycleBaseline(ctx, tx, key, row.siteResource, row.BaseVersion, stop, false)
	if err != nil {
		return none, err
	}
	m, err := saasDatabaseMoveRecord(ctx, tx, row.Task)
	if err != nil {
		return none, err
	}
	target, err := s.saasDatabaseMoveTarget(ctx, tx, key, db, p.String("targetInstance"), p.Int("targetVersion"), p.String("targetLabel"), true)
	if err != nil || m != target || m.Source != op.Resource.Config.String("instanceId") || db.Name != op.Resource.Name ||
		db.ID != row.database || row.expected != p.String("expected") || !activationDigest.MatchString(p.String("moveProof")) || saasDatabaseMoveBaseline(site, db, m) != p.String("baseline") {
		return none, saasintegration.ErrActivationConflict
	}
	return m, nil
}

func (s *Store) CompleteSaaSDatabaseMigration(ctx context.Context, t model.Task, op model.Operation, key saasintegration.ActivationKey, result model.Config, artifact *saasintegration.DatabaseArtifact, authorized func() bool) error {
	if op.Name != saasDatabaseMigrationOperation || result.String("state") != "ready" || result.String("request_id") != key.Request || !artifact.Valid() || authorized == nil || !authorized() {
		return saasintegration.ErrActivationDenied
	}
	switch result.String("privilege") {
	case "readonly", "readwrite", "admin":
	default:
		return saasintegration.ErrActivationConflict
	}
	if result.String("encoding") == "" || result.String("collation") == "" {
		return saasintegration.ErrActivationConflict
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
	m, err := saasDatabaseMoveRecord(ctx, tx, t.ID)
	if err != nil {
		return err
	}
	if result.String("target_instance_id") != m.Target || result.String("target_name") != m.TargetName {
		return saasintegration.ErrActivationConflict
	}
	db.Config["instanceId"], db.Config["username"], db.Config["owner"] = m.Target, m.TargetAccount, m.TargetAccount
	db.Config["saasMigrationRequest"], db.Config["saasMigrationLabel"] = key.Request, m.Label
	db.Config["encoding"], db.Config["collation"], db.Config["privilege"] = result.String("encoding"), result.String("collation"), result.String("privilege")
	if err = activationWriteOne(tx.ExecContext(ctx, `UPDATE database_bindings SET instance_id=?,database_name=?,account_name=?
 WHERE resource_id=? AND instance_id=? AND database_name=? AND account_name=? AND imported=0`, m.Target, m.TargetName, m.TargetAccount, db.ID, m.Source, m.SourceName, m.SourceAccount)); err != nil {
		return err
	}
	if err = activationWriteOne(tx.ExecContext(ctx, `UPDATE resources SET name=?,revision=revision+1,config=?,updated_at=? WHERE id=? AND revision=?`,
		m.TargetName, s.encode(db.Config), Now(), db.ID, db.Revision)); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO saas_database_backup_artifacts VALUES(?,?,?,?)`, t.ID, artifact.SHA256, artifact.Bytes, artifact.CreatedAt); err != nil {
		return err
	}
	if err = activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state='succeeded',error='',updated_at=? WHERE id=? AND state='running'`, Now(), t.ID)); err != nil {
		return err
	}
	if err = activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_database_mutations SET result_version=?,blocker='' WHERE task_id=? AND result_version=0`, db.Revision+1, t.ID)); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES('saas.site.database.migrate.completed',?,'local-task',?)`, db.ID, Now()); err != nil {
		return err
	}
	if !authorized() {
		return saasintegration.ErrActivationDenied
	}
	return tx.Commit()
}
