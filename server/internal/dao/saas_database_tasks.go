package dao

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"slices"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

const (
	saasDatabaseGrantOperation    = "dbadmin.saas-grant-job"
	saasDatabaseRotationOperation = "dbadmin.saas-rotate-job"
	saasDatabaseBackupOperation   = "dbadmin.saas-backup-job"
	saasDatabaseRecycleOperation  = "dbadmin.saas-recycle-job"
)

func (s *Store) migrateV14() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`
CREATE TABLE IF NOT EXISTS saas_database_grants(
 node_id TEXT NOT NULL, principal TEXT NOT NULL, site_id TEXT NOT NULL, request_id TEXT NOT NULL,
 site_resource TEXT NOT NULL, database_id TEXT NOT NULL, task_id TEXT NOT NULL UNIQUE, base_version INTEGER NOT NULL,
 expected TEXT NOT NULL, target TEXT NOT NULL, result_version INTEGER NOT NULL DEFAULT 0,
 started INTEGER NOT NULL DEFAULT 0, blocker TEXT NOT NULL DEFAULT '',
 PRIMARY KEY(node_id,principal,request_id)
);
CREATE INDEX IF NOT EXISTS saas_database_grants_database ON saas_database_grants(database_id);
PRAGMA user_version=14;`); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) migrateV15() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`
CREATE TABLE IF NOT EXISTS saas_database_mutations(
 node_id TEXT NOT NULL, principal TEXT NOT NULL, site_id TEXT NOT NULL, request_id TEXT NOT NULL,
 site_resource TEXT NOT NULL, database_id TEXT NOT NULL, task_id TEXT NOT NULL UNIQUE, base_version INTEGER NOT NULL,
 expected TEXT NOT NULL, target TEXT NOT NULL, result_version INTEGER NOT NULL DEFAULT 0,
 started INTEGER NOT NULL DEFAULT 0, blocker TEXT NOT NULL DEFAULT '', operation TEXT NOT NULL,
 PRIMARY KEY(node_id,principal,request_id)
);
CREATE INDEX IF NOT EXISTS saas_database_mutations_database ON saas_database_mutations(database_id);
INSERT OR IGNORE INTO saas_database_mutations SELECT *, 'dbadmin.saas-grant-job' FROM saas_database_grants;
DROP TABLE saas_database_grants;
CREATE TABLE IF NOT EXISTS saas_database_rotation_secrets(
 task_id TEXT PRIMARY KEY REFERENCES saas_database_mutations(task_id),
 credential TEXT NOT NULL
);
PRAGMA user_version=15;`); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) migrateV16() error {
	_, err := s.DB.Exec(`
CREATE TABLE IF NOT EXISTS saas_database_backup_artifacts(
 task_id TEXT PRIMARY KEY REFERENCES saas_database_mutations(task_id),
 sha256 TEXT NOT NULL, bytes INTEGER NOT NULL, created_at TEXT NOT NULL
);
PRAGMA user_version=16;`)
	return err
}

type saasDatabaseMutationRow struct {
	saasintegration.DatabaseTaskReceipt
	siteResource, database, expected, operation string
	started                                     bool
}

func saasDatabaseMutationRecord(ctx context.Context, q queryRower, key saasintegration.ActivationKey) (saasDatabaseMutationRow, error) {
	out := saasDatabaseMutationRow{DatabaseTaskReceipt: saasintegration.DatabaseTaskReceipt{Node: key.Node, Request: key.Request}}
	var result int
	var artifact saasintegration.DatabaseArtifact
	err := q.QueryRowContext(ctx, `SELECT g.site_id,g.site_resource,g.database_id,g.task_id,g.base_version,g.expected,g.target,
 g.result_version,g.started,g.blocker,g.operation,COALESCE(t.state,'interrupted'),
 COALESCE(b.sha256,''),COALESCE(b.bytes,0),COALESCE(b.created_at,'') FROM saas_database_mutations g LEFT JOIN tasks t
 ON t.id=g.task_id AND t.resource_id=g.database_id AND t.operation=g.operation LEFT JOIN saas_database_backup_artifacts b ON b.task_id=g.task_id
 WHERE g.node_id=? AND g.principal=? AND g.request_id=?`,
		key.Node, key.Principal, key.Request).Scan(&out.Site, &out.siteResource, &out.database, &out.Task, &out.BaseVersion,
		&out.expected, &out.Level, &result, &out.started, &out.Blocker, &out.operation, &out.State, &artifact.SHA256, &artifact.Bytes, &artifact.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return out, saasintegration.ErrActivationMissing
	}
	out.Version = out.BaseVersion
	if result > 0 && out.State == "succeeded" {
		out.Version = result
		if out.operation == saasDatabaseBackupOperation || out.operation == saasDatabaseRecycleOperation || out.operation == saasDatabaseMigrationOperation {
			out.Backup = &artifact
		}
	}
	out.CanContinue = out.State == "interrupted" || out.State == "cancelled" && out.started
	out.CanCancel = out.State == "queued" && !out.started
	return out, err
}

func databaseMutationPending(ctx context.Context, q queryRower, database string) (bool, error) {
	var pending bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_database_mutations g LEFT JOIN tasks t ON t.id=g.task_id
 WHERE g.database_id=? AND g.result_version=0 AND (t.id IS NULL OR t.state IN ('queued','running','interrupted')
 OR t.state='cancelled' AND g.started))`, database).Scan(&pending)
	return pending, err
}

func fenceSaaSDatabaseMutation(ctx context.Context, q queryRower, database string) error {
	pending, err := databaseMutationPending(ctx, q, database)
	if err != nil {
		return err
	}
	if pending {
		return errors.New("该数据库有待核对的 SaaS 任务，请先处理原请求")
	}
	if moving, err := databaseMigrationPending(ctx, q, database); err != nil {
		return err
	} else if moving {
		return errors.New("该资源有待核对的 SaaS 迁库任务，请先处理原请求")
	}
	if held, err := managedRecycleHolds(ctx, q, database); err != nil {
		return err
	} else if held {
		return errors.New("关联 SaaS 专属库有回收记录，请先核对原任务或恢复本站数据库")
	}
	return nil
}

func (s *Store) SaaSDedicatedDatabaseGrant(ctx context.Context, key saasintegration.ActivationKey, resource string, instances []string, action string, in *saasintegration.DatabaseGrantSpec, grant saasintegration.ProvisionGrant, ip string, authorized func() bool) (saasintegration.DatabaseTaskReceipt, error) {
	return s.saasDedicatedDatabaseMutation(ctx, key, resource, instances, action, saasDatabaseGrantOperation, in, grant, ip, authorized)
}

func (s *Store) SaaSDedicatedDatabaseRotation(ctx context.Context, key saasintegration.ActivationKey, resource string, instances []string, action string, in *saasintegration.DatabaseGrantSpec, grant saasintegration.ProvisionGrant, ip string, authorized func() bool) (saasintegration.DatabaseTaskReceipt, error) {
	return s.saasDedicatedDatabaseMutation(ctx, key, resource, instances, action, saasDatabaseRotationOperation, in, grant, ip, authorized)
}

func (s *Store) SaaSDedicatedDatabaseBackup(ctx context.Context, key saasintegration.ActivationKey, resource string, instances []string, action string, in *saasintegration.DatabaseGrantSpec, grant saasintegration.ProvisionGrant, ip string, authorized func() bool) (saasintegration.DatabaseTaskReceipt, error) {
	return s.saasDedicatedDatabaseMutation(ctx, key, resource, instances, action, saasDatabaseBackupOperation, in, grant, ip, authorized)
}

func (s *Store) saasDedicatedDatabaseMutation(ctx context.Context, key saasintegration.ActivationKey, resource string, instances []string, action, operation string, in *saasintegration.DatabaseGrantSpec, grant saasintegration.ProvisionGrant, ip string, authorized func() bool) (saasintegration.DatabaseTaskReceipt, error) {
	var none saasintegration.DatabaseTaskReceipt
	if !key.Valid() || authorized == nil || !authorized() || action == "submit" && (in == nil || operation == saasDatabaseGrantOperation && !in.Valid() ||
		operation != saasDatabaseGrantOperation && (in.Version < 1 || in.Expected != "" || in.Level != "")) {
		return none, saasintegration.ErrActivationDenied
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return none, err
	}
	defer tx.Rollback()
	db, err := s.saasDedicatedDatabaseTx(ctx, tx, saasintegration.ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site}, resource)
	instance := db.Config.String("instanceId")
	if errors.Is(err, sql.ErrNoRows) || err == nil && !slices.Contains(instances, instance) {
		return none, saasintegration.ErrActivationMissing
	}
	if err != nil {
		return none, err
	}
	row, err := saasDatabaseMutationRecord(ctx, tx, key)
	if err == nil {
		if row.operation != operation || row.Site != key.Site || row.siteResource != resource || row.database != db.ID {
			if action == "submit" {
				return none, saasintegration.ErrActivationConflict
			}
			return none, saasintegration.ErrActivationMissing
		}
		switch action {
		case "submit":
			if in.Version != row.BaseVersion || in.Expected != row.expected || in.Level != row.Level {
				return none, saasintegration.ErrActivationConflict
			}
			return row.DatabaseTaskReceipt, nil
		case "status":
			return row.DatabaseTaskReceipt, nil
		case "cancel":
			if row.CanCancel && operation == saasDatabaseRotationOperation {
				if err := activationWriteOne(tx.ExecContext(ctx, `DELETE FROM saas_database_rotation_secrets WHERE task_id=?`, row.Task)); err != nil {
					return none, err
				}
			}
			err := s.cancelQueuedSaaSTask(ctx, tx, row.Task, db.ID, operation, "saas."+databaseTaskScope(operation)+".cancel", row.State, row.started, ip, authorized)
			if err != nil {
				return none, err
			}
			row.State, row.CanCancel = "cancelled", false
			return row.DatabaseTaskReceipt, nil
		case "continue":
			if !row.CanContinue || db.Revision != row.BaseVersion {
				return none, saasintegration.ErrActivationConflict
			}
		default:
			return none, saasintegration.ErrActivationConflict
		}
	} else if !errors.Is(err, saasintegration.ErrActivationMissing) || action != "submit" {
		return none, err
	}
	if action == "submit" {
		pending, err := databaseMutationPending(ctx, tx, db.ID)
		if err != nil {
			return none, err
		}
		if pending {
			return none, saasintegration.ErrActivationBusy
		}
		if in.Version != db.Revision || db.Config.Bool("saasMySQLMessages") && operation == saasDatabaseGrantOperation {
			return none, saasintegration.ErrActivationConflict
		}
	}
	var inUse bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_resource_locks l JOIN tasks t ON t.id=l.task_id
 WHERE l.resource_key IN (?,?) AND t.state IN ('queued','running'))`, db.ID, instance).Scan(&inUse); err != nil {
		return none, err
	}
	if inUse {
		return none, saasintegration.ErrActivationBusy
	}
	if action == "submit" {
		row = saasDatabaseMutationRow{DatabaseTaskReceipt: saasintegration.DatabaseTaskReceipt{
			Node: key.Node, Site: key.Site, Request: key.Request, BaseVersion: db.Revision, Version: db.Revision, Level: in.Level,
		}, siteResource: resource, database: db.ID, expected: in.Expected}
	}
	// The task contains only resource identity, requested grant and scoped
	// machine authorization. The worker resolves secrets at execution time.
	op := model.Operation{Name: operation, Resource: model.Resource{
		ID: db.ID, Name: db.Name, Kind: db.Kind, Revision: db.Revision, Config: model.Config{"instanceId": instance},
	}, Params: model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request,
		"siteResource": resource, "expected": row.expected, "level": row.Level, "saasCertificate": grant.Fingerprint,
		"saasCertificateExpiry": grant.Expires,
	}}
	if action == "submit" {
		task, err := s.enqueueTx(tx, op)
		if err != nil {
			return none, err
		}
		row.Task = task.ID
		if _, err := tx.ExecContext(ctx, `INSERT INTO saas_database_mutations(node_id,principal,site_id,request_id,site_resource,database_id,task_id,base_version,expected,target,operation)
 VALUES(?,?,?,?,?,?,?,?,?,?,?)`, key.Node, key.Principal, key.Site, key.Request, resource, db.ID, row.Task, db.Revision, row.expected, row.Level, operation); err != nil {
			return none, err
		}
		if operation == saasDatabaseRotationOperation {
			var entropy [32]byte
			if _, err := rand.Read(entropy[:]); err != nil {
				return none, err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO saas_database_rotation_secrets VALUES(?,?)`, row.Task, s.encode(hex.EncodeToString(entropy[:]))); err != nil {
				return none, err
			}
		}
	} else {
		if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state='queued',error='',updated_at=?,payload=? WHERE id=? AND state=?`,
			Now(), s.encode(op), row.Task, row.State)); err != nil {
			return none, err
		}
		if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_database_mutations SET blocker='' WHERE task_id=?`, row.Task)); err != nil {
			return none, err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES(?,?,?,?)`, "saas."+databaseTaskScope(operation)+"."+action, db.ID, ip, Now()); err != nil {
		return none, err
	}
	if !authorized() {
		return none, saasintegration.ErrActivationDenied
	}
	row.State, row.Blocker, row.CanCancel, row.CanContinue = "queued", "", !row.started, false
	return row.DatabaseTaskReceipt, tx.Commit()
}

func (s *Store) validateSaaSDatabaseMutation(ctx context.Context, tx *sql.Tx, t model.Task, op model.Operation, key saasintegration.ActivationKey) (model.Resource, error) {
	var none model.Resource
	row, err := saasDatabaseMutationRecord(ctx, tx, key)
	if err != nil {
		return none, err
	}
	if row.operation != op.Name || row.Site != key.Site || row.Task != t.ID || row.database != op.Resource.ID || row.siteResource != op.Params.String("siteResource") ||
		row.BaseVersion != op.Resource.Revision || row.State != "running" || !row.started ||
		row.expected != op.Params.String("expected") || row.Level != op.Params.String("level") {
		return none, saasintegration.ErrActivationConflict
	}
	db, err := s.saasDedicatedDatabaseBindingTx(ctx, tx, saasintegration.ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site}, row.siteResource, usesRecycledDatabase(op.Name))
	if err != nil || db.ID != row.database || db.Revision != row.BaseVersion || db.Config.String("instanceId") != op.Resource.Config.String("instanceId") {
		return none, saasintegration.ErrActivationConflict
	}
	if op.Name == saasDatabaseMigrationCleanupOperation {
		if err := s.saasMigrationCleanupTaskSite(ctx, tx, key, row, op); err != nil {
			return none, err
		}
	} else if op.Name == saasDatabaseMigrationOperation {
		if _, err := s.saasDatabaseMigrationTaskSite(ctx, tx, key, row, op); err != nil {
			return none, err
		}
	} else if op.Name == saasDatabaseRecycleOperation {
		if _, err := s.saasDatabaseRecycleTaskSite(ctx, tx, key, row, op); err != nil {
			return none, err
		}
	} else if usesRecycledDatabase(op.Name) {
		if _, err := s.saasDatabaseRestoreTaskSite(ctx, tx, key, row, op); err != nil {
			return none, err
		}
	}
	return db, nil
}

func (s *Store) CheckSaaSDatabaseMutation(ctx context.Context, t model.Task, op model.Operation, key saasintegration.ActivationKey) (model.Resource, error) {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return model.Resource{}, err
	}
	defer tx.Rollback()
	return s.validateSaaSDatabaseMutation(ctx, tx, t, op, key)
}

func saasDatabaseTaskOperation(op string) bool {
	switch op {
	case saasDatabaseGrantOperation, saasDatabaseRotationOperation, saasDatabaseBackupOperation, saasDatabaseRecycleOperation,
		saasDatabaseRestoreOperation, saasDatabasePurgeOperation, saasDatabaseMigrationOperation, saasDatabaseMigrationCleanupOperation:
		return true
	default:
		return false
	}
}

func databaseTaskScope(operation string) string {
	switch operation {
	case saasDatabaseRotationOperation:
		return saasintegration.DatabaseRotationScope
	case saasDatabaseBackupOperation:
		return saasintegration.DatabaseBackupScope
	case saasDatabaseRecycleOperation:
		return saasintegration.DatabaseRecycleScope
	case saasDatabaseRestoreOperation:
		return saasintegration.DatabaseRestoreScope
	case saasDatabasePurgeOperation:
		return saasintegration.DatabasePurgeScope
	case saasDatabaseMigrationOperation:
		return saasintegration.DatabaseMigrationScope
	case saasDatabaseMigrationCleanupOperation:
		return saasintegration.DatabaseMigrationCleanupScope
	default:
		return saasintegration.DatabaseGrantScope
	}
}

func (s *Store) SaaSDatabaseRotationSecret(ctx context.Context, task string) (string, error) {
	return s.readSaaSDatabaseRotationSecret(ctx, s.DB, task)
}

func (s *Store) readSaaSDatabaseRotationSecret(ctx context.Context, q queryRower, task string) (string, error) {
	var encrypted, value string
	if err := q.QueryRowContext(ctx, `SELECT credential FROM saas_database_rotation_secrets WHERE task_id=?`, task).Scan(&encrypted); err != nil {
		return "", err
	}
	if err := s.decode(encrypted, &value); err != nil {
		return "", err
	}
	if len(value) != 64 {
		return "", saasintegration.ErrActivationConflict
	}
	return value, nil
}

func (s *Store) FinishSaaSDatabaseMutation(ctx context.Context, task, operation, state, code string) error {
	if state != "failed" && state != "interrupted" || !saasintegration.ValidDatabaseTaskBlocker(code, databaseTaskScope(operation)) || code == "" {
		return saasintegration.ErrActivationConflict
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state=?,error=?,updated_at=? WHERE id=? AND operation=? AND state='running'`,
		state, code, Now(), task, operation)); err != nil {
		return err
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_database_mutations SET blocker=? WHERE task_id=? AND result_version=0`, code, task)); err != nil {
		return err
	}
	if operation == saasDatabaseRotationOperation && state == "failed" {
		if _, err := tx.ExecContext(ctx, `DELETE FROM saas_database_rotation_secrets WHERE task_id=?`, task); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) CompleteSaaSDatabaseMutation(ctx context.Context, t model.Task, op model.Operation, key saasintegration.ActivationKey, observed string, artifact *saasintegration.DatabaseArtifact, authorized func() bool) error {
	withArtifact := op.Name == saasDatabaseBackupOperation || op.Name == saasDatabaseRecycleOperation
	if op.Name == saasDatabaseMigrationOperation || op.Name == saasDatabaseMigrationCleanupOperation || observed != op.Params.String("level") || authorized == nil || !authorized() ||
		(withArtifact && !artifact.Valid() || !withArtifact && artifact != nil) {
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
	if withArtifact {
		if _, err := tx.ExecContext(ctx, `INSERT INTO saas_database_backup_artifacts VALUES(?,?,?,?)`,
			t.ID, artifact.SHA256, artifact.Bytes, artifact.CreatedAt); err != nil {
			return err
		}
		if op.Name == saasDatabaseRecycleOperation {
			db.Status = "recycled"
			db.Config["saasRecycleRequest"] = key.Request
			delete(db.Config, "expiresAt")
		}
	} else if op.Name == saasDatabaseRotationOperation {
		password, err := s.readSaaSDatabaseRotationSecret(ctx, tx, t.ID)
		if err != nil {
			return err
		}
		db.Config["password"] = password
		if err := activationWriteOne(tx.ExecContext(ctx, `DELETE FROM saas_database_rotation_secrets WHERE task_id=?`, t.ID)); err != nil {
			return err
		}
	} else if op.Name == saasDatabaseRestoreOperation {
		db.Status = "ready"
		delete(db.Config, "saasRecycleRequest")
	} else if op.Name == saasDatabasePurgeOperation {
		db.Status = "purged"
		db.Config["saasPurgeRequest"] = key.Request
		delete(db.Config, "password")
	} else {
		db.Config["privilege"] = observed
	}
	resultVersion := db.Revision
	if op.Name != saasDatabaseBackupOperation {
		resultVersion++
		if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE resources SET status=?,revision=revision+1,config=?,updated_at=? WHERE id=? AND revision=?`,
			db.Status, s.encode(db.Config), Now(), db.ID, db.Revision)); err != nil {
			return err
		}
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state='succeeded',error='',updated_at=? WHERE id=? AND state='running'`, Now(), t.ID)); err != nil {
		return err
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_database_mutations SET result_version=?,blocker='' WHERE task_id=? AND result_version=0`, resultVersion, t.ID)); err != nil {
		return err
	}
	if op.Name == saasDatabaseRecycleOperation || usesRecycledDatabase(op.Name) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES(?,?,'local-task',?)`, "saas."+databaseTaskScope(op.Name)+".completed", db.ID, Now()); err != nil {
			return err
		}
	}
	if !authorized() {
		return saasintegration.ErrActivationDenied
	}
	return tx.Commit()
}
