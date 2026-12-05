package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

const (
	saasMySQLRestoreOperation   = "dbadmin.saas-restore"
	saasDatabaseRestoreStaged   = "本站 MySQL 恢复备份已在隔离库核验"
	saasDatabaseRestoreMoved    = "本站 MySQL 已迁入恢复数据，正在核对原回执"
	saasDatabaseRestoreUnlocked = "本站 MySQL 恢复账号已解锁，正在核对原回执"
)

var saasRestoreStageName = regexp.MustCompile("^ovverify[0-9a-f]{24}$")

type saasMySQLRestoreReceipt struct {
	Key                                   saasintegration.ActivationKey
	Original                              saasMySQLRecycleReceipt
	Task, Stopped, Stage, Phase, MarkerID string
	Version                               int
	Snapshot                              saasMySQLDatabaseSnapshot
}

func (e *Engine) saasMySQLRestoreTables(ctx context.Context, instance model.Resource, db string) ([]string, error) {
	rows, err := dbJSONRows(e, ctx, instance, "", "SELECT JSON_OBJECT('name',TABLE_NAME) FROM information_schema.TABLES WHERE TABLE_SCHEMA="+sqlLiteral(db)+" ORDER BY BINARY TABLE_NAME LIMIT 1001;")
	if err != nil || len(rows) > 1000 {
		return nil, errSaaSConflict
	}
	names := make([]string, 0, len(rows))
	for _, row := range rows {
		name := row.String("name")
		if !logicSQLName(name) {
			return nil, errSaaSConflict
		}
		names = append(names, name)
	}
	return names, nil
}

func (e *Engine) saasMySQLRestoreMarker(ctx context.Context, instance model.Resource, db, marker string) (string, error) {
	rows, err := dbJSONRows(e, ctx, instance, "", "SELECT JSON_OBJECT('id',CAST(TABLE_ID AS CHAR)) FROM information_schema.INNODB_TABLES WHERE BINARY NAME=BINARY "+sqlLiteral(db+"/"+marker)+";")
	if err != nil || len(rows) != 1 || rows[0].String("id") == "" {
		return "", errSaaSConflict
	}
	return rows[0].String("id"), nil
}

// The target is never imported into or overwritten. All DDL and row imports
// are verified on a fresh schema using a short lived, schema-specific account.
// Move the verified tables and move a unique target marker in the opposite
// direction in the same atomic MySQL operation. The marker distinguishes the
// original operation from an unrelated same-name schema, including empty dumps.
func (e *Engine) saasMySQLRestoreLocked(ctx context.Context, op model.Operation, stoppedBinding string, verifyStopped func() error, emit func(string)) (model.Config, error) {
	ref, p := op.Resource, op.Params
	key := saasintegration.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	originalKey := key
	originalKey.Request = p.String("recycleRequest")
	task, originalTask := p.String("task"), p.String("recycleTask")
	if op.Name != saasMySQLRestoreOperation || !key.Valid() || !originalKey.Valid() || key == originalKey || ref.Revision < 2 ||
		!saasDigest.MatchString(stoppedBinding) || !saasID.MatchString(task) || !saasID.MatchString(originalTask) || task == originalTask ||
		verifyStopped == nil {
		return nil, errSaaSConflict
	}
	if err := verifyStopped(); err != nil {
		return nil, err
	}
	actual, instance, ok := e.saasMySQLLocalDatabaseWithState(ref, key.Site, "recycled")
	if !ok {
		actual, instance, ok = e.saasMySQLLocalDatabase(ref, key.Site)
	}
	backupID := "saas-db-" + originalTask
	if !ok || ref.Config.String("saasRecycleRequest") != originalKey.Request || actual.Config.String("password") != ref.Config.String("password") {
		return nil, errSaaSConflict
	}
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	original, err := saasMySQLReadRecycleReceipt(root, ref, instance, originalKey, originalTask, p.String("recycleArchive"))
	if err != nil {
		return nil, err
	}
	t := original.Target
	if actual.Status == "recycled" && (actual.Config.String("saasRecycleRequest") != originalKey.Request || actual.Config.String("recycleBackupId") != backupID) {
		return nil, errSaaSConflict
	}
	backup, err := e.saasMySQLReadRecycleArchive(t)
	if err != nil {
		return nil, err
	}
	artifact, err := saasVerifyMySQLArchive(ctx, root, filepath.Join("backups", backupID), backup)
	if err != nil || *artifact != original.Archive {
		return nil, errSaaSConflict
	}
	observe := func() (saasMySQLRecycleObservation, error) {
		live, err := e.saasMySQLObserveRecycle(ctx, instance, actual, key.Site)
		if err != nil || live.Server != t.Server || live.Account != t.Account || live.Level != t.Level {
			return live, errSaaSConflict
		}
		if err := e.saasMySQLIsolatedRecycle(ctx, instance, actual); err != nil {
			return live, err
		}
		if n, err := e.saasMySQLRecycleSessions(ctx, instance, actual); err != nil || n != 0 {
			return live, errSaaSConflict
		}
		return live, ctx.Err()
	}
	live, err := observe()
	if err != nil {
		return nil, err
	}
	dir := filepath.Join("saas-db-restores", actual.ID)
	for _, path := range []string{"saas-db-restores", dir} {
		if err := saasMkdir(root, path, 0700); err != nil {
			return nil, err
		}
	}
	journal := filepath.Join(dir, key.Request+".json")
	var record saasMySQLRestoreReceipt
	err = saasLoad(root, journal, &record)
	save := func(phase string) error {
		record.Phase = phase
		return saasJSON(root, journal, record)
	}
	if errors.Is(err, os.ErrNotExist) {
		if !live.Locked || live.Present || actual.Status != "recycled" {
			return model.Config{"state": "blocked", "blocker": "DATABASE_RESTORE_BASELINE_CHANGED"}, nil
		}
		if err := e.saasMySQLStageRecycleContents(ctx, root, instance, backup, original.Snapshot, *artifact, func(stage string, snapshot saasMySQLDatabaseSnapshot) error {
			record = saasMySQLRestoreReceipt{Key: key, Original: original, Task: task, Stopped: stoppedBinding, Version: ref.Revision, Stage: stage, Snapshot: snapshot}
			return save("staged")
		}); err != nil {
			return nil, err
		}
		emit(saasDatabaseRestoreStaged)
	} else if err != nil || record.Key != key || record.Original != original || record.Task != task || record.Stopped != stoppedBinding ||
		record.Version != ref.Revision || !saasRestoreStageName.MatchString(record.Stage) || !record.Snapshot.valid() ||
		record.Snapshot.Content != original.Snapshot.Content {
		return nil, errSaaSConflict
	}
	stage, target, marker := record.Stage, actual.Name, "ovrestore"+task
	matchSnapshot := func(schema string) bool {
		s, err := e.saasMySQLRecycleSnapshot(ctx, instance, model.Resource{Name: schema})
		return err == nil && s == record.Snapshot
	}
	soleMarker := func(schema string) bool {
		tables, err := e.saasMySQLRestoreTables(ctx, instance, schema)
		if err != nil || !slices.Equal(tables, []string{marker}) {
			return false
		}
		id, err := e.saasMySQLRestoreMarker(ctx, instance, schema, marker)
		return err == nil && (record.MarkerID == "" || record.MarkerID == id)
	}
	locked := func(present bool) bool {
		s, err := observe()
		return err == nil && s.Present == present && s.Locked && actual.Status == "recycled"
	}
	if record.Phase == "staged" {
		if !locked(false) || !matchSnapshot(stage) || verifyStopped() != nil {
			return nil, errSaaSConflict
		}
		if err := save("creating_target"); err != nil {
			return nil, err
		}
	}
	if record.Phase == "creating_target" {
		if locked(false) {
			schema := dbQuote(target, false)
			if err := e.dbRun(ctx, instance, "", "CREATE DATABASE "+schema+" CHARACTER SET "+record.Snapshot.Charset+" COLLATE "+record.Snapshot.Collation+";\nCREATE TABLE "+schema+"."+dbQuote(marker, false)+" (id INT NOT NULL PRIMARY KEY) ENGINE=InnoDB;"); err != nil {
				return nil, err
			}
		}
		// If interrupted between CREATE DATABASE and CREATE TABLE, an
		// unmarked schema is ambiguous. Never adopt an unproved empty schema.
		if !locked(true) || !soleMarker(target) || !matchSnapshot(stage) {
			return nil, errSaaSConflict
		}
		record.MarkerID, err = e.saasMySQLRestoreMarker(ctx, instance, target, marker)
		if err != nil {
			return nil, err
		}
		if err := save("moving"); err != nil {
			return nil, err
		}
	}
	if record.Phase == "moving" {
		if !locked(true) || record.MarkerID == "" || verifyStopped() != nil {
			return nil, errSaaSConflict
		}
		if soleMarker(target) {
			if !matchSnapshot(stage) {
				return nil, errSaaSConflict
			}
			if err := e.saasMySQLMoveStagedTables(ctx, instance, stage, target, marker); err != nil {
				return nil, err
			}
			emit(saasDatabaseRestoreMoved)
		}
		if !soleMarker(stage) || !matchSnapshot(target) || verifyStopped() != nil {
			return nil, errSaaSConflict
		}
		if err := save("unlocking"); err != nil {
			return nil, err
		}
	}
	if record.Phase == "unlocking" || record.Phase == "done" {
		if record.MarkerID == "" || !matchSnapshot(target) || verifyStopped() != nil || record.Phase == "unlocking" && !soleMarker(stage) {
			return nil, errSaaSConflict
		}
		live, err := observe()
		if err != nil || !live.Present {
			return nil, errSaaSConflict
		}
		if live.Locked {
			if record.Phase != "unlocking" || actual.Status != "recycled" {
				return nil, errSaaSConflict
			}
			if err := e.dbRun(ctx, instance, "", "ALTER USER "+sqlLiteral(actual.Config.String("username"))+"@'127.0.0.1' ACCOUNT UNLOCK;"); err != nil {
				return nil, err
			}
			emit(saasDatabaseRestoreUnlocked)
		}
		if e.saasProbeMySQLAccount(ctx, instance, target, actual.Config.String("username"), actual.Config.String("password")) != "verified" {
			return nil, errSaaSConflict
		}
		live, err = observe()
		if err != nil || live.Locked || !live.Present || !matchSnapshot(target) || verifyStopped() != nil {
			return nil, errSaaSConflict
		}
		if err := e.saasRefreshMySQLMessageCredential(ctx, op.Params.String("siteResource"), key.Site, actual, instance, actual, instance); err != nil {
			return nil, err
		}
		actual.Status = "ready"
		delete(actual.Config, "saasRecycleRequest")
		delete(actual.Config, "recycleBackupId")
		if err := e.save(actual); err != nil {
			return nil, err
		}
		if err := saasSyncDir(root, "state"); err != nil {
			return nil, err
		}
		if err := save("done"); err != nil {
			return nil, err
		}
		if soleMarker(stage) {
			if err := e.dbRun(ctx, instance, "", "DROP DATABASE "+dbQuote(stage, false)+";"); err != nil {
				return nil, err
			}
		}
		return model.Config{"state": "ready", "request_id": key.Request}, ctx.Err()
	}
	return nil, errSaaSConflict
}

func (e *Engine) saasMySQLMoveStagedTables(ctx context.Context, instance model.Resource, stage, target, marker string) error {
	if !saasRestoreStageName.MatchString(stage) || !logicSQLName(target) || !logicSQLName(marker) || stage == target {
		return errSaaSConflict
	}
	names, err := e.saasMySQLRestoreTables(ctx, instance, stage)
	if err != nil || slices.Contains(names, marker) {
		return errSaaSConflict
	}
	from, to := dbQuote(stage, false)+".", dbQuote(target, false)+"."
	move := []string{to + dbQuote(marker, false) + " TO " + from + dbQuote(marker, false)}
	for _, table := range names {
		id := dbQuote(table, false)
		move = append(move, from+id+" TO "+to+id)
	}
	return e.dbRun(ctx, instance, "", "RENAME TABLE "+strings.Join(move, ", ")+";")
}
