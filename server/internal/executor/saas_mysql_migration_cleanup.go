package executor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

const (
	saasMySQLMigrationCleanupOperation = "dbadmin.saas-migrate-cleanup"
	saasMySQLMigrationCleanupPreflight = "dbadmin.saas-migrate-cleanup-preflight"
	saasMigrationSourceSchemaRemoved   = "本站 MySQL 的迁移源库已清除，正在核对原请求"
	saasMigrationSourceAccountRemoved  = "本站 MySQL 的迁移源账号已清除，正在核对原请求"
)

type saasMySQLMigrationCleanupBinding struct {
	Key                                                   saasintegration.ActivationKey
	Migration                                             saasMySQLMigrationJournal
	Stopped, CurrentInstance, CurrentName, CurrentAccount string
	Version                                               int
}

type saasMySQLMigrationCleanupJournal struct {
	Binding     saasMySQLMigrationCleanupBinding
	Task, Phase string
}

func (b saasMySQLMigrationCleanupBinding) proof() string {
	raw, _ := json.Marshal(b)
	return saasHash(raw)
}

// Clear only the source left by a settled move. The active database and
// original private backup stay in place. A durable "removing_*" entry is
// written before each irreversible statement. After a crash an unknown
// statement is never repeated against a same-name resource.
func (e *Engine) saasMySQLMigrationCleanupLocked(ctx context.Context, op model.Operation, stopped string, verifyStopped func() error, emit func(string)) (model.Config, error) {
	ref, p := op.Resource, op.Params
	key := saasintegration.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	moveKey := key
	moveKey.Request = p.String("moveRequest")
	moveTask, task, proof := p.String("moveTask"), p.String("task"), p.String("cleanupProof")
	preview := op.Name == saasMySQLMigrationCleanupPreflight
	if !key.Valid() || !moveKey.Valid() || key == moveKey || !saasID.MatchString(moveTask) || !saasID.MatchString(ref.ID) || ref.Revision < 2 ||
		!saasDigest.MatchString(stopped) || !saasDigest.MatchString(p.String("moveArchive")) || verifyStopped == nil ||
		!preview && (op.Name != saasMySQLMigrationCleanupOperation || !saasID.MatchString(task) || task == moveTask || !saasDigest.MatchString(proof)) {
		return nil, errSaaSConflict
	}
	if err := verifyStopped(); err != nil {
		return nil, err
	}
	active, dst, ok := e.saasMySQLLocalDatabase(ref, key.Site)
	if !ok || active.Config.String("password") != ref.Config.String("password") {
		return nil, errSaaSConflict
	}
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	var move saasMySQLMigrationJournal
	if err := saasLoad(root, filepath.Join("saas-db-moves", ref.ID, moveKey.Request+".json"), &move); err != nil ||
		move.Task != moveTask || move.Baseline.Key != moveKey || move.Baseline.DB != ref.ID || move.Phase != "done" ||
		!move.Archive.Valid() || move.Archive.SHA256 != p.String("moveArchive") || !move.Baseline.Snapshot.valid() {
		return nil, errSaaSConflict
	}
	srcRecord, err := e.load("saas-db-src-" + moveTask)
	if err != nil || srcRecord.Kind != "migration-source" || srcRecord.Config.String("saasMoveRequest") != moveKey.Request || srcRecord.Config.String("saasMoveDatabaseId") != ref.ID ||
		srcRecord.Name != move.Baseline.Name || srcRecord.Config.String("instanceId") != move.Baseline.Target.Source.Instance ||
		(srcRecord.Status != "stopped" && (preview || srcRecord.Status != "purged" || srcRecord.Config.String("saasMoveCleanupRequest") != key.Request)) {
		return nil, errSaaSConflict
	}
	src, err := e.load(srcRecord.Config.String("instanceId"))
	if err != nil {
		return nil, err
	}
	oldName, oldUser := saasMySQLRegisteredNames(key.Site, srcRecord)
	user := active.Config.String("username")
	if oldName == "" || oldName != srcRecord.Name || oldUser != srcRecord.Config.String("username") ||
		src.ID == dst.ID && (oldName == active.Name || oldUser == user) {
		return nil, errSaaSConflict
	}
	target := saasMySQLRecycleTarget{Key: moveKey, Server: move.Baseline.Target.Source.UUID, Account: move.Baseline.Account, Level: move.Baseline.Grant}
	backupOK := func() bool {
		archive, err := e.load("saas-db-" + moveTask)
		if err != nil || archive.Kind != "backup" || !archive.Config.Bool("saasMigrationArchive") || !archive.Config.Bool("recycleOnly") ||
			archive.Config.String("targetId") != ref.ID || archive.Config.String("saasInstance") != src.ID || archive.Config.Int("saasVersion") != move.Baseline.Version ||
			archive.Config.String("saasNode") != key.Node || archive.Config.String("saasSite") != key.Site || archive.Config.String("saasPrincipal") != key.Principal ||
			archive.Config.String("saasRequest") != moveKey.Request {
			return false
		}
		observed, err := saasVerifyMySQLArchive(ctx, root, filepath.Join("backups", archive.ID), archive)
		return err == nil && observed != nil && *observed == move.Archive
	}
	currentOK := func() bool {
		from, err := e.saasMySQLMigrationServer(ctx, src, true)
		if err != nil || from != move.Baseline.Target.Source {
			return false
		}
		if src.ID != dst.ID {
			to, err := e.saasMySQLMigrationServer(ctx, dst, true)
			if err != nil || to.UUID == from.UUID {
				return false
			}
		}
		level := e.saasReadMySQLGrant(ctx, dst, key.Site, active)
		return verifyStopped() == nil && backupOK() && saasMySQLPrivilegeSQL(level) != "" &&
			e.saasProbeMySQLAccount(ctx, dst, active.Name, user, active.Config.String("password")) == "verified"
	}
	sourceReady := func() bool {
		old, err := e.saasMySQLMigrationSource(ctx, key, srcRecord, src)
		if err != nil || !old.Locked || old.Server != target.Server || old.Account != target.Account || old.Level != target.Level ||
			!e.saasMySQLPurgeDependenciesClear(ctx, src, srcRecord) {
			return false
		}
		snapshot, err := e.saasMySQLRecycleSnapshot(ctx, src, srcRecord)
		return err == nil && snapshot == move.Baseline.Snapshot
	}
	binding := saasMySQLMigrationCleanupBinding{Key: key, Migration: move, Stopped: stopped,
		CurrentInstance: dst.ID, CurrentName: active.Name, CurrentAccount: user, Version: ref.Revision}
	dir := filepath.Join("saas-db-move-cleanups", ref.ID)
	journal := filepath.Join(dir, key.Request+".json")
	var record saasMySQLMigrationCleanupJournal
	load := saasLoad(root, journal, &record)
	save := func(phase string) error { record.Phase = phase; return saasJSON(root, journal, record) }
	if preview || errors.Is(load, os.ErrNotExist) {
		if srcRecord.Status != "stopped" || !currentOK() || !sourceReady() || !preview && binding.proof() != proof {
			return model.Config{"state": "blocked", "blocker": "DATABASE_MIGRATION_CLEANUP_BASELINE_CHANGED"}, nil
		}
		if preview {
			return model.Config{"state": "ready", "proof": binding.proof()}, ctx.Err()
		}
		for _, d := range []string{"saas-db-move-cleanups", dir} {
			if err := saasMkdir(root, d, 0700); err != nil {
				return nil, err
			}
		}
		record = saasMySQLMigrationCleanupJournal{Binding: binding, Task: task}
		if err := save("prepared"); err != nil {
			return nil, err
		}
	} else if load != nil || record.Binding != binding || record.Task != task || binding.proof() != proof {
		return nil, errSaaSConflict
	}
	if !currentOK() {
		return nil, errSaaSConflict
	}
	if record.Phase == "prepared" {
		if srcRecord.Status != "stopped" || !sourceReady() || verifyStopped() != nil {
			return nil, errSaaSConflict
		}
		if err := save("removing_schema"); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := e.dbRun(ctx, src, "", "DROP DATABASE "+dbQuote(oldName, false)+";"); err != nil {
			return nil, err
		}
		emit(saasMigrationSourceSchemaRemoved)
	}
	missing, err := e.saasMySQLPurgeAbsence(ctx, src, srcRecord, target)
	if err != nil || verifyStopped() != nil {
		return nil, errSaaSConflict
	}
	if record.Phase == "removing_schema" {
		if missing || srcRecord.Status != "stopped" || !e.saasMySQLPurgeAccountSafe(ctx, src, srcRecord, target) {
			return nil, errSaaSConflict
		}
		if err := save("removing_account"); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := e.dbRun(ctx, src, "", "DROP USER "+sqlLiteral(oldUser)+"@'127.0.0.1';"); err != nil {
			return nil, err
		}
		emit(saasMigrationSourceAccountRemoved)
		missing, err = e.saasMySQLPurgeAbsence(ctx, src, srcRecord, target)
	}
	if err != nil || !missing || !currentOK() {
		return nil, errSaaSConflict
	}
	if record.Phase == "removing_account" {
		if srcRecord.Status == "stopped" {
			srcRecord.Status = "purged"
			srcRecord.Config["saasMoveCleanupRequest"] = key.Request
			delete(srcRecord.Config, "password")
			if err := e.save(srcRecord); err != nil {
				return nil, err
			}
			if err := saasSyncDir(root, "state"); err != nil {
				return nil, err
			}
		}
		if err := save("done"); err != nil {
			return nil, err
		}
	}
	if record.Phase != "done" || srcRecord.Status != "purged" || srcRecord.Config.String("saasMoveCleanupRequest") != key.Request {
		return nil, errSaaSConflict
	}
	return model.Config{"state": "ready", "request_id": key.Request, "move_request_id": moveKey.Request}, ctx.Err()
}
