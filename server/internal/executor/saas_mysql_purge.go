package executor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

const (
	saasMySQLPurgeOperation         = "dbadmin.saas-purge"
	saasMySQLPurgePreflight         = "dbadmin.saas-purge-preflight"
	saasDatabasePurgeAccountRemoved = "本站 MySQL 已删除回收账号，正在核对原请求"
	saasDatabasePurgeArchiveRemoved = "本站 MySQL 已删除回收归档，正在核对原请求"
)

type saasMySQLPurgeBinding struct {
	Key                    saasintegration.ActivationKey
	Original               saasMySQLRecycleReceipt
	Version                int
	Stopped, File, Sidecar string
}

type saasMySQLPurgeReceipt struct {
	saasMySQLPurgeBinding
	Task, Phase string
}

func (b saasMySQLPurgeBinding) proof() string {
	raw, _ := json.Marshal(b)
	return saasHash(raw)
}

// Verify the observed absence on the original server without treating a
// query failure or a different instance as an absent account/schema.
func (e *Engine) saasMySQLPurgeAbsence(ctx context.Context, instance, db model.Resource, t saasMySQLRecycleTarget) (bool, error) {
	schema, user := sqlLiteral(db.Name), sqlLiteral(db.Config.String("username"))
	rows, err := dbJSONRows(e, ctx, instance, "", "SELECT JSON_OBJECT('server',@@server_uuid,"+
		"'schemas',(SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME="+schema+"),"+
		"'accounts',(SELECT COUNT(*) FROM mysql.user WHERE User="+user+"));")
	if err != nil || len(rows) != 1 || rows[0].String("server") != t.Server || rows[0].Int("schemas") != 0 {
		return false, errSaaSConflict
	}
	n, err := e.saasMySQLRecycleSessions(ctx, instance, db)
	if err != nil || n != 0 || e.saasMySQLIsolatedRecycle(ctx, instance, db) != nil {
		return false, errSaaSConflict
	}
	return rows[0].Int("accounts") == 0, ctx.Err()
}

func (e *Engine) saasMySQLPurgeAccountSafe(ctx context.Context, instance, db model.Resource, t saasMySQLRecycleTarget) bool {
	h, err := e.saasMySQLObserveRecycle(ctx, instance, db, t.Key.Site)
	if err != nil || !h.Locked || h.Present || h.Server != t.Server || h.Account != t.Account || h.Level != t.Level {
		return false
	}
	return e.saasMySQLPurgeDependenciesClear(ctx, instance, db)
}

func (e *Engine) saasMySQLPurgeDependenciesClear(ctx context.Context, instance, db model.Resource) bool {
	user := sqlLiteral(db.Config.String("username"))
	definer := sqlLiteral(db.Config.String("username") + "@127.0.0.1")
	q := "SELECT (SELECT COUNT(*) FROM mysql.role_edges WHERE FROM_USER=" + user + " OR TO_USER=" + user + ")" +
		"+(SELECT COUNT(*) FROM mysql.default_roles WHERE DEFAULT_ROLE_USER=" + user + " OR USER=" + user + ")" +
		"+(SELECT COUNT(*) FROM mysql.proxies_priv WHERE Proxied_user=" + user + " OR User=" + user + ")" +
		"+(SELECT COUNT(*) FROM information_schema.VIEWS WHERE DEFINER=" + definer + ")" +
		"+(SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE DEFINER=" + definer + ")" +
		"+(SELECT COUNT(*) FROM information_schema.EVENTS WHERE DEFINER=" + definer + ")" +
		"+(SELECT COUNT(*) FROM information_schema.ROUTINES WHERE DEFINER=" + definer + ");"
	n, err := e.scalar(ctx, instance, "", q)
	return err == nil && n == 0
}

// Inspect the exact archive directory, never follow a link or remove arbitrary
// neighbors. An empty/missing directory is only meaningful after journaling.
func saasPurgeArchiveEntries(root *os.Root, folder, name string) (map[string]bool, error) {
	for _, p := range []string{"backups", folder} {
		info, err := root.Lstat(p)
		if p == folder && errors.Is(err, os.ErrNotExist) {
			return map[string]bool{}, nil
		}
		if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
			return nil, errSaaSConflict
		}
	}
	dir, err := root.Open(folder)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(3)
	if len(entries) > 2 || err != nil && !errors.Is(err, io.EOF) {
		return nil, errSaaSConflict
	}
	seen := make(map[string]bool)
	for _, entry := range entries {
		if entry.Name() != name && entry.Name() != name+".json" {
			return nil, errSaaSConflict
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return nil, errSaaSConflict
		}
		seen[entry.Name()] = true
	}
	return seen, nil
}

func saasPurgeArchiveSidecar(root *os.Root, folder, name string, original saasMySQLRecycleReceipt) (string, error) {
	b, err := saasRead(root, filepath.Join(folder, name+".json"), 16<<10)
	var info struct {
		File, SHA256, CreatedAt, TargetID, TargetKind string
		Size                                          int64
	}
	if err != nil || json.Unmarshal(b, &info) != nil || info.File != name || info.SHA256 != original.Archive.SHA256 ||
		info.CreatedAt != original.Archive.CreatedAt || info.TargetID != original.Target.Database || info.TargetKind != "database" || info.Size != original.Archive.Bytes {
		return "", errSaaSConflict
	}
	return saasHash(b), nil
}

func (e *Engine) saasMySQLPurgeLocked(ctx context.Context, op model.Operation, stopped string, verifyStopped func() error, emit func(string)) (model.Config, error) {
	ref, p := op.Resource, op.Params
	key := saasintegration.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	cut := key
	cut.Request = p.String("recycleRequest")
	task, sourceTask, proof := p.String("task"), p.String("recycleTask"), p.String("purgeProof")
	preview := op.Name == saasMySQLPurgePreflight
	if !key.Valid() || !cut.Valid() || cut == key || !saasID.MatchString(sourceTask) || ref.Status != "recycled" || ref.Revision < 2 ||
		ref.Config.String("saasRecycleRequest") != cut.Request || !saasDigest.MatchString(stopped) || verifyStopped == nil ||
		!preview && (op.Name != saasMySQLPurgeOperation || !saasID.MatchString(task) || task == sourceTask || !saasDigest.MatchString(proof)) {
		return nil, errSaaSConflict
	}
	if err := verifyStopped(); err != nil {
		return nil, err
	}
	actual, instance, ok := e.saasMySQLLocalDatabaseWithState(ref, key.Site, "recycled")
	if !ok && !preview {
		actual, instance, ok = e.saasMySQLLocalDatabaseWithState(ref, key.Site, "purged")
	}
	if !ok || actual.Config.String("saasRecycleRequest") != cut.Request ||
		actual.Status == "recycled" && (actual.Config.String("recycleBackupId") != "saas-db-"+sourceTask || actual.Config.String("password") != ref.Config.String("password")) ||
		actual.Status == "purged" && actual.Config.String("saasPurgeRequest") != key.Request {
		return nil, errSaaSConflict
	}
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	original, err := saasMySQLReadRecycleReceipt(root, ref, instance, cut, sourceTask, p.String("recycleArchive"))
	if err != nil {
		return nil, err
	}
	folder := filepath.Join("backups", "saas-db-"+sourceTask)
	dir := filepath.Join("saas-db-purges", ref.ID)
	journal := filepath.Join(dir, key.Request+".json")
	var record saasMySQLPurgeReceipt
	loadErr := saasLoad(root, journal, &record)
	save := func(phase string) error { record.Phase = phase; return saasJSON(root, journal, record) }
	absent := func() (bool, error) { return e.saasMySQLPurgeAbsence(ctx, instance, actual, original.Target) }
	readFull := func() (saasMySQLPurgeBinding, error) {
		var b saasMySQLPurgeBinding
		missing, err := absent()
		if err != nil || missing || actual.Status != "recycled" || !e.saasMySQLPurgeAccountSafe(ctx, instance, actual, original.Target) {
			return b, errSaaSConflict
		}
		backup, err := e.saasMySQLReadRecycleArchive(original.Target)
		if err != nil {
			return b, err
		}
		name := backup.Config.String("artifact")
		entries, err := saasPurgeArchiveEntries(root, folder, name)
		if err != nil || !entries[name] || !entries[name+".json"] {
			return b, errSaaSConflict
		}
		artifact, err := saasVerifyMySQLArchive(ctx, root, folder, backup)
		if err != nil || *artifact != original.Archive {
			return b, errSaaSConflict
		}
		side, err := saasPurgeArchiveSidecar(root, folder, name, original)
		return saasMySQLPurgeBinding{Key: key, Original: original, Version: ref.Revision, Stopped: stopped, File: name, Sidecar: side}, err
	}
	if preview || errors.Is(loadErr, os.ErrNotExist) {
		b, err := readFull()
		if err != nil || !preview && b.proof() != proof {
			return model.Config{"state": "blocked", "blocker": "DATABASE_PURGE_BASELINE_CHANGED"}, nil
		}
		if preview {
			return model.Config{"state": "ready", "proof": b.proof()}, ctx.Err()
		}
		for _, d := range []string{"saas-db-purges", dir} {
			if err := saasMkdir(root, d, 0700); err != nil {
				return nil, err
			}
		}
		record = saasMySQLPurgeReceipt{saasMySQLPurgeBinding: b, Task: task}
		if err := save("prepared"); err != nil {
			return nil, err
		}
	} else if loadErr != nil || record.Key != key || record.Original != original || record.Version != ref.Revision || record.Stopped != stopped ||
		record.Task != task || record.proof() != proof || !saasBackupArtifactName.MatchString(record.File) || !saasDigest.MatchString(record.Sidecar) {
		return nil, errSaaSConflict
	}
	checkArchive := func() (map[string]bool, error) {
		name := record.File
		entries, err := saasPurgeArchiveEntries(root, folder, name)
		if err != nil {
			return nil, err
		}
		if entries[name+".json"] {
			side, err := saasPurgeArchiveSidecar(root, folder, name, original)
			if err != nil || side != record.Sidecar {
				return nil, errSaaSConflict
			}
		}
		if entries[name] {
			backup, err := e.saasMySQLReadRecycleArchive(original.Target)
			if err != nil || backup.Config.String("artifact") != name {
				return nil, errSaaSConflict
			}
			artifact, err := saasVerifyMySQLArchive(ctx, root, folder, backup)
			if err != nil || *artifact != original.Archive {
				return nil, errSaaSConflict
			}
		}
		return entries, ctx.Err()
	}
	if record.Phase == "prepared" {
		b, err := readFull()
		if err != nil || b != record.saasMySQLPurgeBinding || verifyStopped() != nil {
			return nil, errSaaSConflict
		}
		if err := save("removing_account"); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		account := sqlLiteral(actual.Config.String("username")) + "@'127.0.0.1'"
		if err := e.dbRun(ctx, instance, "", "DROP USER "+account+";"); err != nil {
			return nil, err
		}
		emit(saasDatabasePurgeAccountRemoved)
	}
	missing, err := absent()
	if err != nil || !missing || verifyStopped() != nil {
		// Never repeat uncertain DROP USER against a potentially replacement account.
		return nil, errSaaSConflict
	}
	if record.Phase == "removing_account" {
		entries, err := checkArchive()
		if err != nil || len(entries) != 2 {
			return nil, errSaaSConflict
		}
		if err := save("removing_archive"); err != nil {
			return nil, err
		}
	}
	if record.Phase == "removing_archive" {
		entries, err := checkArchive()
		if err != nil {
			return nil, err
		}
		for _, name := range []string{record.File, record.File + ".json"} {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if entries[name] {
				if err := root.Remove(filepath.Join(folder, name)); err != nil {
					return nil, err
				}
			}
		}
		if _, err := root.Lstat(folder); err == nil {
			if err := saasSyncDir(root, folder); err != nil {
				return nil, err
			}
			if err := root.Remove(folder); err != nil {
				return nil, err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if err := saasSyncDir(root, "backups"); err != nil {
			return nil, err
		}
		emit(saasDatabasePurgeArchiveRemoved)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if missing, err = absent(); err != nil || !missing || verifyStopped() != nil {
			return nil, errSaaSConflict
		}
		if b, err := e.saasMySQLReadRecycleArchive(original.Target); err == nil {
			if b.Config.String("artifact") != record.File {
				return nil, errSaaSConflict
			}
			if err := e.forget(b.ID); err != nil {
				return nil, err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		actual.Status = "purged"
		actual.Config["saasPurgeRequest"] = key.Request
		delete(actual.Config, "password")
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
	}
	if record.Phase != "done" {
		return nil, errSaaSConflict
	}
	// A terminal retry only observes. A recreated folder or account is not
	// owned by this old task.
	if _, err := root.Lstat(folder); !errors.Is(err, os.ErrNotExist) {
		return nil, errSaaSConflict
	}
	if _, err := e.load("saas-db-" + sourceTask); !errors.Is(err, os.ErrNotExist) {
		return nil, errSaaSConflict
	}
	return model.Config{"state": "ready", "request_id": key.Request}, ctx.Err()
}
