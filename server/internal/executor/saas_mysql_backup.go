package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

var (
	saasBackupArtifactName  = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}\.[0-9]{9}\.ovb$`)
	saasBackupTemporaryName = regexp.MustCompile(`^([0-9]{8}T[0-9]{6}\.[0-9]{9}\.(tar\.gz|ovb(\.json)?)|\.opsview-[0-9]+)$`)
)

func saasDiscardUnfinishedBackup(root *os.Root, folder string) error {
	dir, err := root.Open(folder)
	if err != nil {
		return err
	}
	files, err := dir.ReadDir(32)
	closeErr := dir.Close()
	if err != nil && !errors.Is(err, io.EOF) || closeErr != nil || len(files) >= 32 {
		return errSaaSConflict
	}
	for _, file := range files {
		st, err := file.Info()
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 ||
			!saasBackupTemporaryName.MatchString(file.Name()) {
			return errSaaSConflict
		}
	}
	for _, file := range files {
		if err := root.Remove(filepath.Join(folder, file.Name())); err != nil {
			return err
		}
	}
	return saasSyncDir(root, folder)
}

// The normal backup service creates the encrypted archive. The machine
// wrapper only chooses a scoped, stable resource and verifies the bytes
// against the executor's private registration before returning a receipt.
func (e *Engine) saasMySQLBackup(ctx context.Context, op model.Operation, emit func(string)) (model.Config, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.saasMySQLBackupLocked(ctx, op, emit)
}

func (e *Engine) saasMySQLBackupLocked(ctx context.Context, op model.Operation, emit func(string)) (model.Config, error) {
	ref, p := op.Resource, op.Params
	key := saasintegration.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	task := p.String("task")
	if !key.Valid() || ref.Revision < 1 || !saasID.MatchString(task) {
		return nil, errSaaSConflict
	}
	actual, instance, ok := e.saasMySQLLocalDatabase(ref, key.Site)
	if !ok || actual.Config.String("password") != ref.Config.String("password") {
		return model.Config{"state": "blocked", "blocker": "DATABASE_BACKUP_BASELINE_CHANGED"}, nil
	}
	backup := model.Resource{ID: "saas-db-" + task, Kind: "backup", Name: "saas-db-" + task, Config: model.Config{
		"targetId": actual.ID, "destination": "local", "retention": 1, "saasNode": key.Node, "saasPrincipal": key.Principal,
		"saasSite": key.Site, "saasRequest": key.Request, "saasInstance": instance.ID, "saasVersion": ref.Revision,
	}}
	if op.Name == saasMySQLMigrationOperation {
		backup.Config["saasMigrationArchive"] = true
		backup.Config["recycleOnly"] = true
	}
	if op.Name == saasMySQLRecycleOperation {
		backup.Config["recycleOnly"] = true
		backup.Config["saasRecycleArchive"] = true
	}
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	folder := filepath.Join("backups", backup.ID)
	for _, dir := range []string{"backups", folder} {
		if err := saasMkdir(root, dir, 0700); err != nil {
			return nil, err
		}
	}
	stored, err := e.load(backup.ID)
	if errors.Is(err, os.ErrNotExist) {
		level := e.saasReadMySQLGrant(ctx, instance, key.Site, actual)
		if saasMySQLPrivilegeSQL(level) == "" {
			return model.Config{"state": "blocked", "blocker": "DATABASE_BACKUP_BASELINE_CHANGED"}, nil
		}
		// Only this original task can own the private path. With no durable
		// archive registration, discard strictly named partial output.
		if err := saasDiscardUnfinishedBackup(root, folder); err != nil {
			return nil, err
		}
		if _, err := e.backupUnlocked(ctx, model.Operation{Name: "backup.backup", Resource: backup}, emit); err != nil {
			return nil, err
		}
		stored, err = e.load(backup.ID)
	}
	if err != nil || stored.ID != backup.ID || stored.Kind != "backup" ||
		stored.Config.String("targetId") != actual.ID || stored.Config.String("destination") != "local" ||
		stored.Config.String("storageDirectory") != "" || stored.Config.String("saasNode") != key.Node ||
		stored.Config.String("saasPrincipal") != key.Principal || stored.Config.String("saasSite") != key.Site ||
		stored.Config.String("saasRequest") != key.Request || stored.Config.String("saasInstance") != instance.ID ||
		stored.Config.Int("saasVersion") != ref.Revision || stored.Config.Bool("saasRecycleArchive") != backup.Config.Bool("saasRecycleArchive") ||
		stored.Config.Bool("recycleOnly") != backup.Config.Bool("recycleOnly") ||
		stored.Config.Bool("saasMigrationArchive") != backup.Config.Bool("saasMigrationArchive") {
		return nil, errSaaSConflict
	}
	artifact, err := saasVerifyMySQLArchive(ctx, root, folder, stored)
	if err != nil {
		return nil, err
	}
	for _, dir := range []string{folder, "state"} {
		if err := saasSyncDir(root, dir); err != nil {
			return nil, err
		}
	}
	return model.Config{"state": "ready", "request_id": key.Request, "sha256": artifact.SHA256, "bytes": int(artifact.Bytes), "created_at": artifact.CreatedAt}, ctx.Err()
}

func saasVerifyMySQLArchive(ctx context.Context, root *os.Root, folder string, stored model.Resource) (*saasintegration.DatabaseArtifact, error) {
	name := stored.Config.String("artifact")
	if !saasBackupArtifactName.MatchString(name) {
		return nil, errSaaSConflict
	}
	path := filepath.Join(folder, name)
	stat, err := root.Lstat(path)
	if err != nil || !stat.Mode().IsRegular() || stat.Mode().Perm()&0077 != 0 || stat.Size() == 0 {
		return nil, errSaaSConflict
	}
	file, err := root.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(opened, stat) {
		return nil, errSaaSConflict
	}
	hash := sha256.New()
	var seen int64
	buf := make([]byte, 128<<10)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, err := file.Read(buf)
		if n > 0 {
			seen += int64(n)
			_, _ = hash.Write(buf[:n])
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	sum := hex.EncodeToString(hash.Sum(nil))
	if seen != stat.Size() || sum != stored.Config.String("sha256") {
		return nil, errSaaSConflict
	}
	artifact := saasintegration.DatabaseArtifact{SHA256: sum, Bytes: stat.Size(), CreatedAt: stored.Config.String("lastBackupAt")}
	if !artifact.Valid() {
		return nil, errSaaSConflict
	}
	return &artifact, ctx.Err()
}

func saasDatabasePrivateArchive(r model.Resource) bool {
	return r.Config.Bool("saasRecycleArchive") || r.Config.Bool("saasMigrationArchive")
}
