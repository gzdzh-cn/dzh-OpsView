//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/security"
)

const saasMySQLHandoffCapture = "mysql-state.enc"

// Capture requires an authorized caller holding both the site and database
// executor locks. The original request must have durably recorded the fence,
// stopped the site and relay, and locked the dedicated account before calling
// this method. Capture does not lock, unlock, drop or modify a database.
func (e *Engine) captureSaaSMySQLHandoff(ctx context.Context, ref model.Resource, site, targetServer string, messages bool, stage *os.Root,
	verifyStopped func() error) (saasintegration.MySQLHandoffDatabase, error) {
	var none saasintegration.MySQLHandoffDatabase
	if !saasID.MatchString(site) || !saasID.MatchString(targetServer) || ref.Revision < 1 || verifyStopped == nil || stage == nil ||
		saasCheckManagedDir(stage, ".", 0, 0, 0700) != nil {
		return none, errSaaSConflict
	}
	actual, instance, ok := e.saasMySQLLocalDatabase(ref, site)
	if !ok || actual.Config.String("password") != ref.Config.String("password") || !logicSQLName(actual.Name) ||
		actual.Config.Bool("saasMySQLMessages") != messages {
		return none, errSaaSConflict
	}
	origin, err := e.saasMySQLMigrationServer(ctx, instance, false)
	if err != nil {
		return none, err
	}
	check := func() (saasMySQLRecycleObservation, saasMySQLDatabaseSnapshot, error) {
		var empty saasMySQLDatabaseSnapshot
		if err := verifyStopped(); err != nil {
			return saasMySQLRecycleObservation{}, empty, err
		}
		observed, err := e.saasMySQLObserveRecycle(ctx, instance, actual, site)
		if err != nil || observed.Server != origin.UUID || !observed.Present || !observed.Locked || messages && observed.Level != "readwrite" ||
			e.saasMySQLIsolatedRecycle(ctx, instance, actual) != nil {
			return observed, empty, errSaaSConflict
		}
		if n, err := e.saasMySQLRecycleSessions(ctx, instance, actual); err != nil || n != 0 {
			return observed, empty, errSaaSConflict
		}
		snapshot, err := e.saasMySQLRecycleSnapshot(ctx, instance, actual)
		return observed, snapshot, err
	}
	seen, before, err := check()
	if err != nil || !before.valid() {
		return none, errors.Join(errSaaSConflict, err)
	}
	vault, err := e.saasHandoffVault()
	if err != nil {
		return none, err
	}
	binary := filepath.Join(e.Root, "instances", instance.ID, "runtime", "bin", "mysqldump")
	args := []string{"--no-defaults", "--protocol=TCP", "-h127.0.0.1", "-P" + strconv.Itoa(instance.Config.Int("port")), "-uroot",
		"--single-transaction", "--no-tablespaces", "--skip-triggers", "--skip-events", "--skip-routines", "--order-by-primary",
		"--hex-blob", "--skip-dump-date", "--set-gtid-purged=OFF", "--", actual.Name}
	switch instance.Config.String("mode") {
	case "docker":
		binary = "docker"
		args = append([]string{"exec", "-e", "MYSQL_PWD", "opsview-" + instance.ID, "mysqldump"}, args...)
	case "native":
	default:
		return none, errSaaSConflict
	}
	dumpCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(dumpCtx, binary, args...)
	isolateProcess(cmd)
	cmd.Env = append(os.Environ(), "MYSQL_PWD="+instance.Config.String("password"))
	plain, err := cmd.StdoutPipe()
	if err != nil {
		return none, err
	}
	defer plain.Close()
	file, err := stage.OpenFile(saasMySQLHandoffCapture, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return none, err
	}
	durable := false
	defer func() {
		_ = file.Close()
		if !durable {
			_ = stage.Remove(saasMySQLHandoffCapture)
		}
	}()
	if err := cmd.Start(); err != nil {
		return none, errSaaSConflict
	}
	const bound = saasintegration.MaxMySQLHandoffDumpBytes + 1
	limited := &io.LimitedReader{R: plain, N: bound}
	digest := sha256.New()
	if err := security.EncryptFileTo(vault, io.TeeReader(limited, digest), file); err != nil || limited.N == 0 {
		cancel()
		_ = cmd.Wait()
		return none, errors.Join(errSaaSConflict, err)
	}
	if err := cmd.Wait(); err != nil || limited.N == bound {
		return none, errors.Join(errSaaSConflict, ctx.Err())
	}
	if err := errors.Join(file.Sync(), file.Close()); err != nil {
		return none, err
	}
	if observed, after, err := check(); err != nil || observed != seen || after != before {
		return none, errors.Join(errSaaSConflict, err)
	}
	if after, err := e.saasMySQLMigrationServer(ctx, instance, false); err != nil || after != origin {
		return none, errors.Join(errSaaSConflict, err)
	}
	if err := saasSyncDir(stage, "."); err != nil {
		return none, err
	}
	durable = true
	return saasintegration.MySQLHandoffDatabase{Resource: actual.ID, Instance: instance.ID, ServerUUID: origin.UUID, CaseMode: origin.CaseMode,
		Version: ref.Revision, Identity: before.Identity,
		Content: before.Content, Charset: before.Charset, Collation: before.Collation, Privilege: seen.Level, Messages: messages,
		DumpSHA256: hex.EncodeToString(digest.Sum(nil)), DumpBytes: bound - limited.N, TargetServer: targetServer}, nil
}
