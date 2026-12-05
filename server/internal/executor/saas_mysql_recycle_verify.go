package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/security"
)

// Hash the ordered row stream independently of CHECKSUM TABLE. The stream
// never reaches disk or task logs. If MySQL cannot reproduce the ordering
// after restore, verification fails closed rather than deleting the source.
func (e *Engine) saasMySQLRecycleRows(ctx context.Context, instance model.Resource, name string) (string, error) {
	if !logicSQLName(name) || instance.Config.String("software") != "mysql" {
		return "", errSaaSConflict
	}
	args := []string{"--no-defaults", "--protocol=TCP", "-h127.0.0.1", "-P" + strconv.Itoa(instance.Config.Int("port")), "-uroot",
		"--no-create-info", "--no-tablespaces", "--compact", "--skip-triggers", "--single-transaction", "--skip-extended-insert",
		"--order-by-primary", "--hex-blob", "--set-gtid-purged=OFF", "--", name}
	binary := filepath.Join(e.Root, "instances", instance.ID, "runtime", "bin", "mysqldump")
	switch instance.Config.String("mode") {
	case "docker":
		binary = "docker"
		args = append([]string{"exec", "-e", "MYSQL_PWD", "opsview-" + instance.ID, "mysqldump"}, args...)
	case "native":
	default:
		return "", errSaaSConflict
	}
	cmd := exec.CommandContext(ctx, binary, args...)
	isolateProcess(cmd)
	cmd.Env = append(os.Environ(), "MYSQL_PWD="+instance.Config.String("password"))
	hash := sha256.New()
	cmd.Stdout = hash
	if err := cmd.Run(); err != nil {
		return "", errors.Join(errSaaSConflict, ctx.Err())
	}
	return hex.EncodeToString(hash.Sum(nil)), ctx.Err()
}

// Rehearse a restore on the same engine, with a new account that cannot
// access the original schema. No plaintext dump is written to disk. A crash
// can leave private verification resources; a retry uses fresh names and
// never adopts a schema or account whose ownership cannot be confirmed.
func (e *Engine) saasMySQLVerifyRecycleContents(ctx context.Context, root *os.Root, instance, backup model.Resource, expected saasMySQLDatabaseSnapshot, artifact saasintegration.DatabaseArtifact) error {
	return e.saasMySQLStageRecycleContents(ctx, root, instance, backup, expected, artifact, nil)
}

// Retention is set only after the caller journals ownership. The temporary
// import account is removed even when the verified schema is retained.
func (e *Engine) saasMySQLStageRecycleContents(ctx context.Context, root *os.Root, instance, backup model.Resource, expected saasMySQLDatabaseSnapshot, artifact saasintegration.DatabaseArtifact, keep func(string, saasMySQLDatabaseSnapshot) error) error {
	if !expected.valid() || !artifact.Valid() || !saasBackupArtifactName.MatchString(backup.Config.String("artifact")) ||
		len(backup.ID) != len("saas-db-")+32 || backup.ID[:len("saas-db-")] != "saas-db-" || !saasID.MatchString(backup.ID[len("saas-db-"):]) {
		return fmt.Errorf("invalid recycle verification metadata: %w", errSaaSConflict)
	}
	path := filepath.Join("backups", backup.ID, backup.Config.String("artifact"))
	stat, err := root.Lstat(path)
	if err != nil || !stat.Mode().IsRegular() || stat.Mode().Perm()&0077 != 0 || stat.Size() != artifact.Bytes {
		return fmt.Errorf("invalid recycle archive: %w", errSaaSConflict)
	}
	file, err := root.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	if opened, err := file.Stat(); err != nil || !os.SameFile(opened, stat) {
		return fmt.Errorf("recycle archive changed during open: %w", errSaaSConflict)
	}
	key := filepath.Join(e.Root, "backup.key")
	if st, err := os.Lstat(key); err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("invalid recycle vault: %w", errSaaSConflict)
	}
	vault, err := security.OpenVault(key)
	if err != nil {
		return err
	}
	return e.saasMySQLStageVerifiedSchema(ctx, instance, expected, keep, func(name, password string) error {
		return e.saasMySQLImportVerifiedArchive(ctx, instance, name, name, password, vault, file, artifact.SHA256)
	})
}

// Only validated, node-produced backup streams may reach load. Both restore
// paths give the one-use importer privileges in the verification schema only.
func (e *Engine) saasMySQLStageVerifiedSchema(ctx context.Context, instance model.Resource, expected saasMySQLDatabaseSnapshot,
	keep func(string, saasMySQLDatabaseSnapshot) error, load func(string, string) error) (retErr error) {
	if !expected.valid() || load == nil {
		return errSaaSConflict
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	name := "ovverify" + security.ID()[:24]
	password := security.ID() + security.ID()
	schema := dbQuote(name, false)
	account := sqlLiteral(name) + "@'127.0.0.1'"
	literal, known := e.saasMySQLLiteralGrants(ctx, instance)
	if !known {
		return fmt.Errorf("unrecognized MySQL grant mode: %w", errSaaSConflict)
	}
	match := sqlLiteral(name) + " LIKE Db"
	if literal {
		match = sqlLiteral(name) + " = Db"
	}
	n, err := e.scalar(ctx, instance, "", "SELECT (SELECT COUNT(*) FROM mysql.user WHERE User="+sqlLiteral(name)+")"+
		"+(SELECT COUNT(*) FROM mysql.db WHERE "+match+");")
	if err != nil || n != 0 {
		return fmt.Errorf("verification account may already exist: %w", errSaaSConflict)
	}
	createdDB, createdUser := false, false
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		if createdUser {
			retErr = errors.Join(retErr, e.dbRun(cleanup, instance, "", "DROP USER "+account+";"))
		}
		if createdDB {
			retErr = errors.Join(retErr, e.dbRun(cleanup, instance, "", "DROP DATABASE "+schema+";"))
		}
	}()
	if err := e.dbRun(ctx, instance, "", "CREATE DATABASE "+schema+" CHARACTER SET "+expected.Charset+" COLLATE "+expected.Collation+";"); err != nil {
		return err
	}
	createdDB = true
	if err := e.dbRun(ctx, instance, "", "CREATE USER "+account+" IDENTIFIED BY "+sqlLiteral(password)+" ACCOUNT LOCK;"); err != nil {
		return err
	}
	createdUser = true
	if err := e.dbRun(ctx, instance, "", "GRANT ALL PRIVILEGES ON "+schema+".* TO "+account+"; ALTER USER "+account+" ACCOUNT UNLOCK;"); err != nil {
		return err
	}
	if err := load(name, password); err != nil {
		return err
	}
	if err := e.dbRun(ctx, instance, "", "ALTER USER "+account+" ACCOUNT LOCK;"); err != nil {
		return err
	}
	observed, err := e.saasMySQLRecycleSnapshot(ctx, instance, model.Resource{Name: name})
	if err != nil {
		return fmt.Errorf("could not fingerprint verified recycle contents: %w", err)
	}
	if observed.Content != expected.Content {
		return fmt.Errorf("restored recycle contents differ: %w", errSaaSConflict)
	}
	if keep != nil {
		// Cut access before making the staged schema available to later runs.
		if err := e.dbRun(ctx, instance, "", "DROP USER "+account+";"); err != nil {
			return err
		}
		createdUser = false
		// If saving the journal has an uncertain result, leave the isolated
		// schema in place: a matching receipt can adopt it on the next run.
		createdDB = false
		return keep(name, observed)
	}
	return nil
}

func (e *Engine) saasMySQLImportVerifiedArchive(ctx context.Context, instance model.Resource, schema, user, password string, vault *security.Vault, archive *os.File, sha string) error {
	if !logicSQLName(schema) || !logicSQLName(user) || !saasDigest.MatchString(sha) {
		return errSaaSConflict
	}
	args := []string{"--no-defaults", "--protocol=TCP", "-h127.0.0.1", "-P" + strconv.Itoa(instance.Config.Int("port")), "-u" + user,
		"--binary-mode", "--batch", "--local-infile=0", "--skip-reconnect", "--", schema}
	binary := filepath.Join(e.Root, "instances", instance.ID, "runtime", "bin", "mysql")
	switch instance.Config.String("mode") {
	case "docker":
		binary = "docker"
		args = append([]string{"exec", "-i", "-e", "MYSQL_PWD", "opsview-" + instance.ID, "mysql"}, args...)
	case "native":
	default:
		return errSaaSConflict
	}
	plain, sink := io.Pipe()
	finished := make(chan error, 1)
	go func() {
		hash := sha256.New()
		err := security.DecryptFileTo(vault, io.TeeReader(&contextReader{ctx: ctx, r: archive}, hash), sink)
		if err == nil && hex.EncodeToString(hash.Sum(nil)) != sha {
			err = errSaaSConflict
		}
		_ = sink.CloseWithError(err)
		finished <- err
	}()
	// The archive is generated by this node. Suppress mysql output even on
	// error; it can contain row values or parts of the archive.
	code := 0
	err := run(ctx, func(line string) {
		if tail, ok := strings.CutPrefix(line, "ERROR "); ok {
			first, _, _ := strings.Cut(tail, " ")
			code, _ = strconv.Atoi(first)
		}
	}, "", []string{"MYSQL_PWD=" + password}, plain, binary, args...)
	_ = plain.Close()
	if decryptErr := <-finished; err != nil || decryptErr != nil {
		return errors.Join(fmt.Errorf("recycle verification import failed (MySQL code %d): %w", code, errSaaSConflict), ctx.Err())
	}
	return ctx.Err()
}
