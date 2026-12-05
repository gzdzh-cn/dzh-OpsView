//go:build linux

package executor

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"

	"opsview/internal/saasintegration"
	"opsview/internal/security"
)

// Rehearse installation in a fresh schema under an import account confined to
// that schema. The protected target receipt can keep the verified schema for
// later adoption; a success here does not modify the live site or its account.
func (e *Engine) stageSaaSMySQLHandoff(ctx context.Context, key saasintegration.ActivationKey, att saasintegration.MySQLHandoffAttestation,
	peer ed25519.PublicKey, stage *os.Root, vault *security.Vault, keep func(string, saasMySQLDatabaseSnapshot) error) error {
	db := att.Database
	if !key.Valid() || key.Node != att.TargetNode || key.Site != att.Site || key.Request != att.TargetRequest ||
		!att.Verify(peer) || stage == nil || vault == nil || saasCheckManagedDir(stage, ".", 0, 0, 0700) != nil {
		return fmt.Errorf("MySQL handoff stage identity: %w", errSaaSConflict)
	}
	instance, err := e.load(db.TargetServer)
	if err != nil {
		return fmt.Errorf("MySQL handoff target instance unavailable: %w", errSaaSConflict)
	}
	target, err := e.saasMySQLMigrationServer(ctx, instance, true)
	if err != nil || target.UUID == db.ServerUUID || target.CaseMode != db.CaseMode {
		return fmt.Errorf("MySQL handoff target server is shared or uses incompatible table-name rules: %w", errSaaSConflict)
	}
	f, err := stage.OpenFile(saasMySQLHandoffCapture, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() < db.DumpBytes || st.Size() > 4<<30 {
		return fmt.Errorf("MySQL handoff encrypted file metadata: %w", errSaaSConflict)
	}
	var owner unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &owner); err != nil || owner.Uid != 0 || owner.Gid != 0 || owner.Nlink != 1 {
		return fmt.Errorf("MySQL handoff encrypted file ownership: %w", errSaaSConflict)
	}
	cipher := sha256.New()
	plain := sha256.New()
	bounded := &saasMySQLHandoffDigest{h: plain, left: db.DumpBytes}
	if err := security.DecryptFileTo(vault, io.TeeReader(&contextReader{ctx: ctx, r: f}, cipher), bounded); err != nil ||
		bounded.left != 0 || hex.EncodeToString(plain.Sum(nil)) != db.DumpSHA256 {
		return fmt.Errorf("MySQL handoff dump authentication: %w", errSaaSConflict)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	cipherSHA := hex.EncodeToString(cipher.Sum(nil))
	snapshot := saasMySQLDatabaseSnapshot{Charset: db.Charset, Collation: db.Collation, Content: db.Content, Identity: db.Identity}
	confirm := func() error {
		latest, err := e.load(instance.ID)
		if err != nil || latest.Revision != instance.Revision || latest.Config.String("mode") != instance.Config.String("mode") ||
			latest.Config.String("password") != instance.Config.String("password") {
			return fmt.Errorf("MySQL handoff target instance registration changed: %w", errSaaSConflict)
		}
		current, err := e.saasMySQLMigrationServer(ctx, latest, true)
		if err != nil || current != target {
			return fmt.Errorf("MySQL handoff target server changed: %w", errSaaSConflict)
		}
		return nil
	}
	record := keep
	if keep != nil {
		record = func(schema string, restored saasMySQLDatabaseSnapshot) error {
			if err := confirm(); err != nil {
				return err
			}
			return keep(schema, restored)
		}
	}
	if err := e.saasMySQLStageVerifiedSchema(ctx, instance, snapshot, record, func(name, password string) error {
		return e.saasMySQLImportVerifiedArchive(ctx, instance, name, name, password, vault, f, cipherSHA)
	}); err != nil {
		return err
	}
	return confirm()
}

type saasMySQLHandoffDigest struct {
	h    io.Writer
	left int64
}

func (w *saasMySQLHandoffDigest) Write(p []byte) (int, error) {
	if int64(len(p)) > w.left {
		return 0, errSaaSConflict
	}
	n, err := w.h.Write(p)
	w.left -= int64(n)
	return n, err
}
