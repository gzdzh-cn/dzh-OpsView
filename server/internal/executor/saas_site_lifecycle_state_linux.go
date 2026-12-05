//go:build linux

package executor

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"

	"opsview/internal/saasruntime"
	"opsview/internal/security"
)

// restoreMissingSaaSState only repairs a completely absent state file at the
// verified recycled boundary. Existing state, even if unreadable, is not
// replaced. The full sealed stream and its digest are checked before linking.
func (e *Engine) restoreMissingSaaSState(ctx context.Context, managed *os.Root, services []saasService, b saasSiteBackupBinding, backup saasSiteBackupReceipt) error {
	const stateName = "state/messages.sqlite"
	if _, err := managed.Lstat(stateName); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := saasVerifySuspendedServices(ctx, services); err != nil {
		return err
	}
	var service saasService
	for _, item := range services {
		if item.Manifest == b.Installed.Manifest {
			service = item
			break
		}
	}
	if service.Manifest == "" || backup.Binding != b ||
		saasCheckManagedDir(managed, "state", service.UID, service.GID, 0700) != nil {
		return errSaaSConflict
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := managed.Lstat(stateName + suffix); !errors.Is(err, os.ErrNotExist) {
			return errSaaSConflict
		}
	}
	base, err := safePath(e.Root, filepath.Join("saas-site-backups", b.Owner.Resource, b.Request))
	if err != nil {
		return err
	}
	sealed, err := os.OpenRoot(base)
	if err != nil {
		return err
	}
	defer sealed.Close()
	before, err := sealed.Lstat(saasSiteArchive)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm() != 0600 || before.Size() != backup.Bytes {
		return errSaaSConflict
	}
	source, err := sealed.Open(saasSiteArchive)
	if err != nil {
		return err
	}
	defer source.Close()
	if checked, err := source.Stat(); err != nil || !os.SameFile(before, checked) {
		return errSaaSConflict
	}

	vault, err := security.OpenVault(filepath.Join(e.Root, "backup.key"))
	if err != nil {
		return err
	}
	// Keep the extraction outside the site account's writable directory
	// until all bytes and SQLite ownership have been verified.
	stage, err := os.MkdirTemp(filepath.Dir(base), ".restore-state-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	root, err := os.OpenRoot(stage)
	if err != nil {
		return err
	}
	defer root.Close()
	check := sha256.New()
	r, w := io.Pipe()
	defer r.Close()
	drained := make(chan error, 1)
	go func() {
		err := security.DecryptFileTo(vault, io.TeeReader(&contextReader{ctx: ctx, r: source}, check), w)
		_ = w.CloseWithError(err)
		drained <- err
	}()
	extractErr := extractSaaSState(ctx, r, root)
	if extractErr != nil {
		_ = r.CloseWithError(extractErr)
		<-drained
		return extractErr
	}
	if err := <-drained; err != nil {
		return err
	}
	if hex.EncodeToString(check.Sum(nil)) != backup.SHA256 {
		return errSaaSConflict
	}
	name := filepath.Join(stage, "messages.sqlite")
	if err := saasruntime.VerifyStateSnapshot(ctx, name, b.Owner.Site); err != nil {
		return err
	}
	if err := os.Chown(name, service.UID, service.GID); err != nil {
		return err
	}
	f, err := root.Open("messages.sqlite")
	if err != nil {
		return err
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Both directories are on the registered data filesystem. A no-replace
	// rename means unexpected resources or a different filesystem stay put.
	if err := renameFileEntry(root, "messages.sqlite", managed, stateName, true); err != nil {
		return err
	}
	return saasSyncDir(managed, "state")
}

func extractSaaSState(ctx context.Context, in io.Reader, stage *os.Root) error {
	gzipReader, err := gzip.NewReader(&contextReader{ctx: ctx, r: in})
	if err != nil {
		return err
	}
	defer gzipReader.Close()
	reader := tar.NewReader(gzipReader)
	found := false
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if header.Name != "managed/state/messages.sqlite" {
			continue
		}
		if found || header.Typeflag != tar.TypeReg || header.Size < 1 || header.Size > fileArchiveLimit {
			return errSaaSConflict
		}
		if err := saasWriteNew(stage, "messages.sqlite", 0600, func(out io.Writer) error {
			_, err := io.CopyN(out, reader, header.Size)
			return err
		}); err != nil {
			return err
		}
		found = true
	}
	if !found {
		return errSaaSConflict
	}
	// Consume the gzip trailer and the authenticated stream terminator.
	// This also joins the decryption writer before comparing its hash.
	_, err = io.Copy(io.Discard, gzipReader)
	return err
}
