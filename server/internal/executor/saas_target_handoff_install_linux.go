//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"opsview/internal/security"
)

const (
	saasTargetInstallJournal = "target-install.json"
	saasTargetInstallScratch = "incoming-messages.sqlite"
	saasTargetMessagesFile   = "state/messages.sqlite"
)

type saasTargetInstallRecord struct {
	Binding   SaaSTargetHandoffBinding
	Candidate string
	Manifest  string
	UID, GID  int
	Dev, Ino  uint64
}

// Arm and install only into the service's absent SQLite state. The journal
// records the actual inode before the no-replace rename. A retry after the
// service has started may accept that inode, but must never rewrite it.
func (e *Engine) installSaaSTargetHandoff(ctx context.Context, control, runtime *os.Root, service saasService, q SaaSTargetHandoffBinding, candidate string) error {
	if err := e.verifySaaSTargetSource(q); err != nil {
		return err
	}
	if !saasID.MatchString(candidate) || !saasDigest.MatchString(service.Manifest) ||
		q.Resource != service.Resource || service.MessageCredential != "" ||
		runtime.Name() != filepath.Join(e.Root, "saas-managed", service.Resource) {
		return errSaaSConflict
	}
	if err := saasCheckManagedDir(runtime, "state", service.UID, service.GID, 0700); err != nil {
		return err
	}
	rec, err := e.readSaaSTargetHandoff(ctx, control, q)
	if err != nil {
		return err
	}
	return e.installSaaSTargetCompanion(ctx, control, runtime, service, q, candidate, saasTargetHandoffFinal, rec.StateSHA, rec.StateBytes)
}

func (e *Engine) installSaaSTargetCompanion(ctx context.Context, control, runtime *os.Root, service saasService, q SaaSTargetHandoffBinding,
	candidate, packet, stateSHA string, stateBytes int64) error {
	if !q.Valid() || !saasID.MatchString(candidate) || !saasDigest.MatchString(service.Manifest) || !saasDigest.MatchString(stateSHA) || stateBytes < 1 ||
		q.Resource != service.Resource || (service.MessageCredential != "") != q.MySQL.Database.Messages ||
		runtime.Name() != filepath.Join(e.Root, "saas-managed", q.Resource) ||
		q.IsMySQL() && packet != saasMySQLTargetState || !q.IsMySQL() && packet != saasTargetHandoffFinal {
		return errSaaSConflict
	}
	if err := saasCheckManagedDir(runtime, "state", service.UID, service.GID, 0700); err != nil {
		return err
	}
	want := saasTargetInstallRecord{Binding: q, Candidate: candidate, Manifest: service.Manifest, UID: service.UID, GID: service.GID}
	var previous saasTargetInstallRecord
	switch err := saasLoad(control, saasTargetInstallJournal, &previous); {
	case err == nil:
		expected := want
		expected.Dev, expected.Ino = previous.Dev, previous.Ino
		if previous != expected || previous.Ino == 0 {
			return errSaaSConflict
		}
		if st, err := runtime.Lstat(saasTargetMessagesFile); err == nil {
			sys, valid := targetStateFile(st)
			if !valid || !targetInstallOwns(sys, previous) {
				return errSaaSConflict
			}
			if _, err := control.Lstat(saasTargetInstallScratch); !errors.Is(err, os.ErrNotExist) {
				return errSaaSConflict
			}
			return ctx.Err()
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		// The only resumable missing-state case is the exact staged inode
		// still waiting for its recorded rename. Never recreate it here.
		st, err := control.Lstat(saasTargetInstallScratch)
		if err != nil {
			return errSaaSConflict
		}
		sys, valid := targetStateFile(st)
		if !valid || !targetInstallOwns(sys, previous) {
			return errSaaSConflict
		}
		sha, size, err := saasSiteArchiveDigest(ctx, control, saasTargetInstallScratch)
		if err != nil || sha != stateSHA || size != stateBytes {
			return errSaaSConflict
		}
		return commitTargetState(ctx, control, runtime)
	case !errors.Is(err, os.ErrNotExist):
		return err
	}
	if err := expectEmptyTargetState(runtime); err != nil {
		return err
	}
	// Any orphan before journal publication is exclusively this workspace's
	// fixed incoming file; never touch any destination DB or sidecar here.
	if st, err := control.Lstat(saasTargetInstallScratch); err == nil {
		owner, valid := targetStateFile(st)
		if !valid || owner.Uid != 0 && owner.Uid != uint32(service.UID) ||
			owner.Gid != 0 && owner.Gid != uint32(service.GID) {
			return errSaaSConflict
		}
		if err := control.Remove(saasTargetInstallScratch); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	pack, err := control.OpenRoot(packet)
	if err != nil {
		return err
	}
	defer pack.Close()
	cipher, err := pack.OpenFile(saasTargetHandoffData, fileNoFollow(), 0)
	if err != nil {
		return err
	}
	defer cipher.Close()
	vault, err := e.saasTargetHandoffVault(false)
	if err != nil {
		return err
	}
	if err := saasWriteNew(control, saasTargetInstallScratch, 0600, func(out io.Writer) error {
		h := sha256.New()
		w := &saasHandoffWriter{remaining: stateBytes, out: io.MultiWriter(out, h)}
		if err := security.DecryptFileTo(vault, &contextReader{ctx: ctx, r: cipher}, w); err != nil {
			return err
		}
		if w.remaining != 0 || hex.EncodeToString(h.Sum(nil)) != stateSHA {
			return errSaaSConflict
		}
		return ctx.Err()
	}); err != nil {
		return err
	}
	f, err := control.OpenFile(saasTargetInstallScratch, fileNoFollow(), 0)
	if err != nil {
		return err
	}
	if err = errors.Join(f.Chown(service.UID, service.GID), f.Sync(), f.Close()); err != nil {
		return err
	}
	st, err := control.Lstat(saasTargetInstallScratch)
	if err != nil {
		return err
	}
	sys, valid := targetStateFile(st)
	if !valid || sys.Uid != uint32(service.UID) || sys.Gid != uint32(service.GID) || sys.Ino == 0 {
		return errSaaSConflict
	}
	want.Dev, want.Ino = uint64(sys.Dev), sys.Ino
	if err := saasJSON(control, saasTargetInstallJournal, want); err != nil {
		return err
	}
	return commitTargetState(ctx, control, runtime)
}

func targetStateFile(info os.FileInfo) (*syscall.Stat_t, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	return st, ok && info.Mode().IsRegular() && info.Mode().Perm() == 0600 && st.Nlink == 1 && st.Size > 0
}

func targetInstallOwns(st *syscall.Stat_t, rec saasTargetInstallRecord) bool {
	return uint64(st.Dev) == rec.Dev && st.Ino == rec.Ino && st.Uid == uint32(rec.UID) && st.Gid == uint32(rec.GID)
}

func expectEmptyTargetState(runtime *os.Root) error {
	dir, err := runtime.Open("state")
	if err != nil {
		return err
	}
	defer dir.Close()
	names, err := dir.Readdirnames(1)
	if len(names) != 0 || !errors.Is(err, io.EOF) {
		return errSaaSConflict
	}
	return nil
}

func commitTargetState(ctx context.Context, control, runtime *os.Root) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := expectEmptyTargetState(runtime); err != nil {
		return err
	}
	if err := renameFileEntry(control, saasTargetInstallScratch, runtime, saasTargetMessagesFile, true); err != nil {
		return err
	}
	return errors.Join(saasSyncDir(runtime, "state"), saasSyncDir(control, "."))
}

func checkTargetInstalled(control, runtime *os.Root, q SaaSTargetHandoffBinding, candidate, manifest string) error {
	var prior saasTargetInstallRecord
	if err := saasLoad(control, saasTargetInstallJournal, &prior); err != nil || prior.Binding != q ||
		prior.Candidate != candidate || prior.Manifest != manifest {
		return errSaaSConflict
	}
	info, err := runtime.Lstat(saasTargetMessagesFile)
	if err != nil {
		return err
	}
	if st, ok := targetStateFile(info); !ok || !targetInstallOwns(st, prior) {
		return errSaaSConflict
	}
	return nil
}
