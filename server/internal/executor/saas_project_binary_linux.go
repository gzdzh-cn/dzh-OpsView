//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"

	"opsview/internal/saasruntime"
)

func installApplicationBytes(ctx context.Context, p projectRecord, raw []byte, digest string) error {
	project := p.Root
	if os.Geteuid() != 0 || !saasruntime.ValidSiteProjectRoot(project) || !saasDigest.MatchString(digest) || !projectELF(raw) {
		return errSaaSConflict
	}
	if actual, err := filepath.EvalSymlinks(project); err != nil || actual != project {
		return errSaaSConflict
	}
	account, err := user.Lookup("cms-" + filepath.Base(project))
	if err != nil {
		return err
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil || uid < 100 {
		return errSaaSConflict
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil || gid < 100 {
		return errSaaSConflict
	}
	if len(raw) > siteEngineMaxBytes || saasHash(raw) != digest {
		return errors.New("invalid project binary digest")
	}
	root, err := os.OpenRoot(project)
	if err != nil {
		return err
	}
	defer root.Close()
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	st, err := dir.Stat()
	if err != nil || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Sys().(*syscall.Stat_t).Gid != uint32(gid) || st.Mode()&os.ModeSticky == 0 || st.Mode().Perm()&0007 != 0 {
		return errSaaSConflict
	}
	return (saasService{UID: uid, GID: gid}).installProgram(ctx, root, raw, p.application().Program, p.application().Probe)
}
