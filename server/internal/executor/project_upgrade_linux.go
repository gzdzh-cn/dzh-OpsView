package executor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func (web projectWeb) upgradeManagedProject(w http.ResponseWriter, r *http.Request, p projectRecord, cfg projectProfile, file, code string, source []byte) error {
	var request struct{ From, To string }
	if json.NewDecoder(io.LimitReader(r.Body, 2048)).Decode(&request) != nil || !saasDigest.MatchString(request.From) || !saasDigest.MatchString(request.To) || request.To != cfg.Digest || p.Digest != request.From && p.Digest != request.To {
		return errSaaSConflict
	}
	if err := web.projectOwned(p, code); err != nil {
		return err
	}
	raw, err := os.ReadFile(p.dataPath())
	var meta projectInstall
	if err != nil || json.Unmarshal(raw, &meta) != nil || meta.Code != code || meta.Site != p.Site || meta.Tenant != p.Tenant || meta.Host != p.Domain {
		return errSaaSConflict
	}
	if _, err := os.Lstat(p.Root + "/site-state/receipts/disabled"); !errors.Is(err, os.ErrNotExist) {
		return errSaaSConflict
	}
	bin := p.Root + "/site-state/bin"
	if real, e := filepath.EvalSymlinks(bin); e != nil || real != bin {
		return errSaaSConflict
	}
	readBinary := func(name string) ([]byte, error) {
		path := bin + "/" + name + "/" + p.application().Program
		if !saasProtectedFile(path, true) {
			return nil, errSaaSConflict
		}
		return os.ReadFile(path)
	}
	current, err := readBinary("current")
	if err != nil {
		return err
	}
	actual := saasHash(current)
	if p.Digest == request.To && actual == request.To {
		return web.verifyManagedProject(r.Context(), p, cfg, meta, w, false)
	}
	if actual != p.Digest && actual != request.To {
		return errSaaSConflict
	}
	if actual == p.Digest {
		// Early projects unpacked uploads with 0750. Narrow the site-owned
		// directory via a no-follow file descriptor before the strict installer.
		fd, e := unix.Open(p.Root+"/uploads", unix.O_NOFOLLOW|unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if e != nil {
			return e
		}
		defer unix.Close(fd)
		var st unix.Stat_t
		owner, e := os.Stat(p.Root + "/site-state/data")
		if e != nil || unix.Fstat(fd, &st) != nil || st.Uid < 100 || st.Uid != owner.Sys().(*syscall.Stat_t).Uid || st.Gid != owner.Sys().(*syscall.Stat_t).Gid {
			return errSaaSConflict
		}
		if st.Mode&0777 == 0750 {
			if err := unix.Fchmod(fd, 0700); err != nil {
				return err
			}
		}
		if err := projectCommand(r.Context(), "systemctl", "stop", "opsview-saas-"+code); err != nil {
			return err
		}
		if err := installApplicationBytes(r.Context(), p, source, cfg.Digest); err != nil {
			return errors.Join(err, projectCommand(context.WithoutCancel(r.Context()), "systemctl", "start", "opsview-saas-"+code))
		}
	}
	unit := "opsview-saas-" + code
	restart := func(ctx context.Context, profile projectProfile) error {
		if err := projectCommand(ctx, "systemctl", "restart", unit); err != nil {
			return err
		}
		if err := waitRuntime(ctx, p, false); err != nil {
			return err
		}
		return web.verifyManagedProject(ctx, p, profile, meta, io.Discard, false)
	}
	// The exchange commits current before staging is promoted to previous.
	// On a retry, finish that second rename only for the registered old binary.
	if actual == request.To && !validProjectBinary(bin+"/previous/"+p.application().Program, p.Digest) {
		if err := recoverProjectPrevious(bin, p.application().Program, p.Digest); err != nil {
			return err
		}
	}
	previous, err := readBinary("previous")
	if err != nil || saasHash(previous) != p.Digest {
		if actual == p.Digest && validProjectBinary(p.executable(), cfg.Digest) {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 45*time.Second)
			defer cancel()
			if e := installApplicationBytes(ctx, p, current, p.Digest); e != nil {
				return errors.Join(errSaaSConflict, e)
			}
			cfg.Digest = p.Digest
			return errors.Join(errSaaSConflict, restart(ctx, cfg))
		}
		return errSaaSConflict
	}
	next := p
	next.Digest = cfg.Digest
	if err = restart(r.Context(), cfg); err == nil {
		err = web.apply(r.Context(), next)
	}
	if err == nil {
		err = web.engine.saveProject(file, next)
	}
	if err != nil {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 45*time.Second)
		defer cancel()
		if revert := installApplicationBytes(ctx, p, previous, p.Digest); revert != nil {
			return errors.Join(err, revert)
		}
		cfg.Digest = p.Digest
		return errors.Join(err, restart(ctx, cfg))
	}
	return web.verifyManagedProject(r.Context(), next, cfg, meta, w, false)
}

func recoverProjectPrevious(path, program, digest string) error {
	bin, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	defer bin.Close()
	st, err := bin.Stat(".")
	if err != nil {
		return err
	}
	gid := int(st.Sys().(*syscall.Stat_t).Gid)
	for _, name := range []string{".", "staging", "previous"} {
		err := saasCheckManagedDir(bin, name, 0, gid, 0750)
		if name == "previous" && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
	}
	staged := filepath.Join(path, "staging", program)
	entries, err := os.ReadDir(filepath.Dir(staged))
	if err != nil || len(entries) != 1 || entries[0].Name() != program || !validProjectBinary(staged, digest) {
		return errSaaSConflict
	}
	// Never recursively remove a previous directory during recovery.
	if _, err = bin.Lstat("previous"); err == nil {
		if err = renameSiteEntry(bin, "staging", "previous", unix.RENAME_EXCHANGE); err != nil {
			return err
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if err = renameSiteEntry(bin, "staging", "previous", unix.RENAME_NOREPLACE); err != nil {
			return err
		}
	} else {
		return err
	}
	return saasSyncDir(bin, ".")
}
