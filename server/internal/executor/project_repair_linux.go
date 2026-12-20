package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// The old registration stays authoritative until the replacement passes the
// visitor and TLS checks. Keep it as a receipt for a lost final response.
func (web projectWeb) repairInstall(ctx context.Context, old, next projectRecord, from string, source []byte) (func() error, error) {
	expected := next
	expected.Digest = from
	if !saasDigest.MatchString(from) || expected != old || next.Digest == from {
		return nil, errSaaSConflict
	}
	item, err := web.engine.load("project-task-" + old.Request)
	if err != nil || item.Kind != "project-task" || item.Status == "ready" || item.Status == "removed" || item.Status == "removing" || item.Name != old.Domain || item.Config.String("digest") != old.Digest && item.Config.String("digest") != next.Digest {
		return nil, errSaaSConflict
	}
	code := filepath.Base(old.Root)
	if err = web.partialOwned(old, code); err != nil {
		return nil, err
	}
	id := "repair-" + old.Request
	if previous, e := web.engine.readProject(id); errors.Is(e, os.ErrNotExist) {
		if err = web.engine.saveProject(id, old); err != nil {
			return nil, err
		}
	} else if e != nil || previous != old {
		return nil, errSaaSConflict
	}
	if _, err = os.Lstat(old.Root + "/site-state/config/site.json"); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !saasProtectedFile(old.Root+"/site-state/config/site.json", false) {
		return nil, errSaaSConflict
	}
	unit := "opsview-saas-" + code
	_, err = os.Lstat("/etc/systemd/system/" + unit + ".service")
	hadService := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	oldActive := validProjectBinary(old.executable(), old.Digest)
	if !oldActive && !validProjectBinary(next.executable(), next.Digest) {
		return nil, errSaaSConflict
	}
	if hadService {
		if err = projectCommand(ctx, "systemctl", "stop", unit); err != nil {
			return nil, err
		}
	}
	previous := old.Root + "/site-state/bin/previous/" + old.application().Program
	if oldActive {
		if err = installApplicationBytes(ctx, next, source, next.Digest); err != nil {
			if hadService && validProjectBinary(old.executable(), old.Digest) {
				recoverCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
				defer cancel()
				return nil, errors.Join(err, projectCommand(recoverCtx, "systemctl", "start", unit))
			}
			return nil, err
		}
	}
	if !validProjectBinary(next.executable(), next.Digest) {
		return nil, errSaaSConflict
	}
	if !validProjectBinary(previous, old.Digest) {
		if err = recoverProjectPrevious(old.Root+"/site-state/bin", old.application().Program, old.Digest); err != nil {
			return nil, err
		}
	}
	return func() error {
		rollback, cancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
		defer cancel()
		if !validProjectBinary(previous, old.Digest) {
			return errSaaSConflict
		}
		raw, e := os.ReadFile(previous)
		if e != nil {
			return e
		}
		if _, e = os.Stat("/etc/systemd/system/" + unit + ".service"); e == nil {
			if e = projectCommand(rollback, "systemctl", "stop", unit); e != nil {
				return e
			}
		}
		if e = installApplicationBytes(rollback, old, raw, old.Digest); e != nil {
			return e
		}
		// Roll back the executable identity without discarding the failed
		// attempt's checkpoint and timings before recordInstallFailure runs.
		current, e := web.engine.load(item.ID)
		if e != nil {
			return e
		}
		current.Config["digest"] = old.Digest
		if e = web.engine.save(current); e != nil {
			return e
		}
		if hadService {
			return projectCommand(rollback, "systemctl", "start", unit)
		}
		return nil
	}, nil
}
