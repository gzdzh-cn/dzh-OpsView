//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"opsview/internal/model"
)

// Remove only the verified recycle tombstone. Keeping the original archive,
// disabled units and private data also allows recovery after a panel restart.
func (e *Engine) deleteRetiredSaaSIngress(ctx context.Context, lifecycle, ingress *os.Root, target saasManagedTarget, services []saasService,
	record saasRecycleRecord, proveRecycled func(context.Context) error, log func(string)) (model.Config, error) {
	const journal = "panel-delete.json"
	type deletion struct {
		Binding saasSiteBackupBinding
		Archive string
		Ingress string
	}
	if err := saasVerifySuspendedServices(ctx, services); err != nil {
		return nil, err
	}
	want := deletion{record.Binding, record.Archive, record.Tombstone}
	var saved deletion
	err := saasLoad(lifecycle, journal, &saved)
	if err != nil && !errors.Is(err, os.ErrNotExist) || err == nil && saved != want {
		return nil, errSaaSConflict
	}
	name := record.Binding.Owner.Resource + ".conf"
	data, readErr := saasConfigRead(ingress, name)
	if readErr != nil || len(data) > 0 && saasHash(data) != record.Tombstone || len(data) == 0 && err != nil {
		return nil, errors.Join(errSaaSConflict, readErr)
	}
	if len(data) > 0 {
		if err := proveRecycled(ctx); err != nil {
			return nil, err
		}
		if err := saasJSON(lifecycle, journal, want); err != nil {
			return nil, err
		}
		if err := saasRemoveConfig(ingress, name); err != nil {
			return nil, err
		}
	}
	blocked := []string{target.Domain, target.CertDir, "/" + name, filepath.Dir(lifecycle.Name())}
	for _, service := range services {
		blocked = append(blocked, service.SockDir)
	}
	if err := e.saasDrainReclaimWeb(ctx, target.Instance, blocked); err != nil {
		if len(data) > 0 {
			restore, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer cancel()
			if _, status := ingress.Lstat(name); errors.Is(status, os.ErrNotExist) {
				if restoreErr := saasAtomic(ingress, name, 0644, data); restoreErr != nil {
					return nil, errors.Join(err, restoreErr)
				}
				return nil, errors.Join(err, e.webConfig(restore, target.Instance, log, true))
			}
		}
		return nil, err
	}
	log("已撤下原站点公网入口并核验在用 Web 配置，原备份保留")
	return model.Config{"state": "deleted", "steps": model.Config{"phase": "ingress-removed", "archiveRetained": true}}, nil
}
