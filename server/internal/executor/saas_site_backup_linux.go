//go:build linux

package executor

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"

	"opsview/internal/dao"
	"opsview/internal/model"
)

// This operation is only available to the privileged executor. A lifecycle
// task supplies the registered disabled site and the sealed release digest.
func (e *Engine) saasSiteBackup(ctx context.Context, op model.Operation, emit func(string)) (model.Config, error) {
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	binding := siteBackupBinding(op.Resource, op.Params, op.Params.String("saasRequest"))
	if op.Resource.Kind != "site" || dao.SitePolicyMode(op.Resource) != "disabled" || !binding.valid() {
		return nil, errSaaSConflict
	}
	binding, err := e.saasBindBackupAliases(ctx, op.Resource, op.Params, binding)
	if err != nil {
		return nil, err
	}
	receipt, err := e.sealSaaSSiteBackup(ctx, binding, func() error {
		return e.verifySaaSStoppedSite(ctx, op.Resource, op.Params, binding)
	})
	if err != nil {
		return nil, err
	}
	emit("受管站发布、配置和运行状态已完成加密备份及还原校验")
	return model.Config{"state": "sealed", "request_id": binding.Request, "sha256": receipt.SHA256,
		"bytes": receipt.Bytes, "created_at": receipt.Created}, nil
}

// Read the protected registry and render the exact alias segment before
// binding a backup to it. The machine cannot submit paths or digests here.
func (e *Engine) saasBindBackupAliases(ctx context.Context, ref model.Resource, p model.Config, binding saasSiteBackupBinding) (saasSiteBackupBinding, error) {
	dir, err := safePath(e.Root, filepath.Join("saas-managed", binding.Owner.Resource))
	if err != nil {
		return binding, err
	}
	managed, err := os.OpenRoot(dir)
	if err != nil {
		return binding, err
	}
	defer managed.Close()
	registry, err := saasActivationSecondaryRegistry(managed, binding.Owner, ref.Config.String("domains"))
	if err != nil || len(registry.Registry.Items) == 0 {
		return binding, err
	}
	addresses, err := saasOperationAddresses(p)
	if err != nil {
		return binding, err
	}
	return e.saasBindBackupRegistry(ctx, managed, binding, registry, addresses)
}

func (e *Engine) saasBindBackupRegistry(ctx context.Context, managed *os.Root, binding saasSiteBackupBinding, registry saasSecondaryRegistryState, addresses []netip.Addr) (saasSiteBackupBinding, error) {
	if len(registry.Registry.Items) == 0 {
		return binding, nil
	}
	secondary, err := e.saasSecondaryForRelease(ctx, managed, registry, binding.Installed, addresses)
	if err != nil {
		return binding, err
	}
	info, err := managed.Stat(".")
	if err != nil {
		return binding, err
	}
	if err := saasCheckSecondaryGrant(managed, secondary.Grant, int(info.Sys().(*syscall.Stat_t).Gid)); err != nil {
		return binding, err
	}
	raw, err := saasRead(managed, saasSecondaryRegistryFile, 32<<10)
	if err != nil {
		return binding, err
	}
	binding.SecondaryConf, binding.SecondaryGrant, binding.SecondaryRegistry = saasHash(secondary.Conf), saasHash(secondary.Grant), saasHash(raw)
	return binding, nil
}

func siteBackupBinding(ref model.Resource, p model.Config, request string) saasSiteBackupBinding {
	return saasSiteBackupBinding{
		Owner:   saasCandidateOwner{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Resource: ref.ID},
		Request: request, Instance: ref.Config.String("instanceId"), Version: ref.Revision,
		Installed: saasActivated{Revision: ref.Config.String("saasManagedRevision"), Manifest: p.String("saasManifest")},
		Ingress:   ref.Config.String("configHash"), Policy: ref.Config.String("saasPolicyDigest"),
	}
}

func (e *Engine) verifySaaSStoppedSite(ctx context.Context, ref model.Resource, p model.Config, binding saasSiteBackupBinding) error {
	out, err := e.saasSitePolicyLocked(ctx, model.Operation{Name: saasSitePolicyObserve, Resource: ref, Params: p}, func(string) {})
	if err != nil || out.String("mode") != "disabled" || out.String("effective_mode") != "disabled" ||
		out.String("installed_revision") != binding.Installed.Revision || out.Int("policy_version") != dao.SitePolicyVersion(ref) ||
		out.String("policy_sha256") != binding.Policy {
		return errors.Join(errSaaSConflict, err)
	}
	return ctx.Err()
}
