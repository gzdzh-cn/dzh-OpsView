//go:build linux

package executor

import (
	"context"
	"maps"
	"net"
	"os"
	"path/filepath"

	"opsview/internal/dao"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

func saasEditorResource(site model.Resource, edit saasintegration.SiteEditFields) model.Resource {
	site.Config = maps.Clone(site.Config)
	site.Name = edit.Name
	site.Config["note"] = edit.Note
	site.Config["expiresAt"] = edit.ExpiresAt
	return site
}

func saasSameEditableFields(a, b model.Resource) bool {
	return a.Name == b.Name && a.Config.String("note") == b.Config.String("note") &&
		a.Config.String("expiresAt") == b.Config.String("expiresAt")
}

// A prepared site stays stopped. In that case the encrypted executor record
// is the effective metadata and its compare-and-replace is atomic on its own.
// Record the exact request alongside the new version so a lost response can
// be recovered without adopting metadata changed by an unrelated operation.
func (e *Engine) saasEditPreparedSite(ctx context.Context, op model.Operation, spec saasintegration.SitePolicySpec, write bool, log func(string)) (model.Config, error) {
	ref, p := op.Resource, op.Params
	request := p.String("saasRequest")
	domain, iid := ref.Config.String("domains"), ref.Config.String("instanceId")
	ingressHash := ref.Config.String("configHash")
	if !saasID.MatchString(iid) || !saasDigest.MatchString(ingressHash) ||
		ref.Status != "stopped" || ref.Config.String("type") != "static" || !ref.Config.Bool("disabled") ||
		ref.Config.Bool("expirySuspended") || ref.Config.String("saasPolicyDigest") != "" {
		return nil, errSaaSConflict
	}
	if managed, err := e.saasIngressManaged(ref.ID); err != nil || managed {
		return nil, errSaaSConflict
	}
	local, err := e.load(ref.ID)
	if err != nil || local.Status != "stopped" || !local.Config.Bool("disabled") ||
		local.Config.Bool("expirySuspended") || local.Config.Bool("tls") != ref.Config.Bool("tls") ||
		local.Config.String("type") != "static" || local.Config.String("saasManagedRevision") != "" ||
		local.Config.String("domains") != domain || local.Config.String("instanceId") != iid ||
		local.Config.String("configHash") != ingressHash || !saasDigest.MatchString(local.Config.String("saasPrepareProof")) {
		return nil, errSaaSConflict
	}
	currentVersion := dao.SitePolicyVersion(ref)
	executorVersion := dao.SitePolicyVersion(local)
	matches := saasSameEditableFields(local, ref) && executorVersion == currentVersion
	if !matches {
		if !write || currentVersion+1 != executorVersion || local.Config.String("saasLastSiteEdit") != request ||
			!saasSameEditableFields(local, saasEditorResource(ref, spec.Settings)) {
			return nil, errSaaSConflict
		}
	}
	inst, err := e.load(iid)
	if err != nil || inst.Kind != "instance" || !model.IsWebServer(inst.Config.String("software")) || inst.Config.String("mode") != "native" {
		return nil, errSaaSConflict
	}
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	path := filepath.Join("instances", iid, "conf", "sites", ref.ID+".conf")
	raw, err := saasRead(root, path, 1<<20)
	if err != nil || saasHash(raw) != ingressHash {
		return nil, errSaaSConflict
	}
	if err := probeSaaSWebConfig(ctx, inst, raw); err != nil {
		return nil, err
	}
	if err := probeSaaSDisabled(ctx, inst, domain); err != nil {
		return nil, err
	}
	if ref.Config.Bool("tls") {
		addresses, err := saasOperationAddresses(p)
		if err != nil {
			return nil, err
		}
		target, err := e.saasResolveManagedTargetWithExpiry(ctx, local, addresses, net.DefaultResolver, nil, true)
		if err != nil {
			return nil, err
		}
		if err := saasProbeManagedDisabledHTTPS(ctx, domain, target.Addresses, target.Certificate); err != nil {
			return nil, err
		}
	}
	confirmed, err := saasRead(root, path, 1<<20)
	if err != nil || saasHash(confirmed) != ingressHash {
		return nil, errSaaSConflict
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if write {
		currentVersion++
		if matches {
			edited := saasEditorResource(local, spec.Settings)
			edited.Config["saasLastSiteEdit"] = request
			edited.Config["saasPolicyVersion"] = currentVersion
			edited.Config["saasPreparedEditVersion"] = currentVersion
			if err := e.save(edited); err != nil {
				return nil, err
			}
		}
		log(saasSitePolicyProbeComplete)
	}
	return model.Config{"installed_revision": "", "policy_version": currentVersion, "mode": "prepared",
		"effective_mode": "prepared", "policy_sha256": ingressHash}, ctx.Err()
}
