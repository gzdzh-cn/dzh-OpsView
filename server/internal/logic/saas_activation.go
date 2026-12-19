package logic

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/netip"
	"slices"
	"time"

	"opsview/internal/dao"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

type saasActivationPolicy struct {
	Allowlist     string
	Addresses     []netip.Addr
	SiteEdit      bool
	TargetRestore bool
	TargetMySQL   bool
	SourceMySQL   bool
	SourceDomains bool
}

func (b *SaaSActivation) Versions(ctx context.Context, key saasintegration.ProvisionKey, resource string, before int) (saasintegration.ManagedVersions, error) {
	if b.App.saasActivationPolicy.Load() == nil {
		return saasintegration.ManagedVersions{}, saasintegration.ErrActivationDenied
	}
	return b.App.Store.ListSaaSManagedVersions(ctx, key, resource, before)
}

func (b *SaaSActivation) Difference(ctx context.Context, key saasintegration.ActivationKey, resource, base string) (saasintegration.VersionDifference, error) {
	var out saasintegration.VersionDifference
	baseline := key
	baseline.Request = base
	source, err := b.App.Store.BoundSaaSActivationStatus(ctx, baseline, resource)
	if err != nil {
		return out, err
	}
	target, err := b.App.Store.BoundSaaSActivationStatus(ctx, key, resource)
	if err != nil {
		return out, err
	}
	if source.State != "recorded" || target.State != "recorded" {
		return out, saasintegration.ErrActivationConflict
	}
	for _, hash := range []string{source.Manifest, target.Manifest} {
		cleared, err := b.App.Store.ReleaseManifestReclaimed(ctx, resource, hash)
		if err != nil {
			return out, err
		}
		if cleared {
			return out, saasintegration.ErrActivationConflict
		}
	}
	r, err := b.App.Store.ResourceContext(ctx, resource)
	if err != nil || r.Kind != "site" || b.App.Executor == nil {
		return out, saasintegration.ErrActivationBusy
	}
	reply, err := b.App.Executor.Execute(ctx, model.Operation{Name: "site.saas-managed-diff", Resource: r, Params: model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request,
		"saasBase": base, "saasBaseManifest": source.Manifest, "saasManifest": target.Manifest,
	}}, func(string) {})
	if err != nil || len(reply) != 3 || reply["pages"] == nil || reply["assets"] == nil || reply["runtime_changed"] == nil {
		return out, saasintegration.ErrActivationBusy
	}
	raw, err := json.Marshal(reply)
	if err != nil || json.Unmarshal(raw, &out) != nil || !out.Pages.Valid() || !out.Assets.Valid() {
		return out, saasintegration.ErrActivationBusy
	}
	out.Node, out.Site, out.Base, out.Target = key.Node, key.Site, base, key.Request
	return out, nil
}

func (b *SaaSActivation) SeedRelease(ctx context.Context, ref saasintegration.LocalPackage, resource string, delta *saasintegration.ReleaseDelta, panelDir string) error {
	if b.App.saasActivationPolicy.Load() == nil || b.App.Executor == nil || delta == nil {
		return saasintegration.ErrActivationDenied
	}
	site, err := b.App.Store.ResourceContext(ctx, resource)
	if err != nil || site.Kind != "site" || site.Revision != delta.ResourceVersion {
		return saasintegration.ErrActivationConflict
	}
	data, err := json.Marshal(delta)
	if err != nil {
		return err
	}
	_, err = b.App.Executor.Execute(ctx, model.Operation{Name: "site.saas-seed-release", Resource: site, Params: model.Config{
		"saasNode": ref.Node, "saasPrincipal": ref.Principal, "saasSite": ref.Site, "saasRequest": ref.Upload,
		"manifest": ref.Manifest, "panel_dir": panelDir, "delta": string(data),
	}}, func(string) {})
	return err
}

func (a *App) SetSaaSActivationPolicy(allowlist string, addresses []netip.Addr, targetRestore ...bool) {
	a.saasActivationPolicy.Store(&saasActivationPolicy{Allowlist: allowlist, Addresses: slices.Clone(addresses),
		TargetRestore: len(targetRestore) > 0 && targetRestore[0], TargetMySQL: len(targetRestore) > 1 && targetRestore[1]})
}

func (a *App) runSaaSActivation(ctx context.Context, task model.Task, op model.Operation, emit func(string)) {
	policy := a.saasActivationPolicy.Load()
	params := op.Params
	key := saasintegration.ActivationKey{Node: params.String("saasNode"), Principal: params.String("saasPrincipal"), Site: params.String("saasSite"), Request: params.String("saasRequest")}
	grant := saasintegration.ProvisionGrant{Fingerprint: params.String("saasCertificate"), Expires: int64(params.Int("saasCertificateExpiry"))}
	var target saasintegration.SaaSTargetHandoffBinding
	handoff := params.String("saasTargetHandoffReceipt") != ""
	validTarget := !handoff
	if handoff {
		raw, err := json.Marshal(params["saasTargetHandoffBinding"])
		validTarget = err == nil && json.Unmarshal(raw, &target) == nil && target.For(key, op.Resource.ID)
	}
	authorized := func() bool {
		return ctx.Err() == nil && policy != nil && a.saasActivationPolicy.Load() == policy && validTarget &&
			saasintegration.AuthorizeActivation(policy.Allowlist, key, op.Resource.ID, op.Resource.Config.String("domains"), grant) &&
			(!handoff || authorizedActivationTarget(policy, key, op.Resource, target, grant))
	}
	finish := func(state, description string) {
		if err := a.Store.Finish(task.ID, state, description); err != nil {
			log.Printf("SaaS 发布任务回执待核对 task=%s: %v", task.ID, err)
		}
		emit(description)
	}
	if !authorized() || len(policy.Addresses) == 0 {
		finish("interrupted", "节点未启用正式发布或机器授权已变更，请核对原请求")
		return
	}
	current, err := a.Store.ResourceContext(ctx, op.Resource.ID)
	if err != nil || current.Kind != "site" || current.ID != task.ResourceID || current.Revision != op.Resource.Revision ||
		current.Config.String("domains") != op.Resource.Config.String("domains") || current.Config.String("configHash") != op.Resource.Config.String("configHash") {
		finish("interrupted", "站点登记已变化，请核对原请求")
		return
	}
	if err := a.Store.ValidateSaaSActivation(ctx, task, op, key); err != nil {
		finish("interrupted", "原发布任务或归属已变化，请核对任务回执")
		return
	}
	if !authorized() || a.Executor == nil {
		finish("interrupted", "正式发布执行器不可用或授权已撤销")
		return
	}
	aliasPlan, err := a.Store.SaaSSiteAliasRegistry(ctx, key, current.ID)
	if err != nil {
		finish("interrupted", "次要域名登记尚未核对，请核对原请求")
		return
	}
	params["aliasPlan"] = aliasPlan
	params["saasNodeAddresses"] = policy.Addresses
	worker, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-worker.Done():
				return
			case <-ticker.C:
				if !authorized() {
					cancel()
					return
				}
			}
		}
	}()
	result, err := a.Executor.Execute(worker, op, emit)
	stopped := worker.Err() != nil
	cancel()
	<-done
	if stopped || err != nil || !authorized() {
		finish("interrupted", "未确认实际生效版本，保留原请求待核对")
		return
	}
	if result.String("state") == "rolled_back" {
		finish("failed", "新版本未通过入口验证，已核实原入口仍可用")
		return
	}
	if result.String("state") != "active" || result.String("active_revision") != key.Request || result.String("manifest_sha256") != params.String("saasManifest") || result.String("target_handoff_receipt_id") != params.String("saasTargetHandoffReceipt") ||
		(params.String("saasTargetHandoffReceipt") != "" && result.String("access_mode") != "disabled") {
		finish("interrupted", "缺少与原发布请求一致的实际入口回执")
		return
	}
	proof := []string{result.String("target_handoff_receipt_id")}
	if digest := result.String("mysql_content_sha256"); digest != "" {
		proof = append(proof, digest)
	}
	if err := a.Store.CompleteSaaSSiteProject(ctx, key, current.ID, task.ID, result.String("manifest_sha256"), result.String("configHash"), result.String("siteProjectRoot"), authorized, proof...); err != nil {
		finish("interrupted", "实际入口待补写平台回执，请核对原请求")
		return
	}
	emit("发布已由目标入口验证")
}

// SaaSActivation connects the machine HTTP handler to the durable task store.
// A successful panel record is verified through a read-only executor operation
// before the machine caller can treat it as currently active.
type SaaSActivation struct{ App *App }

func authorizedActivationTarget(policy *saasActivationPolicy, key saasintegration.ActivationKey, site model.Resource, target saasintegration.SaaSTargetHandoffBinding, grant saasintegration.ProvisionGrant) bool {
	if policy == nil || !policy.TargetRestore {
		return false
	}
	domain := site.Config.String("domains")
	if target.IsMySQL() {
		return policy.TargetMySQL && saasintegration.AuthorizeMySQLTargetHandoff(policy.Allowlist, key, site.ID, domain, target.MySQL.Database.TargetServer, grant)
	}
	return saasintegration.AuthorizeTargetHandoff(policy.Allowlist, key, site.ID, domain, grant)
}

func (b *SaaSActivation) targetAuthorization(ctx context.Context, key saasintegration.ActivationKey, resource string, grant saasintegration.ProvisionGrant, authorize func() bool, require, mysqlOnly bool) (func() bool, error) {
	if authorize == nil || !authorize() {
		return nil, saasintegration.ErrActivationDenied
	}
	_, target, err := b.App.Store.TargetHandoff(ctx, key, resource)
	if errors.Is(err, saasintegration.ErrActivationMissing) && !require {
		return authorize, nil
	}
	if err != nil {
		return nil, err
	}
	if mysqlOnly && !target.IsMySQL() {
		return authorize, nil
	}
	site, err := b.App.Store.ResourceContext(ctx, resource)
	policy := b.App.saasActivationPolicy.Load()
	if err != nil || policy == nil {
		return nil, saasintegration.ErrActivationDenied
	}
	check := func() bool {
		return authorize() && b.App.saasActivationPolicy.Load() == policy && authorizedActivationTarget(policy, key, site, target, grant)
	}
	if !check() {
		return nil, saasintegration.ErrActivationDenied
	}
	return check, nil
}

func (b *SaaSActivation) Submit(ctx context.Context, key saasintegration.ActivationKey, spec saasintegration.ActivationSpec, resource string, grant saasintegration.ProvisionGrant, ip string, authorize func() bool) (saasintegration.ActivationRecord, error) {
	if b.App.saasActivationPolicy.Load() == nil {
		return saasintegration.ActivationRecord{}, saasintegration.ErrActivationDenied
	}
	if spec.TargetHandoff != "" {
		check, err := b.targetAuthorization(ctx, key, resource, grant, authorize, true, false)
		if err != nil {
			return saasintegration.ActivationRecord{}, err
		}
		authorize = check
	}
	return b.App.Store.SubmitSaaSActivation(ctx, key, spec, resource, grant, ip, authorize)
}

func (b *SaaSActivation) Cancel(ctx context.Context, key saasintegration.ActivationKey, resource string, grant saasintegration.ProvisionGrant, ip string, authorize func() bool) (saasintegration.ActivationRecord, error) {
	if b.App.saasActivationPolicy.Load() == nil {
		return saasintegration.ActivationRecord{}, saasintegration.ErrActivationDenied
	}
	check, err := b.targetAuthorization(ctx, key, resource, grant, authorize, false, true)
	if err != nil {
		return saasintegration.ActivationRecord{}, err
	}
	return b.App.Store.CancelSaaSActivation(ctx, key, resource, ip, check)
}

func (b *SaaSActivation) Continue(ctx context.Context, key saasintegration.ActivationKey, resource string, grant saasintegration.ProvisionGrant, ip string, authorize func() bool) (saasintegration.ActivationRecord, error) {
	if b.App.saasActivationPolicy.Load() == nil {
		return saasintegration.ActivationRecord{}, saasintegration.ErrActivationDenied
	}
	check, err := b.targetAuthorization(ctx, key, resource, grant, authorize, false, false)
	if err != nil {
		return saasintegration.ActivationRecord{}, err
	}
	return b.App.Store.ContinueSaaSActivation(ctx, key, resource, grant, ip, check)
}

func (b *SaaSActivation) AuthorizedStatus(ctx context.Context, key saasintegration.ActivationKey, resource string, grant saasintegration.ProvisionGrant, authorize func() bool) (saasintegration.ActivationRecord, error) {
	check, err := b.targetAuthorization(ctx, key, resource, grant, authorize, false, true)
	if err != nil {
		return saasintegration.ActivationRecord{}, err
	}
	out, err := b.Status(ctx, key, resource)
	if !check() {
		return saasintegration.ActivationRecord{}, saasintegration.ErrActivationDenied
	}
	return out, err
}

func (b *SaaSActivation) Status(ctx context.Context, key saasintegration.ActivationKey, resource string) (saasintegration.ActivationRecord, error) {
	return b.status(ctx, key, resource, false)
}

// A removal preflight has to prove the node's existing vhost even if
// DNS for that name has already moved. Only this private preflight can
// request the node-only secondary probe; public status always uses DNS.
func (b *SaaSActivation) status(ctx context.Context, key saasintegration.ActivationKey, resource string, pinnedSecondaries bool) (saasintegration.ActivationRecord, error) {
	out, err := b.App.Store.BoundSaaSActivationStatus(ctx, key, resource)
	if err != nil || out.State != "recorded" {
		return out, err
	}
	policy := b.App.saasActivationPolicy.Load()
	if policy == nil {
		return saasintegration.ActivationRecord{}, saasintegration.ErrActivationDenied
	}
	current, err := b.App.Store.ResourceContext(ctx, resource)
	if err != nil || current.Kind != "site" {
		out.State = "reconcile"
		return out, nil
	}
	if current.Revision != out.ResourceVersion {
		out.State = "reconcile"
		if active := current.Config.String("saasManagedRevision"); active != "" && active != key.Request {
			out.State = "superseded"
		}
		return out, nil
	}
	if b.App.Executor == nil {
		out.State = "reconcile"
		return out, nil
	}
	aliasPlan, err := b.App.Store.SaaSSiteAliasRegistry(ctx, key, current.ID)
	if err != nil {
		out.State = "reconcile"
		return out, nil
	}
	op := model.Operation{Name: "site.saas-managed-observe", Resource: current, Params: model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request,
		"saasManifest": out.Manifest, "saasNodeAddresses": policy.Addresses, "aliasPlan": aliasPlan, "saasPinnedSecondaries": pinnedSecondaries,
	}}
	result, err := b.App.Executor.Execute(ctx, op, func(string) {})
	out.State = "reconcile"
	if err != nil || result.String("state") != "active" || result.String("active_revision") != key.Request || result.String("manifest_sha256") != out.Manifest ||
		result.String("configHash") != current.Config.String("configHash") ||
		result.String("target_handoff_receipt_id") != out.TargetHandoff || b.App.saasActivationPolicy.Load() != policy {
		return out, nil
	}
	latest, err := b.App.Store.ResourceContext(ctx, resource)
	if err == nil && latest.Revision == current.Revision && latest.Config.String("configHash") == current.Config.String("configHash") {
		if out.TargetHandoff != "" {
			out.AccessMode = result.String("access_mode")
			out.AccessPolicyVersion = result.Int("access_policy_version")
			if out.AccessMode != dao.SitePolicyMode(latest) || out.AccessMode != "enabled" && out.AccessMode != "disabled" ||
				out.AccessPolicyVersion < 1 || out.AccessPolicyVersion != dao.SitePolicyVersion(latest) {
				out.AccessMode = ""
				out.AccessPolicyVersion = 0
				return out, nil
			}
			if out.MySQLContent, err = b.verifiedTargetMySQLContent(ctx, key, resource, out.TargetHandoff, result.String("mysql_content_sha256")); err != nil {
				return out, nil
			}
		}
		out.State = "active"
	}
	return out, nil
}

func (b *SaaSActivation) verifiedTargetMySQLContent(ctx context.Context, key saasintegration.ActivationKey, resource, id, digest string) (string, error) {
	receipt, binding, err := b.App.Store.TargetHandoff(ctx, key, resource)
	if err != nil || receipt.State != "activated" || receipt.Receipt != id || digest != binding.MySQL.Database.Content {
		return "", errors.Join(saasintegration.ErrActivationConflict, err)
	}
	return digest, nil
}
