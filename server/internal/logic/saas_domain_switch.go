package logic

import (
	"context"
	"errors"
	"log"
	"maps"
	"net/netip"
	"slices"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

func (a *App) SetSaaSDomainSwitchPolicy(allowlist, contact string, addresses []netip.Addr) {
	if allowlist == "" {
		a.saasDomainSwitchPolicy.Store(nil)
		return
	}
	a.saasDomainSwitchPolicy.Store(&saasCertificatePolicy{Allowlist: allowlist, Contact: contact, Addresses: slices.Clone(addresses)})
}

func (b *SaaSActivation) LookupDomainSwitch(ctx context.Context, key saasintegration.ActivationKey, resource string) (saasintegration.DomainSwitchRecord, error) {
	if b.App.saasDomainSwitchPolicy.Load() == nil {
		return saasintegration.DomainSwitchRecord{}, saasintegration.ErrActivationDenied
	}
	return b.App.Store.DomainSwitchStatus(ctx, key, resource)
}

func (b *SaaSActivation) SubmitDomainSwitch(ctx context.Context, key saasintegration.ActivationKey, resource string, spec saasintegration.DomainSwitchSpec,
	grant saasintegration.ProvisionGrant, ip string, authorize func() bool) (saasintegration.DomainSwitchRecord, error) {
	prior, err := b.LookupDomainSwitch(ctx, key, resource)
	if err != nil && !errors.Is(err, saasintegration.ErrActivationMissing) {
		return prior, err
	}
	if errors.Is(err, saasintegration.ErrActivationMissing) {
		base := key
		base.Request = spec.Active
		if _, err := b.CheckDomainChange(ctx, base, resource, spec.DomainChangeSpec); err != nil {
			return prior, err
		}
	}
	return b.App.Store.SubmitDomainSwitch(ctx, key, resource, spec, grant, ip, SaaSAuthorityTaken, authorize)
}

func (b *SaaSActivation) ContinueDomainSwitch(ctx context.Context, key saasintegration.ActivationKey, resource string, grant saasintegration.ProvisionGrant,
	ip string, authorize func() bool) (saasintegration.DomainSwitchRecord, error) {
	if b.App.saasDomainSwitchPolicy.Load() == nil {
		return saasintegration.DomainSwitchRecord{}, saasintegration.ErrActivationDenied
	}
	return b.App.Store.ContinueDomainSwitch(ctx, key, resource, grant, ip, SaaSAuthorityTaken, authorize)
}

func (b *SaaSActivation) CancelDomainSwitch(ctx context.Context, key saasintegration.ActivationKey, resource, ip string, authorize func() bool) (saasintegration.DomainSwitchRecord, error) {
	if b.App.saasDomainSwitchPolicy.Load() == nil {
		return saasintegration.DomainSwitchRecord{}, saasintegration.ErrActivationDenied
	}
	return b.App.Store.CancelDomainSwitch(ctx, key, resource, ip, authorize)
}

func (b *SaaSActivation) ObserveDomainSwitch(ctx context.Context, key saasintegration.ActivationKey, resource string) (saasintegration.DomainSwitchRecord, error) {
	out, err := b.LookupDomainSwitch(ctx, key, resource)
	if err != nil || out.State != "recorded" {
		return out, err
	}
	active, err := b.Status(ctx, key, resource)
	out.State = "reconcile"
	if err == nil && active.ResourceVersion == out.ResultVersion && active.Manifest == out.NewManifest &&
		(active.State == "active" || active.State == "superseded") {
		out.State = active.State
	}
	return out, nil
}

func (a *App) runSaaSDomainSwitch(ctx context.Context, task model.Task, original model.Operation, emit func(string)) {
	policy := a.saasDomainSwitchPolicy.Load()
	p := original.Params
	key := saasintegration.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	grant := saasintegration.ProvisionGrant{Fingerprint: p.String("saasCertificate"), Expires: int64(p.Int("saasCertificateExpiry"))}
	authorized := func() bool {
		return ctx.Err() == nil && policy != nil && a.saasDomainSwitchPolicy.Load() == policy &&
			saasintegration.AuthorizeDomainSwitch(policy.Allowlist, key, original.Resource.ID, original.Resource.Config.String("domains"), p.String("newDomain"), grant)
	}
	finish := func(state, code, detail string) {
		save, stop := context.WithTimeout(context.WithoutCancel(ctx), 4*time.Second)
		defer stop()
		if err := a.Store.FinishDomainSwitch(save, task.ID, state, code, detail); err != nil {
			log.Printf("保存 SaaS 换域任务状态失败 task=%s: %v", task.ID, err)
		}
		emit(detail)
	}
	if !authorized() || a.Executor == nil {
		finish("interrupted", "AUTHORIZATION_CHANGED", "换域授权或执行器不可用，保留原请求")
		return
	}
	contact, err := a.saasACMEContact(policy.Allowlist, key.Principal, policy.Contact)
	if err != nil {
		finish("interrupted", "ACME_CONFIGURATION_REQUIRED", err.Error())
		return
	}
	out, err := a.Store.ValidateDomainSwitch(ctx, key, task, original, SaaSAuthorityTaken)
	if err != nil {
		finish("interrupted", "DOMAIN_BASELINE_CHANGED", "原发布版本或站点绑定已变化，请核对原请求")
		return
	}
	aliases, err := a.Store.SaaSSiteAliasRegistry(ctx, key, original.Resource.ID)
	if err != nil {
		finish("interrupted", "DOMAIN_BASELINE_CHANGED", "次要域名登记待核对，保留原请求")
		return
	}
	worker, cancel := context.WithTimeout(ctx, 6*time.Minute)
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
	defer func() { cancel(); <-done }()
	execute := func(name string) (model.Config, error) {
		op := original
		op.Name, op.Params = name, maps.Clone(original.Params)
		op.Params["saasNodeAddresses"], op.Params["acmeContact"], op.Params["stagedCertificate"] = policy.Addresses, contact, out.Certificate
		op.Params["aliasPlan"] = aliases
		return a.Executor.Execute(worker, op, emit)
	}
	matchProof := func(result model.Config) bool {
		return result.String("request_id") == out.Request && result.String("new_domain") == out.Domain && result.Int("resource_version") == out.Version &&
			result.String("active_revision") == out.Active && result.String("active_manifest_sha256") == out.Manifest
	}
	if out.Phase == "certificate" {
		sealed, err := execute("site.saas-domain-derivation")
		if err == nil && authorized() && worker.Err() == nil && sealed.String("state") == "blocked" && sealed.String("blocker") == "DOMAIN_CONTENT_CHANGED" {
			finish("failed", "DOMAIN_CONTENT_CHANGED", "候选版本含有换域以外的内容差异，未申请证书")
			return
		}
		if err != nil || worker.Err() != nil || !authorized() || sealed.String("state") != "domain_derivation_verified" || !matchProof(sealed) || sealed.String("manifest_sha256") != out.NewManifest {
			finish("interrupted", "DOMAIN_CANDIDATE_UNCONFIRMED", "未确认候选包归属及原发布内容，暂不申请证书")
			return
		}
		result, err := execute("site.saas-domain-certificate-stage")
		if err == nil && authorized() && worker.Err() == nil && result.String("state") == "blocked" {
			code := result.String("blocker")
			if slices.Contains([]string{"DNS_NOT_READY", "DOMAIN_CONFLICT", "HTTP_CHALLENGE_NOT_READY"}, code) {
				finish("failed", code, "更换域名前置检查未通过，原入口保持不变")
				return
			}
		}
		if err != nil || worker.Err() != nil || !authorized() || result.String("state") != "certificate_staged" || !matchProof(result) ||
			a.Store.AdvanceDomainSwitch(worker, task.ID, "certificate", "candidate", result.String("certificate_sha256"), authorized) != nil {
			finish("interrupted", "DOMAIN_CERTIFICATE_UNCONFIRMED", "换域证书阶段待核对，继续时只检查原申请")
			return
		}
		out.Phase, out.Certificate = "candidate", result.String("certificate_sha256")
		emit("新域名证书已暂存，原入口保持不变")
	}
	if out.Phase == "candidate" {
		result, err := execute("site.saas-domain-candidate")
		if err == nil && authorized() && worker.Err() == nil && result.String("state") == "blocked" && result.String("blocker") == "DOMAIN_CONTENT_CHANGED" {
			finish("failed", "DOMAIN_CONTENT_CHANGED", "候选版本含有换域以外的内容差异，原入口保持不变")
			return
		}
		if err != nil || worker.Err() != nil || !authorized() || result.String("state") != "domain_candidate_verified" || !matchProof(result) ||
			result.String("manifest_sha256") != out.NewManifest || result.String("certificate_sha256") != out.Certificate ||
			a.Store.AdvanceDomainSwitch(worker, task.ID, "candidate", "switch", out.Certificate, authorized) != nil {
			finish("interrupted", "DOMAIN_CANDIDATE_UNCONFIRMED", "候选入口未确认，原入口保持不变")
			return
		}
		out.Phase = "switch"
		emit("新域名私有候选已核验，准备切换实际入口")
	}
	if out.Phase != "switch" || !authorized() || worker.Err() != nil {
		finish("interrupted", "DOMAIN_SWITCH_UNCONFIRMED", "换域尚未确认，请核对原请求")
		return
	}
	result, err := execute("site.saas-domain-switch")
	if err == nil && result.String("state") == "rolled_back" {
		finish("failed", "DOMAIN_ROLLED_BACK", "新入口未通过核验，已恢复并验证原入口")
		return
	}
	if err != nil || worker.Err() != nil || !authorized() || a.Store.CompleteDomainSwitch(worker, key, original, task.ID, result, SaaSAuthorityTaken, authorized) != nil {
		finish("interrupted", "DOMAIN_SWITCH_UNCONFIRMED", "实际入口状态待核对，保留原请求与目标域名")
		return
	}
	emit("新域名已在实际入口验证并登记")
}
