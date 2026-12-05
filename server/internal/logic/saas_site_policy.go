package logic

import (
	"context"
	"log"
	"net/netip"
	"slices"
	"time"

	"opsview/internal/dao"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

type SaaSSitePolicy struct{ App *App }

func (a *App) SetSaaSSitePolicy(allowlist string, addresses []netip.Addr, edit bool) {
	if allowlist == "" || len(addresses) == 0 {
		a.saasSitePolicy.Store(nil)
		return
	}
	a.saasSitePolicy.Store(&saasActivationPolicy{Allowlist: allowlist, Addresses: slices.Clone(addresses), SiteEdit: edit})
}

func (a *App) runSaaSSitePolicy(ctx context.Context, task model.Task, op model.Operation, emit func(string)) {
	policy := a.saasSitePolicy.Load()
	p := op.Params
	owner := saasintegration.ProvisionKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite")}
	key := saasintegration.ActivationKey{Node: owner.Node, Principal: owner.Principal, Site: owner.Site, Request: p.String("saasRequest")}
	grant := saasintegration.ProvisionGrant{Fingerprint: p.String("saasCertificate"), Expires: int64(p.Int("saasCertificateExpiry"))}
	edit := p.String("editName") != ""
	scope := saasintegration.SitePolicyWriteScope
	if edit {
		scope = saasintegration.SiteEditScope
	}
	authorized := func() bool {
		return ctx.Err() == nil && policy != nil && a.saasSitePolicy.Load() == policy &&
			(!edit || policy.SiteEdit) &&
			saasintegration.AuthorizeSitePolicy(policy.Allowlist, owner, op.Resource.ID, op.Resource.Config.String("domains"), grant, scope)
	}
	finish := func(description string) {
		if err := a.Store.Finish(task.ID, "interrupted", description); err != nil {
			log.Printf("SaaS 访问策略任务回执待核对 task=%s: %v", task.ID, err)
		}
		emit(description)
	}
	if !authorized() || a.Executor == nil {
		finish("访问策略执行器不可用或授权已撤销，请核对原请求")
		return
	}
	if err := a.Store.ValidateSitePolicy(ctx, key, task, op); err != nil {
		finish("站点、访问策略或原任务已变化，请核对原请求")
		return
	}
	p["saasNodeAddresses"] = policy.Addresses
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
	reply, err := a.Executor.Execute(worker, op, emit)
	stopped := worker.Err() != nil
	cancel()
	<-done
	if stopped || err != nil || !authorized() || reply.String("mode") != p.String("policyMode") ||
		(reply.String("effective_mode") != p.String("policyMode") && !(reply.String("effective_mode") == "expired" && p.String("policyMode") != "disabled")) || reply.String("installed_revision") != p.String("installedRevision") ||
		reply.Int("policy_version") != p.Int("basePolicyVersion")+1 {
		finish("未确认目标入口的访问策略，保留原请求待核对")
		return
	}
	if err := a.Store.CompleteSitePolicy(ctx, key, task, op, reply.Int("policy_version"), reply.String("policy_sha256"), authorized); err != nil {
		finish("目标入口已检查，仍需核对访问策略回执")
		return
	}
	emit("站点访问策略已由目标入口验证")
}

func (b *SaaSSitePolicy) Submit(ctx context.Context, key saasintegration.ActivationKey, spec saasintegration.SitePolicySpec, resource string, grant saasintegration.ProvisionGrant, ip string, authorize func() bool) (saasintegration.SitePolicyReceipt, error) {
	if p := b.App.saasSitePolicy.Load(); p == nil || spec.Edit() && !p.SiteEdit {
		return saasintegration.SitePolicyReceipt{}, saasintegration.ErrActivationDenied
	}
	return b.App.Store.SubmitSitePolicy(ctx, key, resource, spec, grant, ip, authorize)
}

func (b *SaaSSitePolicy) Continue(ctx context.Context, key saasintegration.ActivationKey, resource string, edit bool, grant saasintegration.ProvisionGrant, ip string, authorize func() bool) (saasintegration.SitePolicyReceipt, error) {
	if p := b.App.saasSitePolicy.Load(); p == nil || edit && !p.SiteEdit {
		return saasintegration.SitePolicyReceipt{}, saasintegration.ErrActivationDenied
	}
	return b.App.Store.ContinueSitePolicy(ctx, key, resource, edit, grant, ip, authorize)
}

func (b *SaaSSitePolicy) Status(ctx context.Context, key saasintegration.ActivationKey, resource string, edit bool) (saasintegration.SitePolicyReceipt, error) {
	if p := b.App.saasSitePolicy.Load(); p == nil || edit && !p.SiteEdit {
		return saasintegration.SitePolicyReceipt{}, saasintegration.ErrActivationDenied
	}
	out, err := b.App.Store.SitePolicyReceipt(ctx, key, resource)
	if err != nil {
		return out, err
	}
	if out.Edit() != edit {
		return saasintegration.SitePolicyReceipt{}, saasintegration.ErrActivationMissing
	}
	if out.State != "recorded" {
		return out, nil
	}
	current, err := b.App.Store.ResourceContext(ctx, resource)
	out.State = "reconcile"
	if err != nil || current.Kind != "site" || dao.SitePolicyVersion(current) < out.ResultVersion {
		return out, nil
	}
	if dao.SitePolicyVersion(current) > out.ResultVersion {
		out.State = "superseded"
		return out, nil
	}
	if edit && (current.Name != out.Settings.Name || current.Config.String("note") != out.Settings.Note ||
		current.Config.String("expiresAt") != out.Settings.ExpiresAt) {
		return out, nil
	}
	observed, err := b.observe(ctx, saasintegration.ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site}, resource, edit, edit)
	if err == nil && observed.PolicyVersion == out.ResultVersion && observed.Mode == out.Mode {
		out.State = "applied"
	} else if err == nil && (observed.PolicyVersion > out.ResultVersion || edit && out.Installed == "" && observed.Installed != "") {
		out.State = "superseded"
	}
	return out, nil
}

func (b *SaaSSitePolicy) Observe(ctx context.Context, key saasintegration.ProvisionKey, resource string) (saasintegration.SitePolicy, error) {
	return b.observe(ctx, key, resource, false, false)
}

func (b *SaaSSitePolicy) observe(ctx context.Context, key saasintegration.ProvisionKey, resource string, edit, allowPrepared bool) (saasintegration.SitePolicy, error) {
	var out saasintegration.SitePolicy
	policy := b.App.saasSitePolicy.Load()
	if policy == nil || edit && !policy.SiteEdit {
		return out, saasintegration.ErrActivationDenied
	}
	current, err := b.App.Store.ResourceContext(ctx, resource)
	if err != nil || current.Kind != "site" {
		return out, saasintegration.ErrActivationConflict
	}
	prepared := current.Config.String("saasManagedRevision") == ""
	if prepared {
		if !allowPrepared {
			return out, saasintegration.ErrActivationConflict
		}
		owned, err := b.App.Store.IsOwnedPreparedSaaSProvision(ctx, key)
		if err != nil || !owned {
			return out, saasintegration.ErrActivationConflict
		}
	}
	if b.App.Executor == nil {
		return out, saasintegration.ErrActivationBusy
	}
	pending, err := b.App.Store.SitePolicyPending(ctx, resource)
	if err != nil || pending {
		return out, saasintegration.ErrActivationBusy
	}
	out = saasintegration.SitePolicy{Node: key.Node, Site: key.Site, ResourceVersion: current.Revision,
		PolicyVersion: dao.SitePolicyVersion(current), Installed: current.Config.String("saasManagedRevision"), Mode: dao.SitePolicyMode(current)}
	if prepared {
		out.Mode = "prepared"
	}
	op := model.Operation{Name: "site.saas-policy-observe", Resource: current, Params: model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasNodeAddresses": policy.Addresses,
		"observeSiteEdit": allowPrepared,
	}}
	reply, err := b.App.Executor.Execute(ctx, op, func(string) {})
	out.Effective = reply.String("effective_mode")
	if err != nil || reply.String("installed_revision") != out.Installed || reply.Int("policy_version") != out.PolicyVersion ||
		reply.String("mode") != out.Mode || (out.Effective != out.Mode && out.Effective != "expired") ||
		(current.Config.String("saasPolicyDigest") != "" && reply.String("policy_sha256") != current.Config.String("saasPolicyDigest")) ||
		b.App.saasSitePolicy.Load() != policy {
		return saasintegration.SitePolicy{}, saasintegration.ErrActivationBusy
	}
	latest, err := b.App.Store.ResourceContext(ctx, resource)
	if err != nil || latest.Revision != current.Revision || latest.Config.String("configHash") != current.Config.String("configHash") ||
		latest.Name != current.Name || latest.Config.String("note") != current.Config.String("note") || latest.Config.String("expiresAt") != current.Config.String("expiresAt") ||
		dao.SitePolicyVersion(latest) != out.PolicyVersion || latest.Config.String("saasPolicyDigest") != current.Config.String("saasPolicyDigest") {
		return saasintegration.SitePolicy{}, saasintegration.ErrActivationBusy
	}
	pending, err = b.App.Store.SitePolicyPending(ctx, resource)
	if err != nil || pending {
		return saasintegration.SitePolicy{}, saasintegration.ErrActivationBusy
	}
	return out, nil
}
