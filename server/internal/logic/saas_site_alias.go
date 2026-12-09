package logic

import (
	"context"
	"errors"
	"log"
	"maps"
	"net"
	"net/netip"
	"slices"
	"time"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
)

func (a *App) SetSaaSSiteAliasPolicy(allowlist, contact string, addresses []netip.Addr) {
	if allowlist == "" {
		a.saasSiteAliasPolicy.Store(nil)
		return
	}
	a.saasSiteAliasPolicy.Store(&saasCertificatePolicy{Allowlist: allowlist, Contact: contact, Addresses: slices.Clone(addresses)})
}

func (b *SaaSActivation) LookupSiteAlias(ctx context.Context, key api.ActivationKey, resource string) (api.SiteAliasReservation, error) {
	if b.App.saasSiteAliasPolicy.Load() == nil {
		return api.SiteAliasReservation{}, api.ErrActivationDenied
	}
	return b.App.Store.SaaSSiteAliasRequest(ctx, key, resource)
}

func (b *SaaSActivation) SubmitSiteAlias(ctx context.Context, key api.ActivationKey, resource string, spec api.SiteAliasChange,
	grant api.ProvisionGrant, ip string, authorize func() bool) (api.SiteAliasReservation, error) {
	prior, err := b.LookupSiteAlias(ctx, key, resource)
	if err != nil && !errors.Is(err, api.ErrActivationMissing) {
		return prior, err
	}
	if errors.Is(err, api.ErrActivationMissing) {
		if _, err := b.CheckSiteAlias(ctx, key, resource, spec); err != nil {
			return prior, err
		}
	}
	return b.App.Store.SubmitSaaSSiteAlias(ctx, key, resource, spec, grant, ip, SaaSAuthorityTaken, authorize)
}

func (b *SaaSActivation) ContinueSiteAlias(ctx context.Context, key api.ActivationKey, resource string,
	grant api.ProvisionGrant, ip string, authorize func() bool) (api.SiteAliasReservation, error) {
	if b.App.saasSiteAliasPolicy.Load() == nil {
		return api.SiteAliasReservation{}, api.ErrActivationDenied
	}
	return b.App.Store.ContinueSaaSSiteAlias(ctx, key, resource, grant, ip, SaaSAuthorityTaken, authorize)
}

func (b *SaaSActivation) CancelSiteAlias(ctx context.Context, key api.ActivationKey, resource, ip string,
	authorize func() bool) (api.SiteAliasReservation, error) {
	if b.App.saasSiteAliasPolicy.Load() == nil {
		return api.SiteAliasReservation{}, api.ErrActivationDenied
	}
	return b.App.Store.CancelSaaSSiteAlias(ctx, key, resource, ip, authorize)
}

// Snapshot the registry around the live observation. Publication revision
// does not change when an alias changes; its separate generation must match.
func (b *SaaSActivation) readSiteAliasRuntime(ctx context.Context, key api.ActivationKey,
	resource string) (api.SiteAliasList, api.SiteAliasPlan, error) {
	var out api.SiteAliasList
	var plan api.SiteAliasPlan
	policy := b.App.saasSiteAliasPolicy.Load()
	if policy == nil {
		return out, plan, api.ErrActivationDenied
	}
	ref, err := b.App.Store.ResourceContext(ctx, resource)
	if err != nil {
		return out, plan, err
	}
	key.Request = ref.Config.String("saasManagedRevision")
	if !key.Valid() {
		return out, plan, api.ErrActivationConflict
	}
	plan, err = b.App.Store.SaaSSiteAliasRegistry(ctx, key, resource)
	if err != nil {
		return out, plan, err
	}
	release, err := b.Status(ctx, key, resource)
	if err != nil {
		return out, plan, err
	}
	out = api.SiteAliasList{Node: key.Node, Site: key.Site, Canonical: ref.Config.String("domains"), State: "reconcile",
		Version: ref.Revision, Active: key.Request, Manifest: release.Manifest, Generation: plan.Generation, Aliases: []api.SiteAliasEntry{}}
	next, err := b.App.Store.SaaSSiteAliasRegistry(ctx, key, resource)
	if err != nil {
		return out, plan, err
	}
	latest, err := b.App.Store.ResourceContext(ctx, resource)
	if err != nil {
		return out, plan, err
	}
	if b.App.saasSiteAliasPolicy.Load() != policy || ref.UpdatedAt != latest.UpdatedAt ||
		ref.Revision != latest.Revision || ref.Config.String("configHash") != latest.Config.String("configHash") ||
		ref.Config.String("domains") != latest.Config.String("domains") || key.Request != latest.Config.String("saasManagedRevision") ||
		plan.Generation != next.Generation || !slices.Equal(plan.Bindings, next.Bindings) {
		return out, plan, api.ErrActivationBusy
	}
	if release.State == "active" && release.ResourceVersion == out.Version {
		out.State = "verified"
	}
	for _, row := range plan.Bindings {
		out.Aliases = append(out.Aliases, api.SiteAliasEntry{Domain: row.Domain, Version: row.Version,
			RedirectHTTP: row.RedirectHTTP, CertificateHash: row.CertificateHash, CertificateEnd: row.CertificateEnd})
	}
	return out, plan, nil
}

func (b *SaaSActivation) ListSiteAliases(ctx context.Context, key api.ProvisionKey, resource string) (api.SiteAliasList, error) {
	list, _, err := b.readSiteAliasRuntime(ctx, api.ActivationKey{Node: key.Node, Principal: key.Principal, Site: key.Site}, resource)
	return list, err
}

func (b *SaaSActivation) ObserveSiteAlias(ctx context.Context, key api.ActivationKey, resource string) (api.SiteAliasReservation, error) {
	out, err := b.LookupSiteAlias(ctx, key, resource)
	if err != nil || out.State != "recorded" {
		return out, err
	}
	out.State = "reconcile"
	runtime, plan, err := b.readSiteAliasRuntime(ctx, key, resource)
	if err != nil {
		if errors.Is(err, api.ErrActivationDenied) {
			return out, err
		}
		return out, nil
	}
	// "active" refers to the result of this request on its original
	// publication. For later revisions, callers use the verified list.
	if plan.Generation > out.ResultVersion || runtime.Active != out.Active || runtime.Canonical != out.Canonical {
		out.State = "superseded"
		return out, nil
	}
	if runtime.State != "verified" || plan.Generation != out.ResultVersion || runtime.Version != out.Version || runtime.Manifest != out.Manifest {
		return out, nil
	}
	if out.Previous != "" && out.Previous != out.Domain &&
		slices.ContainsFunc(plan.Bindings, func(v api.SiteAliasBinding) bool { return v.Domain == out.Previous }) {
		return out, nil
	}
	if out.Domain != "" && !slices.ContainsFunc(plan.Bindings, func(v api.SiteAliasBinding) bool {
		return v.Domain == out.Domain && v.Version == out.ResultVersion && v.RedirectHTTP == out.RedirectHTTP
	}) {
		return out, nil
	}
	out.State = "active"
	return out, nil
}

// CheckSiteAlias proves the primary currently serves the bound publication
// and that a proposed secondary name resolves to approved addresses. Like
// primary-domain preflight, it makes no changes and does not claim a name.
// Machine authorization and suffix restrictions are checked by the caller.
func (b *SaaSActivation) CheckSiteAlias(ctx context.Context, key api.ActivationKey, resource string, spec api.SiteAliasChange) (string, error) {
	policy := b.App.saasActivationPolicy.Load()
	if policy == nil {
		return "", api.ErrActivationDenied
	}
	base, err := b.App.Store.CheckSaaSSiteAliasBaseline(ctx, key, resource, spec, SaaSAuthorityTaken)
	if err != nil {
		return "", err
	}
	active := key
	active.Request = spec.Active
	if spec.RenewSHA == "" {
		observed, err := b.status(ctx, active, resource, spec.Domain == "")
		if err != nil {
			return "", err
		}
		if observed.State != "active" || observed.ResourceVersion != spec.Version || observed.Manifest != spec.Manifest {
			return "", api.ErrActivationConflict
		}
	} else {
		if b.App.Executor == nil {
			return "", api.ErrActivationDenied
		}
		plan, err := b.App.Store.SaaSSiteAliasRegistry(ctx, active, resource)
		if err != nil {
			return "", err
		}
		op := model.Operation{Name: "site.saas-secondary-renewal-check", Resource: base, Params: model.Config{
			"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request,
			"saasExpected": spec.Active, "saasManifest": spec.Manifest, "oldAlias": spec.Previous, "newAlias": spec.Domain,
			"bindingVersion": spec.BindingVersion, "aliasRedirectHTTPS": spec.RedirectHTTP, "aliasRenewSHA": spec.RenewSHA,
			"saasNodeAddresses": policy.Addresses, "aliasPlan": plan,
		}}
		observed, err := b.App.Executor.Execute(ctx, op, func(string) {})
		if err != nil {
			return "", err
		}
		if observed.String("state") != "verified" || observed.String("active_revision") != spec.Active ||
			observed.String("active_manifest_sha256") != spec.Manifest || observed.String("primary_hash") != base.Config.String("configHash") ||
			observed.String("certificate_sha256") != spec.RenewSHA {
			return "", api.ErrActivationConflict
		}
	}
	// Removal does not require the alias still to point here. Its worker will
	// later prove removal on the fixed node ingress, without trusting DNS.
	if spec.Domain != "" {
		if _, err := api.VerifyIngressDNS(ctx, net.DefaultResolver, spec.Domain, policy.Addresses); err != nil {
			return "", api.ErrDomainDNS
		}
	}
	latest, err := b.App.Store.CheckSaaSSiteAliasBaseline(ctx, key, resource, spec, SaaSAuthorityTaken)
	if err != nil {
		return "", err
	}
	if b.App.saasActivationPolicy.Load() != policy || latest.UpdatedAt != base.UpdatedAt ||
		latest.Revision != base.Revision || latest.Config.String("domains") != base.Config.String("domains") ||
		latest.Config.String("configHash") != base.Config.String("configHash") ||
		latest.Config.String("saasTLSFingerprint") != base.Config.String("saasTLSFingerprint") {
		return "", api.ErrActivationConflict
	}
	return latest.Config.String("domains"), nil
}

func (a *App) runSaaSSiteAlias(ctx context.Context, task model.Task, original model.Operation, emit func(string)) {
	p := original.Params
	key := api.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	grant := api.ProvisionGrant{Fingerprint: p.String("saasCertificate"), Expires: int64(p.Int("saasCertificateExpiry"))}
	policy := a.saasSiteAliasPolicy.Load()
	finish := func(rolledBack bool, message string) {
		save, stop := context.WithTimeout(context.WithoutCancel(ctx), 4*time.Second)
		defer stop()
		if err := a.Store.FinishSaaSSiteAlias(save, task.ID, rolledBack, message); err != nil {
			log.Printf("保存 SaaS 次要域名任务状态失败 task=%s: %v", task.ID, err)
		}
		emit(message)
	}
	rec, baseline, err := a.Store.PlanSaaSSiteAliasTask(ctx, key, task, original, SaaSAuthorityTaken)
	if err != nil {
		finish(false, "次要域名登记基线已变化，保留原请求待核对")
		return
	}
	authorized := func() bool {
		return ctx.Err() == nil && policy != nil && a.saasSiteAliasPolicy.Load() == policy &&
			api.AuthorizeSiteAlias(policy.Allowlist, key, original.Resource.ID, rec.Canonical, rec.SiteAliasChange, grant)
	}
	if a.Executor == nil || !authorized() {
		finish(false, "次要域名授权或执行器不可用，保留原请求待核对")
		return
	}
	contact := policy.Contact
	if rec.Domain != "" {
		contact, err = a.saasACMEContact(policy.Allowlist, key.Principal, policy.Contact)
		if err != nil {
			finish(false, err.Error())
			return
		}
	}
	worker, cancel := context.WithTimeout(ctx, 6*time.Minute)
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
	op := original
	op.Name, op.Params = "site.saas-secondary-change", maps.Clone(p)
	op.Params["saasNodeAddresses"], op.Params["acmeContact"], op.Params["aliasPlan"] = policy.Addresses, contact, baseline
	op.Params["saasExpected"], op.Params["saasManifest"] = rec.Active, rec.Manifest
	op.Params["oldAlias"], op.Params["newAlias"], op.Params["bindingVersion"], op.Params["aliasRedirectHTTPS"] =
		rec.Previous, rec.Domain, rec.BindingVersion, rec.RedirectHTTP
	op.Params["aliasRenewSHA"] = rec.RenewSHA
	result, err := a.Executor.Execute(worker, op, emit)
	proof := api.SiteAliasObservation{ResultVersion: result.Int("result_version"), Request: result.String("request_id"),
		PrimaryHash: result.String("primary_hash"), Active: result.String("active_revision"), Manifest: result.String("active_manifest_sha256"),
		Previous: result.String("previous_domain"), Domain: result.String("domain"), RedirectHTTP: result.Bool("redirect_http"),
		PreviousRemoved: result.Bool("previous_removed"), IngressHash: result.String("ingress_hash"),
		CertificateHash: result.String("certificate_sha256"), CertificateEnd: result.String("certificate_not_after")}
	exact := err == nil && proof.Request == key.Request && proof.Active == rec.Active && proof.Manifest == rec.Manifest &&
		proof.Previous == rec.Previous && proof.Domain == rec.Domain && proof.RedirectHTTP == rec.RedirectHTTP &&
		proof.PrimaryHash == original.Resource.Config.String("configHash") && proof.ResultVersion == baseline.Generation+1
	if exact && result.String("state") == "rolled_back" {
		finish(true, "次要域名入口未通过核验，已恢复并验证原入口")
		return
	}
	if !exact || result.String("state") != "active" || worker.Err() != nil || !authorized() ||
		a.Store.CompleteSaaSSiteAlias(worker, key, original.Resource.ID, task.ID, proof, SaaSAuthorityTaken, authorized) != nil {
		finish(false, "次要域名入口尚未确认，保留原任务和域名预留")
		return
	}
	emit("次要域名入口已通过实际核验并登记")
}
