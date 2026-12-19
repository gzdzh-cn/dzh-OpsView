package logic

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/netip"
	"slices"
	"time"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
)

type SaaSSiteLifecycle struct{ App *App }

func (a *App) SetSaaSSiteLifecycle(allowlist string, addresses []netip.Addr) {
	if allowlist == "" || len(addresses) == 0 {
		a.saasSiteLifecycle.Store(nil)
		return
	}
	a.saasSiteLifecycle.Store(&saasActivationPolicy{Allowlist: allowlist, Addresses: slices.Clone(addresses)})
}

func (a *App) SetSaaSSiteSourceHandoff(allowlist string, addresses []netip.Addr, mysql, domains bool) {
	if allowlist == "" || len(addresses) == 0 {
		a.saasSiteSourceHandoff.Store(nil)
		return
	}
	a.saasSiteSourceHandoff.Store(&saasActivationPolicy{Allowlist: allowlist, Addresses: slices.Clone(addresses), SourceMySQL: mysql, SourceDomains: domains})
}

func (a *App) lifecyclePolicy(scope string) *saasActivationPolicy {
	if scope == api.SiteSourceHandoffScope && a.saasSiteLifecycle.Load() != nil {
		return a.saasSiteSourceHandoff.Load()
	}
	if scope == api.SiteRecycleScope || scope == api.SiteRestoreScope {
		return a.saasSiteLifecycle.Load()
	}
	return nil
}

type SaaSSourceHandoffTransport interface {
	FetchSaaSSourceHandoff(context.Context, api.SaaSSourceHandoffDownload, io.Writer) error
}

func (b *SaaSSiteLifecycle) FetchSourceHandoff(ctx context.Context, key api.ActivationKey, resource string, authorize api.LifecycleAuthorization, output func(api.SourceHandoffStreamInfo) io.Writer) error {
	const scope = api.SiteSourceHandoffScope
	policy := b.App.lifecyclePolicy(scope)
	transport, ok := b.App.Executor.(SaaSSourceHandoffTransport)
	if policy == nil || !ok || authorize == nil || !authorize(api.SiteLifecycleSpec{}) {
		return api.ErrActivationDenied
	}
	receipt, err := b.ObserveLifecycle(ctx, key, resource, scope, authorize)
	if err != nil {
		return err
	}
	if receipt.State != "sealed" || (receipt.SQLite == nil) == (receipt.MySQLAttestation == nil) {
		return api.ErrActivationConflict
	}
	if !authorize(receipt.SiteLifecycleSpec) || b.App.lifecyclePolicy(scope) != policy {
		return api.ErrActivationDenied
	}
	request := api.SaaSSourceHandoffDownload{Node: key.Node, Principal: key.Principal, Site: key.Site, Resource: resource,
		Request: key.Request, Target: receipt.TargetNode, TargetRequest: receipt.TargetRequest, MySQL: receipt.MySQLAttestation, DomainsSHA: receipt.HandoffDomains}
	if request.MySQL != nil {
		request.Payload = request.MySQL.Payload
	} else {
		request.Payload = *receipt.SQLite
	}
	if err := transport.FetchSaaSSourceHandoff(ctx, request, output(api.SourceHandoffStreamInfo{Spec: receipt.SiteLifecycleSpec, Payload: request.Payload, MySQL: request.MySQL})); err != nil {
		return api.ErrActivationConflict
	}
	if !authorize(receipt.SiteLifecycleSpec) || b.App.lifecyclePolicy(scope) != policy {
		return api.ErrActivationDenied
	}
	return nil
}

func lifecycleAuthorized(policy *saasActivationPolicy, spec api.SiteLifecycleSpec, authorize api.LifecycleAuthorization) bool {
	return policy != nil && authorize != nil && (spec.HandoffDomains == "" || policy.SourceDomains) && authorize(spec) &&
		(spec.SourceMySQL == (api.MySQLHandoffSourceBinding{}) || policy.SourceMySQL && spec.SourceMySQL.Valid())
}

func (b *SaaSSiteLifecycle) PreflightLifecycle(ctx context.Context, key api.ActivationKey, resource, scope string, spec api.SiteLifecycleSpec, authorize api.LifecycleAuthorization) (api.SiteLifecycleConfirmation, error) {
	var empty api.SiteLifecycleConfirmation
	if !lifecycleAuthorized(b.App.lifecyclePolicy(scope), spec, authorize) {
		return empty, api.ErrActivationDenied
	}
	_, digest, err := b.App.Store.SiteLifecycleBaseline(ctx, key, resource, scope, spec)
	if err != nil {
		return empty, err
	}
	if scope == api.SiteRecycleScope {
		installed := key
		installed.Request = spec.Stopped.Installed
		if _, err := (&SaaSSitePolicy{App: b.App}).CheckRecycle(ctx, installed, resource, spec.SiteRecycleBaseline); err != nil {
			return empty, err
		}
	} else {
		original := key
		original.Request = spec.Recycle
		var domainProof *api.SourceHandoffDomainReadback
		if spec.HandoffDomains != "" {
			domainProof = &api.SourceHandoffDomainReadback{}
		}
		rec, err := b.observeLifecycle(ctx, original, resource, api.SiteRecycleScope, scope == api.SiteSourceHandoffScope, domainProof,
			func(api.SiteLifecycleSpec) bool {
				return lifecycleAuthorized(b.App.lifecyclePolicy(scope), spec, authorize)
			})
		if err != nil || rec.State != "recycled" || rec.Backup == nil || rec.Backup.SHA256 != spec.Archive ||
			scope == api.SiteSourceHandoffScope && rec.DomainsSHA != spec.HandoffDomains {
			return empty, api.ErrActivationConflict
		}
	}
	return b.App.Store.IssueSiteLifecycleConfirmation(ctx, key, resource, scope, spec, digest, func() bool { return lifecycleAuthorized(b.App.lifecyclePolicy(scope), spec, authorize) })
}

func (b *SaaSSiteLifecycle) SubmitLifecycle(ctx context.Context, key api.ActivationKey, resource, scope string, spec api.SiteLifecycleSpec, confirmation string, grant api.ProvisionGrant, ip string, authorize api.LifecycleAuthorization) (api.SiteLifecycleReceipt, error) {
	return b.App.Store.SubmitSiteLifecycle(ctx, key, resource, scope, spec, confirmation, grant, ip, func() bool { return lifecycleAuthorized(b.App.lifecyclePolicy(scope), spec, authorize) })
}

func (b *SaaSSiteLifecycle) ContinueLifecycle(ctx context.Context, key api.ActivationKey, resource, scope string, grant api.ProvisionGrant, ip string, authorize api.LifecycleAuthorization) (api.SiteLifecycleReceipt, error) {
	original, _, _, err := b.App.Store.ReadSiteLifecycle(ctx, key, resource, scope)
	if err != nil {
		return api.SiteLifecycleReceipt{}, err
	}
	return b.App.Store.ContinueSiteLifecycle(ctx, key, resource, scope, grant, ip, func() bool {
		return lifecycleAuthorized(b.App.lifecyclePolicy(scope), original.SiteLifecycleSpec, authorize)
	})
}

func (b *SaaSSiteLifecycle) CancelLifecycle(ctx context.Context, key api.ActivationKey, resource, scope, ip string, authorize api.LifecycleAuthorization) (api.SiteLifecycleReceipt, error) {
	original, _, _, err := b.App.Store.ReadSiteLifecycle(ctx, key, resource, scope)
	if err != nil {
		return api.SiteLifecycleReceipt{}, err
	}
	return b.App.Store.CancelSiteLifecycle(ctx, key, resource, scope, ip, func() bool {
		return lifecycleAuthorized(b.App.lifecyclePolicy(scope), original.SiteLifecycleSpec, authorize)
	})
}

func (b *SaaSSiteLifecycle) ObserveLifecycle(ctx context.Context, key api.ActivationKey, resource, scope string, authorize api.LifecycleAuthorization) (api.SiteLifecycleReceipt, error) {
	return b.observeLifecycle(ctx, key, resource, scope, false, nil, authorize)
}

func (b *SaaSSiteLifecycle) SourceHandoffAliasPlan(ctx context.Context, key api.ActivationKey, resource string) (api.SiteAliasPlan, error) {
	return b.App.Store.SaaSSiteAliasRegistry(ctx, key, resource)
}

// ObserveSourceDomains is independent of the legacy source seal. It uses a
// pinned source readback with no capability to write or resume the operation.
func (b *SaaSSiteLifecycle) ObserveSourceDomains(ctx context.Context, key api.ActivationKey, resource string, authorize api.LifecycleAuthorization) (api.SourceHandoffDomainReadback, error) {
	var proof api.SourceHandoffDomainReadback
	r, err := b.observeLifecycle(ctx, key, resource, api.SiteRecycleScope, true, &proof, authorize)
	if err != nil {
		return api.SourceHandoffDomainReadback{}, err
	}
	if r.State != "recycled" || r.Backup == nil || r.DomainsSHA == "" {
		return api.SourceHandoffDomainReadback{}, api.ErrActivationConflict
	}
	return api.SourceHandoffDomainReadback{Node: key.Node, Site: key.Site, Request: key.Request, Archive: r.Backup.SHA256,
		Release: r.Manifest, Installed: r.Stopped.Installed, DomainsSHA: r.DomainsSHA, Domains: proof.Domains, Database: proof.Database, State: "source_domains_verified"}, nil
}

func (b *SaaSSiteLifecycle) observeLifecycle(ctx context.Context, key api.ActivationKey, resource, scope string, sourcePreflight bool, domainProof *api.SourceHandoffDomainReadback, authorize api.LifecycleAuthorization) (api.SiteLifecycleReceipt, error) {
	policyScope := scope
	if sourcePreflight {
		if scope != api.SiteRecycleScope {
			return api.SiteLifecycleReceipt{}, api.ErrActivationDenied
		}
		policyScope = api.SiteSourceHandoffScope
	}
	policy := b.App.lifecyclePolicy(policyScope)
	if policy == nil {
		return api.SiteLifecycleReceipt{}, api.ErrActivationDenied
	}
	out, op, ingress, err := b.App.Store.ReadSiteLifecycle(ctx, key, resource, scope)
	if !lifecycleAuthorized(policy, out.SiteLifecycleSpec, authorize) {
		return api.SiteLifecycleReceipt{}, api.ErrActivationDenied
	}
	if err != nil || out.State != "recorded" {
		out.SQLite, out.MySQLAttestation, out.SealedAt = nil, nil, ""
		return out, err
	}
	out.State = "reconcile"
	if b.App.Executor == nil {
		out.SQLite, out.MySQLAttestation, out.SealedAt = nil, nil, ""
		return out, nil
	}
	op.Name += "-observe"
	if sourcePreflight {
		op.Name = "site.saas-source-recycle-observe"
		if domainProof != nil {
			op.Name = "site.saas-source-recycle-domains-observe"
		}
	}
	op.Params["saasNodeAddresses"] = policy.Addresses
	aliases, err := b.App.Store.SaaSSiteAliasRegistry(ctx, key, resource)
	if err != nil {
		return out, err
	}
	op.Params["aliasPlan"] = aliases
	if scope == api.SiteRecycleScope && out.Backup != nil {
		op.Params["saasExpectedArchive"] = out.Backup.SHA256
		op.Params["saasExpectedTombstone"] = ingress
	}
	result, err := b.App.Executor.Execute(ctx, op, func(string) {})
	if !lifecycleAuthorized(policy, out.SiteLifecycleSpec, authorize) {
		return api.SiteLifecycleReceipt{}, api.ErrActivationDenied
	}
	if scope == api.SiteSourceHandoffScope {
		recorded := out
		recorded.State = "recorded"
		expected, sealedAt := out.SQLite, out.SealedAt
		out.SQLite, out.MySQLAttestation, out.SealedAt = nil, nil, ""
		if recorded.SourceMySQL.Valid() {
			var proof api.MySQLHandoffAttestation
			if err != nil || recorded.MySQLAttestation == nil ||
				json.Unmarshal([]byte(result.String("mysql_attestation")), &proof) != nil ||
				!api.ValidateMySQLSourceHandoffResult(key, recorded.SiteLifecycleSpec, ingress, proof) ||
				proof != *recorded.MySQLAttestation || proof.SealedAt != sealedAt {
				return out, nil
			}
			latest, _, hash, err := b.App.Store.ReadSiteLifecycle(ctx, key, resource, scope)
			if err == nil && hash == ingress && api.EqualSourceHandoffSeal(recorded, latest) && b.App.lifecyclePolicy(scope) == policy {
				out.State, out.MySQLAttestation, out.SealedAt = "sealed", &proof, sealedAt
			}
			return out, nil
		}
		state, validateErr := api.ValidateSourceHandoffResult(key, out.SiteLifecycleSpec, ingress, result)
		if err != nil || validateErr != nil || expected == nil || state != *expected || sealedAt != result.String("sealed_at") ||
			b.App.lifecyclePolicy(scope) != policy {
			return out, nil
		}
		attestation, err := api.SourceAttestation(key, out.SiteLifecycleSpec, ingress, state, result)
		if err != nil {
			return out, nil
		}
		latest, _, hash, err := b.App.Store.ReadSiteLifecycle(ctx, key, resource, scope)
		if err == nil && hash == ingress && api.EqualSourceHandoffSeal(recorded, latest) && b.App.lifecyclePolicy(scope) == policy {
			out.State, out.SQLite, out.SealedAt, out.Attestation = "sealed", expected, sealedAt, &attestation
		}
		return out, nil
	}
	target, original := "recycled", key.Request
	if scope == api.SiteRestoreScope {
		target, original = "restored", out.Recycle
	}
	if err != nil || out.Backup == nil || result.String("state") != target || result.String("request_id") != key.Request ||
		result.String("recycle_request_id") != original || result.String("sha256") != out.Backup.SHA256 ||
		result.String("config_hash") != ingress || result.String("installed_revision") != out.Stopped.Installed ||
		result.String("manifest_sha256") != out.Manifest || b.App.lifecyclePolicy(policyScope) != policy {
		return out, nil
	}
	latest, latestOp, hash, err := b.App.Store.ReadSiteLifecycle(ctx, key, resource, scope)
	if err == nil && latest.State == "recorded" && latest.Task == out.Task && hash == ingress && b.App.lifecyclePolicy(policyScope) == policy {
		if target == "recycled" {
			current, err := b.App.Store.SaaSSiteAliasRegistry(ctx, key, resource)
			digest, valid := aliases.PortableDomainDigest(op.Resource.Config.String("domains"))
			if err != nil || !valid || current.Generation != aliases.Generation || !slices.Equal(current.Bindings, aliases.Bindings) ||
				digest != result.String("domains_sha256") || !lifecycleAuthorized(policy, out.SiteLifecycleSpec, authorize) ||
				b.App.lifecyclePolicy(policyScope) != policy {
				return out, nil
			}
			if domainProof != nil {
				raw, err := json.Marshal(result["domains"])
				if err != nil || json.Unmarshal(raw, &domainProof.Domains) != nil {
					return out, nil
				}
				if observed, ok := domainProof.Domains.Digest(); !ok || observed != digest {
					return out, nil
				}
				database := result.String("database_binding")
				binding := op.Resource.Config.String("databaseId")
				if latestOp.Resource.Config.String("databaseId") != binding ||
					latestOp.Resource.Config.Bool("saasMySQLMessages") != op.Resource.Config.Bool("saasMySQLMessages") ||
					!(database == "none" && binding == "" && !op.Resource.Config.Bool("saasMySQLMessages") ||
						database == "dedicated" && binding != "") {
					return out, nil
				}
				domainProof.Database = database
			}
			out.DomainsSHA = digest
		}
		out.State = target
	}
	return out, nil
}

func (a *App) runSaaSSiteLifecycle(ctx context.Context, task model.Task, op model.Operation, emit func(string)) {
	p := op.Params
	key := api.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	owner := api.ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site}
	grant := api.ProvisionGrant{Fingerprint: p.String("saasCertificate"), Expires: int64(p.Int("saasCertificateExpiry"))}
	scope := api.SiteRecycleScope
	if op.Name == "site.saas-recover" {
		scope = api.SiteRestoreScope
	} else if op.Name == "site.saas-source-handoff" {
		scope = api.SiteSourceHandoffScope
	}
	policy := a.lifecyclePolicy(scope)
	aliases, aliasErr := a.Store.SaaSSiteAliasRegistry(ctx, key, op.Resource.ID)
	authorized := func() bool {
		if ctx.Err() != nil || aliasErr != nil || policy == nil || a.lifecyclePolicy(scope) != policy ||
			!api.AuthorizeSiteLifecycle(policy.Allowlist, owner, op.Resource.ID, op.Resource.Config.String("domains"), grant, scope) {
			return false
		}
		if digest := p.String("saasSourceDomainsSHA"); digest != "" &&
			(scope != api.SiteSourceHandoffScope || !policy.SourceDomains ||
				!api.AuthorizeSourceDomainSeal(policy.Allowlist, owner, op.Resource.ID, op.Resource.Config.String("domains"), digest, aliases, grant)) {
			return false
		}
		binding := api.SourceMySQLBinding(p)
		return binding == (api.MySQLHandoffSourceBinding{}) || scope == api.SiteSourceHandoffScope && policy.SourceMySQL &&
			api.AuthorizeMySQLSourceHandoff(policy.Allowlist, owner, op.Resource.ID, op.Resource.Config.String("domains"), grant,
				api.SiteLifecycleSpec{SourceMySQL: binding, TargetNode: p.String("saasTargetNode")})
	}
	finish := func() {
		const message = "站点回收或恢复未确认完成，请核对原请求"
		if err := a.Store.Finish(task.ID, "interrupted", message); err != nil {
			log.Printf("SaaS 站点生命周期回执待核对 task=%s: %v", task.ID, err)
		}
		emit(message)
	}
	if !authorized() || a.Executor == nil || a.Store.ValidateSiteLifecycle(ctx, key, task, op, scope) != nil {
		finish()
		return
	}
	p["aliasPlan"] = aliases
	p["saasNodeAddresses"] = policy.Addresses
	// Recycle reads, compresses and verifies retained releases before any
	// ingress change. A site with several releases can exceed five minutes.
	budget := 5 * time.Minute
	if scope == api.SiteRecycleScope || scope == api.SiteRestoreScope {
		budget = 15 * time.Minute
	}
	worker, cancel := context.WithTimeout(ctx, budget)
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
	if stopped || err != nil || !authorized() || a.Store.CompleteSiteLifecycle(ctx, key, task, op, scope, result, authorized) != nil {
		finish()
		return
	}
	if result.String("state") == "rolled_back" {
		emit("站点操作未生效，已核对并保留原入口")
		return
	}
	if scope == api.SiteSourceHandoffScope {
		emit("源站入口及运行数据封存已核验")
		return
	}
	emit("站点入口及回收备份已核验")
}
