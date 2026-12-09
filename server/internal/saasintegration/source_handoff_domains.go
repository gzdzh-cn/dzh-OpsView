package saasintegration

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"time"
)

const SourceHandoffDomainsCapability = "site.handoff.source.domains_readback"

var sourceHandoffDomainsPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/recycle-requests/([a-f0-9]{32})/handoff-domains$")

type SourceHandoffDomainReadback struct {
	Node       string                `json:"node_id"`
	Site       string                `json:"site_id"`
	Request    string                `json:"recycle_request_id"`
	Archive    string                `json:"archive_sha256"`
	Release    string                `json:"release_manifest_sha256"`
	Installed  string                `json:"installed_revision"`
	DomainsSHA string                `json:"domains_sha256"`
	Domains    HandoffDomainManifest `json:"domains"`
	Database   string                `json:"database_binding"`
	State      string                `json:"state"`
}

type sourceHandoffDomainBackend interface {
	ObserveSourceDomains(context.Context, ActivationKey, string, LifecycleAuthorization) (SourceHandoffDomainReadback, error)
	SourceHandoffAliasPlan(context.Context, ActivationKey, string) (SiteAliasPlan, error)
}

func sourceHandoffDomainsAllowed(cfg Config, client access) bool {
	_, supported := cfg.SiteLifecycle.(sourceHandoffDomainBackend)
	return supported && cfg.ReadManagedSite != nil && cfg.SiteSourceHandoff != nil && cfg.SiteAlias != nil && (client.AutomaticDomains || len(client.DomainChangeSuffixes) != 0) &&
		slices.Contains(client.Scopes, SiteRecycleScope) && slices.Contains(client.Scopes, SiteSourceHandoffScope) &&
		slices.Contains(client.Scopes, SiteAliasScope) && slices.Contains(client.Scopes, DomainPreflightScope)
}

func serveSourceHandoffDomains(cfg Config, node string, w http.ResponseWriter, r *http.Request, site, request string) {
	if r.Method != http.MethodGet {
		methodFailure(w, http.MethodGet)
		return
	}
	initial, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	if !sourceHandoffDomainsAllowed(cfg, initial) {
		writeReleaseError(w, errRevoked)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	if r.URL.RawQuery != "" || r.ContentLength != 0 {
		writeReleaseError(w, errInput)
		return
	}
	select {
	case cfg.siteRecycleSlots <- struct{}{}:
		defer func() { <-cfg.siteRecycleSlots }()
	default:
		writeActivationError(w, ErrActivationBusy)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	resource, err := resolveManagedSite(ctx, cfg, node, initial, site)
	if err != nil || resource == "" {
		if err == nil {
			err = ErrActivationMissing
		}
		writeActivationError(w, err)
		return
	}
	registered, err := cfg.ReadManagedSite(ctx, resource)
	if err != nil || registered == nil || len(registered.Domains) != 1 {
		if err == nil {
			err = ErrActivationMissing
		}
		writeActivationError(w, err)
		return
	}
	canonical := registered.Domains[0]
	authorize := func(aliases []HandoffDomainEntry) bool {
		client, policy, err := machineAccessWithPolicy(cfg, node, r)
		return ctx.Err() == nil && err == nil && managedAdmissionEqual(initial, client) &&
			sourceHandoffDomainsAllowed(cfg, client) &&
			(client.ManagedSites[site] == resource || provisionAllowed(policy, client, site, &ProvisionSpec{Domain: canonical})) &&
			!slices.ContainsFunc(aliases, func(a HandoffDomainEntry) bool {
				return !domainPreflightAllowed(client, site, a.Domain)
			})
	}
	key := ActivationKey{Node: node, Principal: initial.Principal, Site: site, Request: request}
	back := cfg.SiteLifecycle.(sourceHandoffDomainBackend)
	out, err := back.ObserveSourceDomains(ctx, key, resource, func(SiteLifecycleSpec) bool { return authorize(nil) })
	if !authorize(out.Domains.Domains) {
		writeReleaseError(w, errRevoked)
		return
	}
	if err != nil {
		writeActivationError(w, err)
		return
	}
	digest, ok := out.Domains.Digest()
	if !ok || digest != out.DomainsSHA || out.Domains.Primary != canonical || out.Node != node || out.Site != site ||
		out.Request != request || out.State != "source_domains_verified" || (out.Database != "none" && out.Database != "dedicated") || !idPattern.MatchString(out.Installed) ||
		!certPattern.MatchString(out.Archive) || !certPattern.MatchString(out.Release) {
		writeActivationError(w, ErrActivationConflict)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func sourceHandoffDomainSealAllowed(cfg Config, client access) bool {
	return cfg.EnableSiteSourceDomainSeal && sourceHandoffDomainsAllowed(cfg, client) && slices.Contains(client.Scopes, SiteSourceHandoffDomainsScope)
}

func sourceDomainSealAliasGrant(client access, site, canonical, expected string, aliases SiteAliasPlan) bool {
	digest, valid := aliases.PortableDomainDigest(canonical)
	return expected != "" && valid && digest == expected &&
		slices.Contains(client.Scopes, SiteSourceHandoffDomainsScope) && slices.Contains(client.Scopes, SiteSourceHandoffScope) &&
		slices.Contains(client.Scopes, SiteRecycleScope) && slices.Contains(client.Scopes, SiteAliasScope) &&
		!slices.ContainsFunc(aliases.Bindings, func(a SiteAliasBinding) bool { return !domainPreflightAllowed(client, site, a.Domain) })
}

// The worker uses the original credential grant and the complete, now fenced
// alias snapshot. It must recheck while running and before finalizing.
func AuthorizeSourceDomainSeal(path string, key ProvisionKey, resource, domain, digest string, aliases SiteAliasPlan, grant ProvisionGrant) bool {
	if grant.Expires <= time.Now().Unix() || !idPattern.MatchString(resource) {
		return false
	}
	policy, err := readAllowlist(path)
	if err != nil || policy.NodeID != key.Node {
		return false
	}
	client := policy.Clients[grant.Fingerprint]
	if client.Principal != key.Principal || !sourceDomainSealAliasGrant(client, key.Site, domain, digest, aliases) {
		return false
	}
	if enrolled := client.ManagedSites[key.Site]; enrolled != "" {
		return enrolled == resource
	}
	return provisionAllowed(policy, client, key.Site, &ProvisionSpec{Domain: domain})
}
