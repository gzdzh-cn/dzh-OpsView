package saasintegration

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"sync"
	"time"
)

// TargetHandoffDomainPreflightCapability advertises a read-only check. It
// explicitly does not advertise multi-domain staging or activation.
const TargetHandoffDomainPreflightCapability = "site.handoff.target.domain_preflight"
const TargetHandoffDomainDeadlineCapability = "site.handoff.target.domains_site_deadline"

var targetHandoffDomainPreflightPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/target-handoffs/([a-f0-9]{32})/domain-preflight$")

type TargetHandoffDomainInput struct {
	Source        string                `json:"source_node_id"`
	Archive       string                `json:"archive_sha256"`
	Release       string                `json:"release_manifest_sha256"`
	DomainsSHA    string                `json:"domains_sha256"`
	Domains       HandoffDomainManifest `json:"domains"`
	Bytes         int64                 `json:"estimated_bytes"`
	SiteExpiresAt string                `json:"site_expires_at"`
}

// DomainHandoffDeadline accepts one exact UTC representation, including
// persisted fractional seconds, without rounding the site's expiry forward.
func DomainHandoffDeadline(value string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, value)
	return t, err == nil && t.Year() > 0 && t.Year() < 9999 && t.UTC().Format(time.RFC3339Nano) == value
}

func (s TargetHandoffDomainInput) Valid(key ActivationKey) bool {
	_, expiryOK := DomainHandoffDeadline(s.SiteExpiresAt)
	digest, ok := s.Domains.Digest()
	return expiryOK && key.Valid() && idPattern.MatchString(s.Source) && s.Source != key.Node &&
		certPattern.MatchString(s.Archive) && certPattern.MatchString(s.Release) && ok && digest == s.DomainsSHA &&
		s.Bytes > 0 && s.Bytes <= maxPackageBytes
}

type TargetHandoffDomainCheck struct {
	WebServer         string `json:"web_server,omitempty"`
	WebServerID       string `json:"web_server_id,omitempty"`
	WebServerRevision int    `json:"web_server_revision,omitempty"`
	Node              string `json:"node_id"`
	Site              string `json:"site_id"`
	Request           string `json:"request_id"`
	Source            string `json:"source_node_id"`
	Archive           string `json:"archive_sha256"`
	Release           string `json:"release_manifest_sha256"`
	DomainsSHA        string `json:"domains_sha256"`
	Bytes             int64  `json:"estimated_bytes"`
	SiteExpiresAt     string `json:"site_expires_at"`
	Nginx             string `json:"nginx_id,omitempty"`
	NginxRevision     int    `json:"nginx_revision,omitempty"`
	Blocker           string `json:"blocker,omitempty"`
	BlockingDomain    string `json:"blocking_domain,omitempty"`
	State             string `json:"state"`
}

type TargetHandoffDomainPreflight func(context.Context, ActivationKey, HandoffDomainManifest, int64) (TargetHandoffDomainCheck, error)

func targetHandoffDomainPreflightAllowed(cfg Config, client access) bool {
	return cfg.CheckHandoffDomains != nil && cfg.SiteTargetHandoff != nil && cfg.SiteAlias != nil &&
		deploymentPreflightAllowed(cfg, client) &&
		slices.Contains(client.Scopes, SiteTargetHandoffScope) && slices.Contains(client.Scopes, SiteAliasScope) &&
		slices.Contains(client.Scopes, DomainPreflightScope) && (client.AutomaticDomains || len(client.DomainChangeSuffixes) > 0)
}

func serveTargetHandoffDomainPreflight(cfg Config, node string, w http.ResponseWriter, r *http.Request, site, request string) {
	if r.Method != http.MethodPost {
		methodFailure(w, "POST")
		return
	}
	initial, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	if !targetHandoffDomainPreflightAllowed(cfg, initial) {
		writeReleaseError(w, errRevoked)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	key := ActivationKey{Node: node, Principal: initial.Principal, Site: site, Request: request}
	var in TargetHandoffDomainInput
	body, err := receiveBytes(w, r, "application/json", 16<<10)
	if err != nil || r.URL.RawQuery != "" || decodeJSON(body, &in) != nil || !in.Valid(key) {
		writeReleaseError(w, errInput)
		return
	}
	deadline, _ := DomainHandoffDeadline(in.SiteExpiresAt)
	authorize := func() bool {
		client, policy, err := machineAccessWithPolicy(cfg, node, r)
		main := ProvisionSpec{Domain: in.Domains.Primary}
		return err == nil && deadline.After(time.Now()) && managedAdmissionEqual(initial, client) &&
			targetHandoffDomainPreflightAllowed(cfg, client) && provisionAllowed(policy, client, site, &main) &&
			!slices.ContainsFunc(in.Domains.Domains, func(a HandoffDomainEntry) bool {
				return !domainPreflightAllowed(client, site, a.Domain)
			})
	}
	if !authorize() {
		writeReleaseError(w, errRevoked)
		return
	}
	select {
	case cfg.handoffDomainSlots <- struct{}{}:
		defer func() { <-cfg.handoffDomainSlots }()
	default:
		writeActivationError(w, ErrActivationBusy)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 28*time.Second)
	defer cancel()
	out := TargetHandoffDomainCheck{State: "blocked"}
	if domain := firstUnreadyHandoffDomain(ctx, net.DefaultResolver, cfg, in.Domains); domain != "" {
		out.Blocker, out.BlockingDomain = "DNS_NOT_READY", domain
	} else {
		out, err = cfg.CheckHandoffDomains(ctx, key, in.Domains, in.Bytes)
	}
	if !authorize() {
		writeReleaseError(w, errRevoked)
		return
	}
	if err != nil {
		if errors.Is(err, ErrActivationDenied) {
			writeReleaseError(w, errRevoked)
		} else {
			writeActivationError(w, err)
		}
		return
	}
	if ctx.Err() != nil {
		writeActivationError(w, ErrActivationBusy)
		return
	}
	switch {
	case validHandoffDomainBlocker(out.Blocker) && (out.BlockingDomain == "" || slices.Contains(in.Domains.Names(), out.BlockingDomain)):
		out.State, out.Nginx, out.NginxRevision = "blocked", "", 0
		out.WebServer, out.WebServerID, out.WebServerRevision = "", "", 0
	case out.Blocker == "" && idPattern.MatchString(out.Nginx) && out.NginxRevision > 0 && out.BlockingDomain == "":
		out.State = "domain_preflight_verified"
	default:
		writeActivationError(w, ErrActivationConflict)
		return
	}
	out.Node, out.Site, out.Request = node, site, request
	out.SiteExpiresAt = in.SiteExpiresAt
	out.Source, out.Archive, out.Release, out.DomainsSHA, out.Bytes = in.Source, in.Archive, in.Release, in.DomainsSHA, in.Bytes
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func validHandoffDomainBlocker(s string) bool {
	switch s {
	case "DNS_NOT_READY", "DOMAIN_CONFLICT", "TARGET_SITE_NOT_FRESH", "DISK_INSUFFICIENT", "LINUX_REQUIRED",
		"NGINX_NOT_READY", "SITE_RUNTIME_NOT_READY", "SITE_INVENTORY_UNCERTAIN", "EXECUTOR_UNAVAILABLE",
		"NGINX_CONFIG_INVALID", "NGINX_AUTH_REQUEST_REQUIRED", "NGINX_HEALTH_UNAVAILABLE",
		"WEB_SERVER_NOT_READY", "WEB_SERVER_CONFIG_INVALID":
		return true
	}
	return false
}

func firstUnreadyHandoffDomain(ctx context.Context, resolver IngressDNSLookup, cfg Config, m HandoffDomainManifest) string {
	names := m.Names()
	results := make([]bool, len(names))
	// Bound concurrent queries, preserve manifest order for diagnostics, and
	// validate only against the operator-configured ingress address set.
	var wg sync.WaitGroup
	for worker := 0; worker < min(8, len(names)); worker++ {
		wg.Go(func() {
			for i := worker; i < len(names); i += 8 {
				_, err := VerifyIngressDNS(ctx, resolver, names[i], cfg.IngressAddresses)
				results[i] = err == nil
			}
		})
	}
	wg.Wait()
	for i, ready := range results {
		if !ready {
			return names[i]
		}
	}
	return ""
}

func ConfirmTargetHandoffDomainDNS(ctx context.Context, names HandoffDomainManifest, addresses []netip.Addr) bool {
	return firstUnreadyHandoffDomain(ctx, net.DefaultResolver, Config{IngressAddresses: addresses}, names) == ""
}
