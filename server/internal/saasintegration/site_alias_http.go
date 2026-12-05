package saasintegration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"regexp"
	"slices"
	"time"
)

var siteAliasPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/(?:domain-aliases|alias-requests/([a-f0-9]{32})(?:/(preflight|continue|cancel))?)$")

type SiteAliasBaseline struct {
	Node      string `json:"node_id"`
	Site      string `json:"site_id"`
	Request   string `json:"request_id"`
	Canonical string `json:"canonical_domain"`
	State     string `json:"state"`
	SiteAliasChange
}

type SiteAliasEntry struct {
	Domain          string `json:"domain"`
	Version         int    `json:"binding_version"`
	RedirectHTTP    bool   `json:"redirect_http_to_https"`
	CertificateHash string `json:"certificate_sha256"`
	CertificateEnd  string `json:"certificate_not_after"`
}

type SiteAliasList struct {
	Node       string           `json:"node_id"`
	Site       string           `json:"site_id"`
	Canonical  string           `json:"canonical_domain"`
	State      string           `json:"state"`
	Version    int              `json:"resource_version"`
	Active     string           `json:"expected_active_revision"`
	Manifest   string           `json:"active_manifest_sha256"`
	Partial    bool             `json:"partial"`
	Generation int              `json:"alias_generation,omitempty"`
	Aliases    []SiteAliasEntry `json:"aliases"`
}

type SiteAliasBackend interface {
	ListSiteAliases(context.Context, ProvisionKey, string) (SiteAliasList, error)
	CheckSiteAlias(context.Context, ActivationKey, string, SiteAliasChange) (string, error)
	LookupSiteAlias(context.Context, ActivationKey, string) (SiteAliasReservation, error)
	SubmitSiteAlias(context.Context, ActivationKey, string, SiteAliasChange, ProvisionGrant, string, func() bool) (SiteAliasReservation, error)
	ContinueSiteAlias(context.Context, ActivationKey, string, ProvisionGrant, string, func() bool) (SiteAliasReservation, error)
	CancelSiteAlias(context.Context, ActivationKey, string, string, func() bool) (SiteAliasReservation, error)
	ObserveSiteAlias(context.Context, ActivationKey, string) (SiteAliasReservation, error)
}

func serveSiteAlias(cfg Config, node string, w http.ResponseWriter, r *http.Request, site, request, action string) {
	methods := "GET, PUT"
	allowed := r.Method == http.MethodGet || r.Method == http.MethodPut
	switch {
	case request == "":
		methods, allowed = http.MethodGet, r.Method == http.MethodGet
	case action != "":
		methods, allowed = http.MethodPost, r.Method == http.MethodPost
	}
	if !allowed {
		methodFailure(w, methods)
		return
	}
	client, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	if !slices.Contains(client.Scopes, SiteAliasScope) || !slices.Contains(client.Scopes, DomainPreflightScope) {
		writeReleaseError(w, errRevoked)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	hasInput := r.Method == http.MethodPut || action == "preflight"
	if r.URL.RawQuery != "" || !hasInput && r.ContentLength != 0 {
		writeReleaseError(w, errInput)
		return
	}
	var spec SiteAliasChange
	if hasInput {
		body, err := receiveBytes(w, r, "application/json", 2048)
		if err != nil || decodeJSON(body, &spec) != nil || !spec.Valid() || spec.Active == request {
			writeReleaseError(w, errInput)
			return
		}
	}
	select {
	case cfg.domainSlots <- struct{}{}:
		defer func() { <-cfg.domainSlots }()
	default:
		writeActivationError(w, ErrActivationBusy)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	resource, err := resolveManagedSite(ctx, cfg, node, client, site)
	if err != nil {
		writeActivationError(w, err)
		return
	}
	if resource == "" {
		writeActivationError(w, ErrActivationMissing)
		return
	}
	if request == "" {
		out, err := cfg.SiteAlias.ListSiteAliases(ctx, ProvisionKey{Node: node, Principal: client.Principal, Site: site}, resource)
		latest, authErr := machineAccess(cfg, node, r)
		if authErr != nil || !managedAdmissionEqual(client, latest) || !slices.Contains(latest.Scopes, SiteAliasScope) ||
			!slices.Contains(latest.Scopes, DomainPreflightScope) {
			writeReleaseError(w, errRevoked)
			return
		}
		resolved, resolveErr := resolveManagedSite(ctx, cfg, node, latest, site)
		if resolveErr != nil || resolved != resource {
			writeActivationError(w, ErrActivationBusy)
			return
		}
		if err != nil {
			writeSiteAliasError(w, err)
			return
		}
		if out.Node != node || out.Site != site || !validPreflightDomain(out.Canonical) || out.Version < 1 ||
			!idPattern.MatchString(out.Active) || !certPattern.MatchString(out.Manifest) ||
			(out.State != "verified" && out.State != "reconcile") {
			writeActivationError(w, ErrActivationBusy)
			return
		}
		entries := make([]SiteAliasEntry, 0, len(out.Aliases))
		for _, entry := range out.Aliases {
			if !domainPreflightAllowed(latest, site, entry.Domain) {
				out.Partial = true
				continue
			}
			entries = append(entries, entry)
		}
		out.Aliases = entries
		if out.Partial {
			out.Generation = 0
		}
		writeSiteAliasJSON(w, http.StatusOK, out)
		return
	}

	key := ActivationKey{Node: node, Principal: client.Principal, Site: site, Request: request}
	known, err := cfg.SiteAlias.LookupSiteAlias(ctx, key, resource)
	var canonical string
	var different bool
	switch {
	case err == nil:
		canonical = known.Canonical
		different = hasInput && known.SiteAliasChange != spec
		// Authorize the saved request before revealing its existence.
		spec = known.SiteAliasChange
	case errors.Is(err, ErrActivationMissing) && hasInput:
		current, readErr := cfg.ReadManagedSite(ctx, resource)
		if readErr != nil || current == nil || len(current.Domains) != 1 {
			writeActivationError(w, ErrActivationConflict)
			return
		}
		canonical = current.Domains[0]
	default:
		writeSiteAliasError(w, err)
		return
	}
	peer := r.TLS.PeerCertificates[0]
	fp := sha256.Sum256(peer.Raw)
	grant := ProvisionGrant{Fingerprint: hex.EncodeToString(fp[:]), Expires: peer.NotAfter.Unix()}
	authorize := func() bool {
		return ctx.Err() == nil && AuthorizeSiteAlias(cfg.Allowlist, key, resource, canonical, spec, grant)
	}
	if !authorize() {
		writeReleaseError(w, errRevoked)
		return
	}
	if different {
		writeActivationError(w, ErrActivationConflict)
		return
	}
	if action == "preflight" {
		observed, err := cfg.SiteAlias.CheckSiteAlias(ctx, key, resource, spec)
		if !authorize() {
			writeReleaseError(w, errRevoked)
			return
		}
		if err != nil {
			writeSiteAliasError(w, err)
			return
		}
		if observed != canonical {
			writeActivationError(w, ErrActivationConflict)
			return
		}
		writeSiteAliasJSON(w, http.StatusOK, SiteAliasBaseline{Node: node, Site: site, Request: request,
			Canonical: canonical, State: "baseline_verified", SiteAliasChange: spec})
		return
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	var out SiteAliasReservation
	status := http.StatusOK
	switch {
	case r.Method == http.MethodPut:
		status = http.StatusAccepted
		out, err = cfg.SiteAlias.SubmitSiteAlias(ctx, key, resource, spec, grant, ip, authorize)
	case action == "continue":
		status = http.StatusAccepted
		out, err = cfg.SiteAlias.ContinueSiteAlias(ctx, key, resource, grant, ip, authorize)
	case action == "cancel":
		out, err = cfg.SiteAlias.CancelSiteAlias(ctx, key, resource, ip, authorize)
	default:
		out, err = cfg.SiteAlias.ObserveSiteAlias(ctx, key, resource)
	}
	if !authorize() {
		writeReleaseError(w, errRevoked)
		return
	}
	if err != nil {
		writeSiteAliasError(w, err)
		return
	}
	if out.Node != node || out.Site != site || out.Request != request || out.Canonical != canonical || out.SiteAliasChange != spec ||
		!idPattern.MatchString(out.Task) || !slices.Contains([]string{"queued", "running", "cancelled", "interrupted", "failed", "recorded", "active", "reconcile", "superseded"}, out.State) ||
		(out.State == "active" && (r.Method != http.MethodGet || out.ResultVersion <= spec.BindingVersion)) {
		writeActivationError(w, ErrActivationBusy)
		return
	}
	writeSiteAliasJSON(w, status, out)
}

func writeSiteAliasError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrDomainTaken):
		failure(w, http.StatusConflict, ErrDomainTaken.Error())
	case errors.Is(err, ErrDomainDNS):
		failure(w, http.StatusConflict, ErrDomainDNS.Error())
	default:
		writeActivationError(w, err)
	}
}

func writeSiteAliasJSON(w http.ResponseWriter, status int, out any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(out)
}
