package saasintegration

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
)

const DomainPreflightScope = "site.domain.preflight"

var (
	domainPreflightPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/domain-change-preflight$")
	ErrDomainTaken      = errors.New("DOMAIN_CONFLICT")
	ErrDomainDNS        = errors.New("DNS_NOT_READY")
)

type DomainChangeSpec struct {
	Version  int    `json:"resource_version"`
	Active   string `json:"expected_active_revision"`
	Manifest string `json:"active_manifest_sha256"`
	Domain   string `json:"new_domain"`
}

func (s DomainChangeSpec) Valid() bool {
	return s.Version > 0 && idPattern.MatchString(s.Active) && certPattern.MatchString(s.Manifest) && validPreflightDomain(s.Domain)
}

type DomainChangeCheck func(context.Context, ActivationKey, string, DomainChangeSpec) (string, error)

func domainPreflightAllowed(client access, site, domain string) bool {
	matches := func(suffix string) bool { return strings.HasSuffix(domain, "."+suffix) }
	return slices.Contains(client.Scopes, DomainPreflightScope) && ((client.AutomaticDomains && validPreflightDomain(domain)) || slices.ContainsFunc(client.DomainChangeSuffixes, matches)) &&
		(client.ManagedSites[site] != "" || provisionDomainAllowed(client, domain))
}

func serveDomainPreflight(cfg Config, node string, w http.ResponseWriter, r *http.Request, site string) {
	if r.Method != http.MethodPost {
		methodFailure(w, http.MethodPost)
		return
	}
	client, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	if !slices.Contains(client.Scopes, DomainPreflightScope) {
		writeReleaseError(w, errRevoked)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	var spec DomainChangeSpec
	body, err := receiveBytes(w, r, "application/json", 2048)
	if err != nil || r.URL.RawQuery != "" || decodeJSON(body, &spec) != nil || !spec.Valid() {
		writeReleaseError(w, errInput)
		return
	}
	if !domainPreflightAllowed(client, site, spec.Domain) {
		writeReleaseError(w, errRevoked)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	resource, err := resolveManagedSite(ctx, cfg, node, client, site)
	if err != nil {
		writeActivationError(w, ErrActivationBusy)
		return
	}
	if resource == "" {
		writeActivationError(w, ErrActivationMissing)
		return
	}
	select {
	case cfg.domainSlots <- struct{}{}:
		defer func() { <-cfg.domainSlots }()
	default:
		writeActivationError(w, ErrActivationBusy)
		return
	}
	key := ActivationKey{Node: node, Principal: client.Principal, Site: site, Request: spec.Active}
	original, err := cfg.CheckDomainChange(ctx, key, resource, spec)
	latest, authErr := machineAccess(cfg, node, r)
	if authErr != nil || !managedAdmissionEqual(client, latest) || !domainPreflightAllowed(latest, site, spec.Domain) {
		writeReleaseError(w, errRevoked)
		return
	}
	resolved, resolveErr := resolveManagedSite(ctx, cfg, node, latest, site)
	if resolveErr != nil || resolved != resource {
		writeActivationError(w, ErrActivationBusy)
		return
	}
	if err != nil {
		switch {
		case errors.Is(err, ErrDomainTaken):
			failure(w, http.StatusConflict, ErrDomainTaken.Error())
		case errors.Is(err, ErrDomainDNS):
			failure(w, http.StatusConflict, ErrDomainDNS.Error())
		default:
			writeActivationError(w, err)
		}
		return
	}
	if !validPreflightDomain(original) || original == spec.Domain {
		writeActivationError(w, ErrActivationBusy)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(struct {
		Node   string `json:"node_id"`
		Site   string `json:"site_id"`
		Domain string `json:"current_domain"`
		State  string `json:"state"`
		DomainChangeSpec
	}{node, site, original, "baseline_verified", spec})
}
