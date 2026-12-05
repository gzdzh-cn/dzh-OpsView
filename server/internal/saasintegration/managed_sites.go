package saasintegration

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"time"
)

// ManagedSite is a projection of an operator-enrolled resource. The
// registration state and revision come from the panel store, not a probe
// of live traffic. Do not include local paths, bindings to private resources
// or any part of the panel's configuration map.
type ManagedSite struct {
	Site         string                   `json:"site_id"`
	Name         string                   `json:"name"`
	Revision     int                      `json:"resource_version"`
	State        string                   `json:"registration_status"`
	Lifecycle    string                   `json:"lifecycle_status,omitempty"`
	Kind         string                   `json:"site_kind"`
	Disabled     bool                     `json:"disabled"`
	Domains      []string                 `json:"domains"`
	TLS          bool                     `json:"https_enabled"`
	TLSNotAfter  string                   `json:"certificate_not_after,omitempty"`
	EditBaseline *ManagedSiteEditBaseline `json:"edit_baseline,omitempty"`
}

type ManagedSiteEditBaseline struct {
	PolicyVersion int    `json:"policy_version"`
	Installed     string `json:"installed_revision"`
	Mode          string `json:"mode"`
	Note          string `json:"note"`
	ExpiresAt     string `json:"expires_at"`
}

var managedSitePath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})$")

type ManagedSiteHealth struct {
	Site               string                    `json:"site_id"`
	Revision           int                       `json:"resource_version"`
	Ingress            string                    `json:"local_ingress"`
	InstalledRevision  string                    `json:"installed_revision,omitempty"`
	PendingMessages    *int                      `json:"pending_messages,omitempty"`
	Certificate        *ManagedCertificateHealth `json:"verified_certificate,omitempty"`
	ExpiredCertificate *ManagedCertificateHealth `json:"expired_certificate,omitempty"`
}

// ManagedCertificateHealth describes the certificate observed on the
// verified local HTTPS entry. It never includes certificate or key bytes.
type ManagedCertificateHealth struct {
	SHA256    string `json:"sha256"`
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after"`
	Provider  string `json:"provider"`
}

func (c ManagedCertificateHealth) valid(expired bool) bool {
	from, e1 := time.Parse(time.RFC3339, c.NotBefore)
	to, e2 := time.Parse(time.RFC3339, c.NotAfter)
	now := time.Now()
	return certPattern.MatchString(c.SHA256) && slices.Contains([]string{"acme", "uploaded"}, c.Provider) &&
		e1 == nil && e2 == nil && !from.After(now) && to.After(from) && expired != to.After(now)
}

var managedSiteHealthPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/health$")

func resolveManagedSite(ctx context.Context, cfg Config, node string, client access, site string) (string, error) {
	if resource := client.ManagedSites[site]; resource != "" {
		if cfg.IsSiteDetached != nil {
			detached, err := cfg.IsSiteDetached(ctx, node, site, resource)
			if err != nil || detached {
				return "", err
			}
		}
		if cfg.Provision != nil {
			available, err := cfg.Provision.ManualBindingAvailable(ctx, site, resource)
			if !available || err != nil {
				return "", err
			}
		}
		return resource, nil
	}
	if cfg.provisionSlots == nil || !client.ProvisionAutoEnroll && !slices.Contains(client.ProvisionSites, site) {
		return "", nil
	}
	return cfg.Provision.Resolve(ctx, ProvisionKey{Node: node, Principal: client.Principal, Site: site})
}

func managedAdmissionEqual(current, latest access) bool {
	return current.Principal == latest.Principal && current.ProvisionAutoEnroll == latest.ProvisionAutoEnroll && maps.Equal(current.ManagedSites, latest.ManagedSites) && slices.Equal(current.ProvisionSites, latest.ProvisionSites)
}

func managedSiteIDs(ctx context.Context, cfg Config, node string, client access, after string, limit int) ([]string, error) {
	sites := slices.Sorted(maps.Keys(client.ManagedSites))
	if cfg.provisionSlots != nil {
		if client.ProvisionAutoEnroll {
			owned, err := cfg.Provision.List(ctx, ProvisionKey{Node: node, Principal: client.Principal}, after, limit+1)
			if err != nil {
				return nil, err
			}
			sites = append(sites, owned...)
		} else {
			sites = append(sites, client.ProvisionSites...)
		}
	}
	if after != "" {
		sites = slices.DeleteFunc(sites, func(id string) bool { return id <= after })
	}
	slices.Sort(sites)
	return slices.Compact(sites), nil
}

func serveManagedSiteHealth(cfg Config, node string, w http.ResponseWriter, r *http.Request, site string) {
	if r.Method != http.MethodGet {
		methodFailure(w, http.MethodGet)
		return
	}
	current, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	if !slices.Contains(current.Scopes, "site.health") {
		writeReleaseError(w, errRevoked)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	if r.ContentLength != 0 {
		writeReleaseError(w, errInput)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	id, err := resolveManagedSite(ctx, cfg, node, current, site)
	if err != nil {
		failure(w, http.StatusServiceUnavailable, "SITE_HEALTH_UNAVAILABLE")
		return
	}
	if id == "" {
		failure(w, http.StatusNotFound, "SITE_NOT_FOUND")
		return
	}
	select {
	case cfg.healthSlots <- struct{}{}:
		defer func() { <-cfg.healthSlots }()
	default:
		w.Header().Set("Retry-After", "1")
		failure(w, http.StatusServiceUnavailable, "SITE_HEALTH_BUSY")
		return
	}
	report, err := cfg.CheckManagedSite(ctx, id)
	latest, authErr := machineAccess(cfg, node, r)
	if authErr != nil || !managedAdmissionEqual(current, latest) || !slices.Contains(latest.Scopes, "site.health") {
		writeReleaseError(w, errRevoked)
		return
	}
	if err != nil {
		failure(w, http.StatusServiceUnavailable, "SITE_HEALTH_UNAVAILABLE")
		return
	}
	if report == nil {
		failure(w, http.StatusNotFound, "SITE_NOT_FOUND")
		return
	}
	switch report.Ingress {
	case "observed", "disabled", "expired", "maintenance", "drift", "reconcile", "unconfigured", "unavailable":
	default:
		failure(w, http.StatusServiceUnavailable, "SITE_HEALTH_UNAVAILABLE")
		return
	}
	if report.Revision < 1 || report.InstalledRevision != "" && !idPattern.MatchString(report.InstalledRevision) ||
		report.PendingMessages != nil && (report.InstalledRevision == "" || *report.PendingMessages < 0) ||
		report.Certificate != nil && (!report.Certificate.valid(false) || report.InstalledRevision == "" ||
			!slices.Contains([]string{"observed", "disabled", "expired", "maintenance"}, report.Ingress)) ||
		report.ExpiredCertificate != nil && (!report.ExpiredCertificate.valid(true) || report.InstalledRevision == "" || report.Certificate != nil || report.Ingress != "unavailable") {
		failure(w, http.StatusServiceUnavailable, "SITE_HEALTH_UNAVAILABLE")
		return
	}
	out := *report
	out.Site = site
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func serveManagedSites(cfg Config, node string, w http.ResponseWriter, r *http.Request, site string) {
	if r.Method != http.MethodGet {
		methodFailure(w, http.MethodGet)
		return
	}
	current, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	if !slices.Contains(current.Scopes, "site.read") {
		writeReleaseError(w, errRevoked)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	if r.ContentLength != 0 {
		writeReleaseError(w, errInput)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	autoList := cfg.provisionSlots != nil && current.ProvisionAutoEnroll && site == ""
	after := r.Header.Get("SaaS-Site-After")
	if len(r.Header.Values("SaaS-Site-After")) != 0 && (!autoList || !idPattern.MatchString(after) || len(r.Header.Values("SaaS-Site-After")) != 1) {
		writeReleaseError(w, errInput)
		return
	}
	const pageSize = 128
	var sites []string
	if site != "" {
		sites = []string{site}
	} else {
		sites, err = managedSiteIDs(ctx, cfg, node, current, after, pageSize)
		if err != nil {
			failure(w, http.StatusServiceUnavailable, "SITE_INVENTORY_UNAVAILABLE")
			return
		}
	}
	next := ""
	if autoList && len(sites) > pageSize {
		sites = sites[:pageSize]
		next = sites[pageSize-1]
	}

	rows := make([]ManagedSite, 0, len(sites))
	for _, id := range sites {
		resource, err := resolveManagedSite(ctx, cfg, node, current, id)
		if err != nil {
			failure(w, http.StatusServiceUnavailable, "SITE_INVENTORY_UNAVAILABLE")
			return
		}
		if resource == "" {
			continue
		}
		item, err := cfg.ReadManagedSite(ctx, resource)
		if err != nil || ctx.Err() != nil {
			failure(w, http.StatusServiceUnavailable, "SITE_INVENTORY_UNAVAILABLE")
			return
		}
		if item == nil {
			continue
		}
		row := *item
		row.Site = id
		if site == "" || !cfg.EnableSiteEdit || !slices.Contains(current.Scopes, SiteEditScope) {
			row.EditBaseline = nil
		}
		if row.Domains == nil {
			row.Domains = []string{}
		}
		rows = append(rows, row)
	}
	latest, err := machineAccess(cfg, node, r)
	if err != nil || !managedAdmissionEqual(current, latest) || !slices.Contains(latest.Scopes, "site.read") {
		writeReleaseError(w, errRevoked)
		return
	}
	if !slices.Contains(latest.Scopes, SiteEditScope) {
		for i := range rows {
			rows[i].EditBaseline = nil
		}
	}
	if site != "" && len(rows) == 0 {
		failure(w, http.StatusNotFound, "SITE_NOT_FOUND")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if site != "" {
		_ = json.NewEncoder(w).Encode(rows[0])
		return
	}
	_ = json.NewEncoder(w).Encode(struct {
		Sites []ManagedSite `json:"sites"`
		Next  string        `json:"next_site_after,omitempty"`
	}{rows, next})
}
