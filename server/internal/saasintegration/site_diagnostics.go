package saasintegration

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"time"
)

const SiteDiagnosticsScope = "site.diagnostics.read"
const SiteOperationLimit = 25

var siteOperationsPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/diagnostics/operations$")

type SiteDiagnosticKey struct {
	Node, Principal, Site, Resource string
}

func (k SiteDiagnosticKey) Valid() bool {
	return idPattern.MatchString(k.Node) && idPattern.MatchString(k.Principal) && idPattern.MatchString(k.Site) && idPattern.MatchString(k.Resource)
}

type SiteOperation struct {
	Request   string `json:"request_id"`
	Task      string `json:"task_id"`
	Action    string `json:"action"`
	State     string `json:"task_state"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

func (o SiteOperation) valid() bool {
	created, e1 := time.Parse(time.RFC3339, o.CreatedAt)
	updated, e2 := time.Parse(time.RFC3339, o.UpdatedAt)
	return idPattern.MatchString(o.Request) && idPattern.MatchString(o.Task) &&
		slices.Contains([]string{"provision", "publication", "domain_change", "certificate_issue", "certificate_renewal", "certificate_import", "access_policy", "site_edit", "site_recycle", "site_restore", "site_source_handoff", "release_reclaim"}, o.Action) &&
		slices.Contains([]string{"queued", "running", "succeeded", "failed", "interrupted", "cancelled"}, o.State) &&
		e1 == nil && e2 == nil && !updated.Before(created)
}

type SiteOperationsReader func(context.Context, SiteDiagnosticKey) ([]SiteOperation, error)

func serveSiteOperations(cfg Config, node string, w http.ResponseWriter, r *http.Request, site string) {
	if r.Method != http.MethodGet {
		methodFailure(w, http.MethodGet)
		return
	}
	current, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	if !slices.Contains(current.Scopes, SiteDiagnosticsScope) {
		writeReleaseError(w, errRevoked)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	if r.ContentLength != 0 || r.URL.RawQuery != "" {
		writeReleaseError(w, errInput)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	id, err := resolveManagedSite(ctx, cfg, node, current, site)
	if err != nil {
		failure(w, http.StatusServiceUnavailable, "SITE_DIAGNOSTICS_UNAVAILABLE")
		return
	}
	if id == "" {
		failure(w, http.StatusNotFound, "SITE_NOT_FOUND")
		return
	}
	rows, err := cfg.ReadSiteOperations(ctx, SiteDiagnosticKey{Node: node, Principal: current.Principal, Site: site, Resource: id})
	latest, authErr := machineAccess(cfg, node, r)
	if authErr != nil || !managedAdmissionEqual(current, latest) || !slices.Contains(latest.Scopes, SiteDiagnosticsScope) {
		writeReleaseError(w, errRevoked)
		return
	}
	now, resolveErr := resolveManagedSite(ctx, cfg, node, latest, site)
	if err != nil || resolveErr != nil || now != id || len(rows) > SiteOperationLimit ||
		slices.ContainsFunc(rows, func(row SiteOperation) bool { return !row.valid() }) {
		failure(w, http.StatusServiceUnavailable, "SITE_DIAGNOSTICS_UNAVAILABLE")
		return
	}
	if rows == nil {
		rows = []SiteOperation{}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(struct {
		Site       string          `json:"site_id"`
		Operations []SiteOperation `json:"operations"`
	}{site, rows})
}
