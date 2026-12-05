package saasintegration

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"time"
)

const SiteRecyclePreflightScope = "site.recycle.preflight"

var siteRecyclePreflightPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/recycle-preflight$")

type SiteRecycleBaseline struct {
	Stopped  SitePolicySpec `json:"stopped_site"`
	Manifest string         `json:"installed_manifest_sha256"`
}

func (b SiteRecycleBaseline) Valid() bool {
	return b.Stopped.Valid() && b.Stopped.Mode == "disabled" && certPattern.MatchString(b.Manifest)
}

type SiteRecycleCheck struct {
	Node  string `json:"node_id"`
	Site  string `json:"site_id"`
	State string `json:"state"`
	SiteRecycleBaseline
	BackupRequired bool   `json:"backup_required"`
	Database       string `json:"database"`
}

type SiteRecyclePreflight func(context.Context, ActivationKey, string, SiteRecycleBaseline) (linkedDatabase bool, err error)

func serveSiteRecyclePreflight(cfg Config, node string, w http.ResponseWriter, r *http.Request, site string) {
	if r.Method != http.MethodPost {
		methodFailure(w, http.MethodPost)
		return
	}
	client, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	if !slices.Contains(client.Scopes, SiteRecyclePreflightScope) {
		writeReleaseError(w, errRevoked)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	var spec SiteRecycleBaseline
	body, err := receiveBytes(w, r, "application/json", 2048)
	if err != nil || r.URL.RawQuery != "" || decodeJSON(body, &spec) != nil || !spec.Valid() {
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
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	resource, err := resolveManagedSite(ctx, cfg, node, client, site)
	if err != nil || resource == "" {
		if err == nil {
			err = ErrActivationMissing
		}
		writeActivationError(w, err)
		return
	}
	key := ActivationKey{Node: node, Principal: client.Principal, Site: site, Request: spec.Stopped.Installed}
	linked, err := cfg.CheckSiteRecycle(ctx, key, resource, spec)
	latest, authErr := machineAccess(cfg, node, r)
	if authErr != nil || !managedAdmissionEqual(client, latest) || !slices.Contains(latest.Scopes, SiteRecyclePreflightScope) {
		writeReleaseError(w, errRevoked)
		return
	}
	if again, err := resolveManagedSite(ctx, cfg, node, latest, site); err != nil || again != resource {
		writeActivationError(w, ErrActivationBusy)
		return
	}
	if err != nil {
		writeActivationError(w, err)
		return
	}
	out := SiteRecycleCheck{Node: node, Site: site, State: "baseline_verified", SiteRecycleBaseline: spec, BackupRequired: true, Database: "none"}
	if linked {
		out.Database = "retained"
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(out)
}
