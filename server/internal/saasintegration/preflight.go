package saasintegration

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
)

// SitePreflight only checks local prerequisites. An unblocked result is not a
// DNS, certificate, site ownership or activation receipt.
type SitePreflight struct {
	WebServer         string   `json:"web_server,omitempty"`
	WebServerID       string   `json:"web_server_id,omitempty"`
	WebServerRevision int      `json:"web_server_revision,omitempty"`
	NginxRevision     int      `json:"-"`
	Node              string   `json:"node_id"`
	Site              string   `json:"site_id"`
	Domain            string   `json:"domain"`
	Nginx             string   `json:"nginx_id,omitempty"`
	Blocker           string   `json:"local_blocker,omitempty"`
	Pending           []string `json:"pending_checks"`
}

func (p SitePreflight) Instance() (string, int) {
	if p.WebServerID != "" {
		return p.WebServerID, p.WebServerRevision
	}
	return p.Nginx, p.NginxRevision
}

type PreflightInput struct {
	RequireNativeHTTPS bool   `json:"-"`
	Domain             string `json:"domain"`
	Bytes              int64  `json:"estimated_bytes"`
}

var (
	preflightRoute = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/release-preflight$")
	domainLabel    = regexp.MustCompile("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
)

func validPreflightDomain(s string) bool {
	if len(s) > 253 || net.ParseIP(s) != nil || !strings.Contains(s, ".") {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if !domainLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func servePreflight(cfg Config, node string, w http.ResponseWriter, r *http.Request, site string) {
	if r.Method != http.MethodPost {
		methodFailure(w, http.MethodPost)
		return
	}
	client, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	if !slices.Contains(client.Scopes, "release.preflight") || !slices.Contains(client.ReleaseSites, site) {
		writeReleaseError(w, errRevoked)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	var input PreflightInput
	b, err := receiveBytes(w, r, "application/json", 1024)
	if err != nil || decodeJSON(b, &input) != nil || !validPreflightDomain(input.Domain) ||
		input.Bytes < 1 || input.Bytes > maxPackageBytes {
		writeReleaseError(w, errInput)
		return
	}
	select {
	case cfg.preflightSlots <- struct{}{}:
		defer func() { <-cfg.preflightSlots }()
	default:
		writeReleaseError(w, errInboxBusy)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	result, err := cfg.CheckPreflight(ctx, input)
	latest, policyErr := machineAccess(cfg, node, r)
	if policyErr != nil || latest.Principal != client.Principal || !slices.Contains(latest.Scopes, "release.preflight") ||
		!slices.Contains(latest.ReleaseSites, site) {
		writeReleaseError(w, errRevoked)
		return
	}
	if err != nil {
		writeReleaseError(w, errNode)
		return
	}
	result.Node, result.Site, result.Domain = node, site, input.Domain
	result.Pending = []string{"dns", "tls", "site_ownership", "release_activation"}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}
