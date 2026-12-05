package saasintegration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"time"
)

const ManagedVersionPageSize = 25
const managedVersionCursor = "SaaS-Version-Before"

var managedVersionsPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/versions$")

type ManagedVersion struct {
	Revision        string `json:"revision"`
	ResourceVersion int    `json:"resource_version"`
	Manifest        string `json:"manifest_sha256"`
	RetiredAt       string `json:"retired_at,omitempty"`
	ReclaimedAt     string `json:"reclaimed_at,omitempty"`
}

type ManagedVersions struct {
	Node       string           `json:"node_id"`
	Site       string           `json:"site_id"`
	Versions   []ManagedVersion `json:"versions"`
	NextBefore int              `json:"next_before_resource_version,omitempty"`
}

func serveManagedVersions(cfg Config, node string, w http.ResponseWriter, r *http.Request, site string) {
	if r.Method != http.MethodGet {
		methodFailure(w, "GET")
		return
	}
	client, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	if !slices.Contains(client.Scopes, activationScope) {
		writeReleaseError(w, errRevoked)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	before := 0
	if cursor := r.Header.Values(managedVersionCursor); len(cursor) != 0 {
		before, err = strconv.Atoi(cursor[0])
		if len(cursor) != 1 || err != nil || before < 1 || strconv.Itoa(before) != cursor[0] {
			writeReleaseError(w, errInput)
			return
		}
	}
	if r.ContentLength != 0 || r.URL.RawQuery != "" {
		writeReleaseError(w, errInput)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	resource, err := resolveManagedSite(ctx, cfg, node, client, site)
	if err != nil {
		writeActivationError(w, err)
		return
	}
	if resource == "" {
		failure(w, http.StatusNotFound, "SITE_NOT_FOUND")
		return
	}
	registered, err := cfg.ReadManagedSite(ctx, resource)
	if err != nil {
		writeActivationError(w, err)
		return
	}
	if registered == nil {
		failure(w, http.StatusNotFound, "SITE_NOT_FOUND")
		return
	}
	cert := r.TLS.PeerCertificates[0]
	fp := sha256.Sum256(cert.Raw)
	grant := ProvisionGrant{Fingerprint: hex.EncodeToString(fp[:]), Expires: cert.NotAfter.Unix()}
	owner := ProvisionKey{Node: node, Principal: client.Principal, Site: site}
	authorize := func() bool {
		return ctx.Err() == nil && len(registered.Domains) == 1 && authorizeManagedVersionSite(cfg.Allowlist, owner, resource, registered.Domains[0], grant)
	}
	if !authorize() {
		writeReleaseError(w, errRevoked)
		return
	}
	select {
	case cfg.managedReadSlots <- struct{}{}:
		defer func() { <-cfg.managedReadSlots }()
	default:
		writeReleaseError(w, errInboxBusy)
		return
	}
	out, err := cfg.Activation.Versions(ctx, owner, resource, before)
	if !authorize() {
		writeReleaseError(w, errRevoked)
		return
	}
	if err != nil {
		writeActivationError(w, err)
		return
	}
	valid := out.Node == node && out.Site == site && out.Versions != nil && len(out.Versions) <= ManagedVersionPageSize
	previous := before
	for _, v := range out.Versions {
		valid = valid && idPattern.MatchString(v.Revision) && certPattern.MatchString(v.Manifest) &&
			v.ResourceVersion > 0 && (previous == 0 || v.ResourceVersion < previous)
		previous = v.ResourceVersion
	}
	if out.NextBefore != 0 {
		valid = valid && len(out.Versions) == ManagedVersionPageSize && previous == out.NextBefore
	}
	if !valid {
		failure(w, http.StatusServiceUnavailable, "ACTIVATION_UNAVAILABLE")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
