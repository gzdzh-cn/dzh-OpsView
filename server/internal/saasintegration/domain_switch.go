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

const DomainSwitchScope = "site.domain.switch"

type DomainSwitchSpec struct {
	DomainChangeSpec
	Candidate   string `json:"candidate_request_id"`
	NewManifest string `json:"new_manifest_sha256"`
}

func (s DomainSwitchSpec) Valid() bool {
	return s.DomainChangeSpec.Valid() && idPattern.MatchString(s.Candidate) && certPattern.MatchString(s.NewManifest) && s.NewManifest != s.Manifest
}

type DomainSwitchRecord struct {
	Fault   *TaskFault `json:"fault,omitempty"`
	Node    string     `json:"node_id"`
	Site    string     `json:"site_id"`
	Request string     `json:"request_id"`
	Task    string     `json:"task_id"`
	State   string     `json:"state"`
	Phase   string     `json:"phase"`
	DomainSwitchSpec
	Previous      string `json:"previous_domain"`
	ResultVersion int    `json:"result_resource_version,omitempty"`
	Certificate   string `json:"certificate_sha256,omitempty"`
	Blocker       string `json:"blocker,omitempty"`
	CanCancel     bool   `json:"can_cancel"`
	CanContinue   bool   `json:"can_continue"`
}

// DomainSwitchBackend never receives a browser session, a filesystem path or
// certificates from the caller. The worker issues the new certificate under
// the node's own ACME policy and verifies derived content before activation.
type DomainSwitchBackend interface {
	LookupDomainSwitch(context.Context, ActivationKey, string) (DomainSwitchRecord, error)
	SubmitDomainSwitch(context.Context, ActivationKey, string, DomainSwitchSpec, ProvisionGrant, string, func() bool) (DomainSwitchRecord, error)
	ContinueDomainSwitch(context.Context, ActivationKey, string, ProvisionGrant, string, func() bool) (DomainSwitchRecord, error)
	CancelDomainSwitch(context.Context, ActivationKey, string, string, func() bool) (DomainSwitchRecord, error)
	ObserveDomainSwitch(context.Context, ActivationKey, string) (DomainSwitchRecord, error)
}

var domainSwitchPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/domain-requests/([a-f0-9]{32})(?:/(continue|cancel))?$")

func AuthorizeDomainSwitch(path string, key ActivationKey, resource, previous, target string, grant ProvisionGrant) bool {
	if !key.Valid() || previous == target || !validPreflightDomain(previous) || !validPreflightDomain(target) || grant.Expires <= time.Now().Unix() {
		return false
	}
	policy, err := readAllowlist(path)
	if err != nil || policy.NodeID != key.Node {
		return false
	}
	client := policy.Clients[grant.Fingerprint]
	if client.Principal != key.Principal || !slices.Contains(client.Scopes, DomainSwitchScope) || !domainPreflightAllowed(client, key.Site, target) {
		return false
	}
	if enrolled := client.ManagedSites[key.Site]; enrolled != "" {
		return enrolled == resource
	}
	return idPattern.MatchString(resource) && provisionAllowed(policy, client, key.Site, &ProvisionSpec{Domain: previous})
}

func serveDomainSwitch(cfg Config, node string, w http.ResponseWriter, r *http.Request, site, request, action string) {
	if action == "" && r.Method != http.MethodPut && r.Method != http.MethodGet {
		methodFailure(w, "GET, PUT")
		return
	}
	if action != "" && r.Method != http.MethodPost {
		methodFailure(w, http.MethodPost)
		return
	}
	client, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	if !slices.Contains(client.Scopes, DomainSwitchScope) {
		writeReleaseError(w, errRevoked)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	if r.URL.RawQuery != "" || r.Method != http.MethodPut && r.ContentLength != 0 {
		writeReleaseError(w, errInput)
		return
	}
	var spec DomainSwitchSpec
	if r.Method == http.MethodPut {
		body, err := receiveBytes(w, r, "application/json", 2048)
		if err != nil || decodeJSON(body, &spec) != nil || !spec.Valid() || spec.Active == request || spec.Candidate == request {
			writeReleaseError(w, errInput)
			return
		}
		if !domainPreflightAllowed(client, site, spec.Domain) {
			writeReleaseError(w, errRevoked)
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
	if err != nil || resource == "" {
		if err == nil {
			err = ErrActivationMissing
		}
		writeActivationError(w, err)
		return
	}
	key := ActivationKey{Node: node, Principal: client.Principal, Site: site, Request: request}
	known, err := cfg.DomainSwitch.LookupDomainSwitch(ctx, key, resource)
	var previous, target string
	if err == nil {
		previous, target = known.Previous, known.Domain
	} else if r.Method == http.MethodPut && errors.Is(err, ErrActivationMissing) {
		registered, err := cfg.ReadManagedSite(ctx, resource)
		if err != nil || registered == nil || len(registered.Domains) != 1 {
			writeActivationError(w, ErrActivationConflict)
			return
		}
		previous, target = registered.Domains[0], spec.Domain
	} else {
		writeActivationError(w, err)
		return
	}
	peer := r.TLS.PeerCertificates[0]
	fp := sha256.Sum256(peer.Raw)
	grant := ProvisionGrant{Fingerprint: hex.EncodeToString(fp[:]), Expires: peer.NotAfter.Unix()}
	authorize := func() bool {
		return ctx.Err() == nil && AuthorizeDomainSwitch(cfg.Allowlist, key, resource, previous, target, grant)
	}
	if !authorize() {
		writeReleaseError(w, errRevoked)
		return
	}
	if r.Method == http.MethodPut && target != spec.Domain {
		writeActivationError(w, ErrActivationConflict)
		return
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	var out DomainSwitchRecord
	status := http.StatusOK
	switch {
	case r.Method == http.MethodPut:
		status = http.StatusAccepted
		out, err = cfg.DomainSwitch.SubmitDomainSwitch(ctx, key, resource, spec, grant, ip, authorize)
	case action == "continue":
		status = http.StatusAccepted
		out, err = cfg.DomainSwitch.ContinueDomainSwitch(ctx, key, resource, grant, ip, authorize)
	case action == "cancel":
		out, err = cfg.DomainSwitch.CancelDomainSwitch(ctx, key, resource, ip, authorize)
	default:
		out, err = cfg.DomainSwitch.ObserveDomainSwitch(ctx, key, resource)
	}
	if !authorize() {
		writeReleaseError(w, errRevoked)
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
	if out.Node != node || out.Site != site || out.Request != request || !idPattern.MatchString(out.Task) || out.Previous != previous || out.Domain != target || !out.DomainSwitchSpec.Valid() ||
		!slices.Contains([]string{"certificate", "candidate", "switch", "complete"}, out.Phase) ||
		!slices.Contains([]string{"queued", "running", "cancelled", "interrupted", "failed", "recorded", "active", "superseded", "reconcile"}, out.State) ||
		(out.State == "active" && (r.Method != http.MethodGet || out.Phase != "complete" || out.ResultVersion != out.Version+1 || !certPattern.MatchString(out.Certificate))) {
		writeActivationError(w, ErrActivationBusy)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(out)
}
