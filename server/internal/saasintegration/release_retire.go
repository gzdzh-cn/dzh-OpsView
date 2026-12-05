package saasintegration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"regexp"
	"slices"
	"time"
)

const ReleaseRetireScope = "release.retire"

var managedRetirePath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/release-retirements/([a-f0-9]{32})(/preflight)?$")

type ReleaseRetireSpec struct {
	Version int    `json:"resource_version"`
	Active  string `json:"active_revision"`
	Target  string `json:"target_revision"`
}

func (s ReleaseRetireSpec) Valid(key ActivationKey) bool {
	return key.Valid() && idPattern.MatchString(s.Active) && idPattern.MatchString(s.Target) &&
		s.Version > 0 && s.Active != s.Target && key.Request != s.Active && key.Request != s.Target
}

type ReleaseRetirePreview struct {
	Node    string `json:"node_id"`
	Site    string `json:"site_id"`
	Request string `json:"request_id"`
	ReleaseRetireSpec
	Manifest     string `json:"manifest_sha256"`
	Confirmation string `json:"confirmation"`
	Expires      string `json:"expires_at"`
}

type ReleaseRetireReceipt struct {
	Node    string `json:"node_id"`
	Site    string `json:"site_id"`
	Request string `json:"request_id"`
	ReleaseRetireSpec
	Manifest  string `json:"manifest_sha256"`
	RetiredAt string `json:"retired_at"`
}

type ReleaseRetireBackend interface {
	PreviewRetirement(context.Context, ActivationKey, string, ReleaseRetireSpec, func() bool) (ReleaseRetirePreview, error)
	RetireRelease(context.Context, ActivationKey, string, ReleaseRetireSpec, string, string, func() bool) (ReleaseRetireReceipt, error)
	Retirement(context.Context, ActivationKey, string) (ReleaseRetireReceipt, error)
}

const ReleaseReclaimScope = "release.reclaim"

var managedReclaimPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/release-reclaims/([a-f0-9]{32})(/preflight|/continue|/cancel)?$")

type ReleaseReclaimReceipt struct {
	Node    string `json:"node_id"`
	Site    string `json:"site_id"`
	Request string `json:"request_id"`
	ReleaseRetireSpec
	Task        string `json:"task_id"`
	State       string `json:"state"`
	Manifest    string `json:"manifest_sha256"`
	ReclaimedAt string `json:"reclaimed_at,omitempty"`
	CanCancel   bool   `json:"can_cancel"`
	CanContinue bool   `json:"can_continue"`
}

type ReleaseReclaimBackend interface {
	PreviewReclaim(context.Context, ActivationKey, string, ReleaseRetireSpec, func() bool) (ReleaseRetirePreview, error)
	SubmitReclaim(context.Context, ActivationKey, string, ReleaseRetireSpec, string, string, ProvisionGrant, func() bool) (ReleaseReclaimReceipt, error)
	LookupReclaim(context.Context, ActivationKey, string) (ReleaseReclaimReceipt, error)
	ContinueReclaim(context.Context, ActivationKey, string, string, ProvisionGrant, func() bool) (ReleaseReclaimReceipt, error)
	CancelReclaim(context.Context, ActivationKey, string, string, func() bool) (ReleaseReclaimReceipt, error)
}

func AuthorizeReleaseReclaim(path string, key ActivationKey, resource, domain string, grant ProvisionGrant) bool {
	return key.Valid() && authorizeManagedBinding(path, ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site}, resource, domain, grant, ReleaseReclaimScope)
}

func serveReleaseRetirement(cfg Config, node string, w http.ResponseWriter, r *http.Request, site, request, action string, reclaim bool) {
	scope := ReleaseRetireScope
	if reclaim {
		scope = ReleaseReclaimScope
	}
	if action != "" && r.Method != http.MethodPost {
		methodFailure(w, "POST")
		return
	}
	if action == "" && r.Method != http.MethodGet && r.Method != http.MethodPut {
		methodFailure(w, "GET, PUT")
		return
	}
	client, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	if !slices.Contains(client.Scopes, scope) {
		writeReleaseError(w, errRevoked)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	key := ActivationKey{Node: node, Principal: client.Principal, Site: site, Request: request}
	var input struct {
		ReleaseRetireSpec
		Confirmation string `json:"confirmation,omitempty"`
	}
	if r.URL.RawQuery != "" {
		writeReleaseError(w, errInput)
		return
	}
	if r.Method == http.MethodGet || action == "/continue" || action == "/cancel" {
		if r.ContentLength != 0 {
			writeReleaseError(w, errInput)
			return
		}
	} else {
		raw, err := receiveBytes(w, r, "application/json", 2048)
		if err != nil || decodeJSON(raw, &input) != nil || !input.Valid(key) ||
			(r.Method == http.MethodPut && !idPattern.MatchString(input.Confirmation)) || (action != "" && input.Confirmation != "") {
			writeReleaseError(w, errInput)
			return
		}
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
	registered, err := cfg.ReadManagedSite(ctx, resource)
	if err != nil || registered == nil {
		if err == nil {
			err = ErrActivationMissing
		}
		writeActivationError(w, err)
		return
	}
	peer := r.TLS.PeerCertificates[0]
	fp := sha256.Sum256(peer.Raw)
	grant := ProvisionGrant{Fingerprint: hex.EncodeToString(fp[:]), Expires: peer.NotAfter.Unix()}
	owner := ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site}
	authorize := func() bool {
		return ctx.Err() == nil && len(registered.Domains) == 1 &&
			authorizeManagedBinding(cfg.Allowlist, owner, resource, registered.Domains[0], grant, scope)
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
	var out any
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if reclaim {
		switch {
		case action == "/preflight":
			out, err = cfg.ReleaseReclaim.PreviewReclaim(ctx, key, resource, input.ReleaseRetireSpec, authorize)
		case action == "/continue":
			out, err = cfg.ReleaseReclaim.ContinueReclaim(ctx, key, resource, ip, grant, authorize)
		case action == "/cancel":
			out, err = cfg.ReleaseReclaim.CancelReclaim(ctx, key, resource, ip, authorize)
		case r.Method == http.MethodPut:
			out, err = cfg.ReleaseReclaim.SubmitReclaim(ctx, key, resource, input.ReleaseRetireSpec, input.Confirmation, ip, grant, authorize)
		default:
			out, err = cfg.ReleaseReclaim.LookupReclaim(ctx, key, resource)
		}
	} else {
		switch r.Method {
		case http.MethodPost:
			out, err = cfg.ReleaseRetire.PreviewRetirement(ctx, key, resource, input.ReleaseRetireSpec, authorize)
		case http.MethodPut:
			out, err = cfg.ReleaseRetire.RetireRelease(ctx, key, resource, input.ReleaseRetireSpec, input.Confirmation, ip, authorize)
		default:
			out, err = cfg.ReleaseRetire.Retirement(ctx, key, resource)
		}
	}
	if !authorize() {
		writeReleaseError(w, errRevoked)
		return
	}
	if err != nil {
		writeActivationError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if reclaim && (r.Method == http.MethodPut || action == "/continue") {
		w.WriteHeader(http.StatusAccepted)
	}
	_ = json.NewEncoder(w).Encode(out)
}
