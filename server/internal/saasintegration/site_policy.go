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
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const SitePolicyReadScope = "site.policy.read"
const SitePolicyWriteScope = "site.policy.write"
const SiteEditScope = "site.edit"

var sitePolicyPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/policy$")
var sitePolicyTaskPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/policy-requests/([a-f0-9]{32})(/continue)?$")
var siteEditTaskPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/edit-requests/([a-f0-9]{32})(/continue)?$")
var siteEditName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)

// Only these fields can change. Empty note and deadline clear the old values.
type SiteEditFields struct {
	Name      string `json:"name"`
	Note      string `json:"note"`
	ExpiresAt string `json:"expires_at"`
}

func (e SiteEditFields) Valid() bool {
	if (!siteEditName.MatchString(e.Name) && !validPreflightDomain(e.Name)) || len(e.Note) > 1000 || !utf8.ValidString(e.Note) ||
		strings.IndexFunc(e.Note, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' }) >= 0 {
		return false
	}
	if e.ExpiresAt == "" {
		return true
	}
	stamp, err := time.Parse(time.RFC3339, e.ExpiresAt)
	return err == nil && stamp.Year() > 0 && stamp.Year() < 9999 && stamp.UTC().Format(time.RFC3339) == e.ExpiresAt
}

func (e *SiteEditFields) UnmarshalJSON(raw []byte) error {
	var fields struct {
		Name      *string `json:"name"`
		Note      *string `json:"note"`
		ExpiresAt *string `json:"expires_at"`
	}
	if !utf8.Valid(raw) || decodeJSON(raw, &fields) != nil || fields.Name == nil || fields.Note == nil || fields.ExpiresAt == nil {
		return errInput
	}
	*e = SiteEditFields{Name: *fields.Name, Note: *fields.Note, ExpiresAt: *fields.ExpiresAt}
	return nil
}

type SitePolicySpec struct {
	ResourceVersion int            `json:"resource_version"`
	PolicyVersion   int            `json:"policy_version"`
	Installed       string         `json:"installed_revision"`
	Mode            string         `json:"mode"`
	Settings        SiteEditFields `json:"settings,omitzero"`
}

func (p SitePolicySpec) Valid() bool {
	return !p.Edit() && p.validVersions() && p.validLiveBaseline()
}

func (p SitePolicySpec) Edit() bool { return p.Settings != (SiteEditFields{}) }

func (p SitePolicySpec) validVersions() bool {
	return p.ResourceVersion > 0 && p.PolicyVersion > 0 && p.PolicyVersion < 2_000_000_000
}

func (p SitePolicySpec) validLiveBaseline() bool {
	return idPattern.MatchString(p.Installed) && slices.Contains([]string{"enabled", "disabled", "maintenance"}, p.Mode)
}

func (p SitePolicySpec) ValidEdit() bool {
	return p.validVersions() && p.Settings.Valid() && (p.validLiveBaseline() || p.Installed == "" && p.Mode == "prepared")
}

func (p SitePolicySpec) ValidTask() bool { return p.Valid() || p.ValidEdit() }

func (p SitePolicySpec) Scope() string {
	if p.Edit() {
		return SiteEditScope
	}
	return SitePolicyWriteScope
}

type SitePolicy struct {
	Node            string `json:"node_id"`
	Site            string `json:"site_id"`
	ResourceVersion int    `json:"resource_version"`
	PolicyVersion   int    `json:"policy_version"`
	Installed       string `json:"installed_revision"`
	Mode            string `json:"mode"`
	Effective       string `json:"effective_mode"`
}

type SitePolicyReceipt struct {
	Node  string `json:"node_id"`
	Site  string `json:"site_id"`
	Task  string `json:"task_id"`
	ID    string `json:"request_id"`
	State string `json:"state"`
	SitePolicySpec
	ResultVersion int  `json:"result_policy_version,omitempty"`
	CanContinue   bool `json:"can_continue"`
}

type SitePolicyBackend interface {
	Observe(context.Context, ProvisionKey, string) (SitePolicy, error)
	Submit(context.Context, ActivationKey, SitePolicySpec, string, ProvisionGrant, string, func() bool) (SitePolicyReceipt, error)
	Status(context.Context, ActivationKey, string, bool) (SitePolicyReceipt, error)
	Continue(context.Context, ActivationKey, string, bool, ProvisionGrant, string, func() bool) (SitePolicyReceipt, error)
}

func AuthorizeSitePolicy(path string, key ProvisionKey, resource, domain string, grant ProvisionGrant, scope string) bool {
	if scope != SitePolicyReadScope && scope != SitePolicyWriteScope && scope != SiteEditScope {
		return false
	}
	return authorizeManagedBinding(path, key, resource, domain, grant, scope)
}

func serveSitePolicy(cfg Config, node string, w http.ResponseWriter, r *http.Request, site, request string, resume, edit bool) {
	switch {
	case request == "":
		if r.Method != http.MethodGet {
			methodFailure(w, "GET")
			return
		}
	case resume:
		if r.Method != http.MethodPost {
			methodFailure(w, "POST")
			return
		}
	default:
		if r.Method != http.MethodGet && r.Method != http.MethodPut {
			methodFailure(w, "GET, PUT")
			return
		}
	}
	client, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	scope := SitePolicyWriteScope
	if edit {
		scope = SiteEditScope
	} else if request == "" {
		scope = SitePolicyReadScope
	}
	if !slices.Contains(client.Scopes, scope) {
		writeReleaseError(w, errRevoked)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	if r.URL.RawQuery != "" {
		writeReleaseError(w, errInput)
		return
	}
	var spec SitePolicySpec
	if r.Method == http.MethodPut {
		limit := int64(1024)
		if edit {
			limit = 8192
		}
		body, err := receiveBytes(w, r, "application/json", limit)
		if err != nil || decodeJSON(body, &spec) != nil || spec.Edit() != edit || !spec.ValidTask() {
			writeReleaseError(w, errInput)
			return
		}
	} else if r.ContentLength != 0 {
		writeReleaseError(w, errInput)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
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
	peer := r.TLS.PeerCertificates[0]
	fp := sha256.Sum256(peer.Raw)
	grant := ProvisionGrant{Fingerprint: hex.EncodeToString(fp[:]), Expires: peer.NotAfter.Unix()}
	owner := ProvisionKey{Node: node, Principal: client.Principal, Site: site}
	authorize := func() bool {
		return ctx.Err() == nil && len(registered.Domains) == 1 &&
			AuthorizeSitePolicy(cfg.Allowlist, owner, resource, registered.Domains[0], grant, scope)
	}
	if !authorize() {
		writeReleaseError(w, errRevoked)
		return
	}
	if r.Method == http.MethodGet {
		select {
		case cfg.managedReadSlots <- struct{}{}:
			defer func() { <-cfg.managedReadSlots }()
		default:
			writeReleaseError(w, errInboxBusy)
			return
		}
	}
	var out any
	status := http.StatusOK
	switch {
	case request == "":
		item, er := cfg.SitePolicy.Observe(ctx, owner, resource)
		err = er
		if err == nil && (item.Site != site || item.Node != node ||
			!(SitePolicySpec{ResourceVersion: item.ResourceVersion, PolicyVersion: item.PolicyVersion, Installed: item.Installed, Mode: item.Mode}).Valid() ||
			(item.Effective != item.Mode && item.Effective != "expired")) {
			err = ErrActivationBusy
		}
		out = item
	default:
		key := ActivationKey{Node: node, Principal: client.Principal, Site: site, Request: request}
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		var receipt SitePolicyReceipt
		switch r.Method {
		case http.MethodPut:
			status = http.StatusAccepted
			receipt, err = cfg.SitePolicy.Submit(ctx, key, spec, resource, grant, ip, authorize)
		case http.MethodPost:
			status = http.StatusAccepted
			receipt, err = cfg.SitePolicy.Continue(ctx, key, resource, edit, grant, ip, authorize)
		case http.MethodGet:
			receipt, err = cfg.SitePolicy.Status(ctx, key, resource, edit)
		}
		if err == nil && (receipt.Site != site || receipt.Node != node || receipt.ID != request || !idPattern.MatchString(receipt.Task) ||
			receipt.Edit() != edit || !receipt.SitePolicySpec.ValidTask() || receipt.ResultVersion != 0 && receipt.ResultVersion != receipt.PolicyVersion+1 ||
			!slices.Contains([]string{"queued", "running", "interrupted", "failed", "recorded", "applied", "reconcile", "superseded"}, receipt.State) ||
			receipt.State == "applied" && (status != http.StatusOK || receipt.ResultVersion == 0)) {
			err = ErrActivationBusy
		}
		receipt.CanContinue = receipt.State == "interrupted" && receipt.ResultVersion == 0
		out = receipt
	}
	if !authorize() {
		writeReleaseError(w, errRevoked)
		return
	}
	if err != nil {
		writeActivationError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(out)
}
