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

	"opsview/internal/model"
)

const (
	SiteSourceRetirementScope       = "site.handoff.source.retire"
	SiteSourceDomainRetirementScope = "site.handoff.source.domains_retire"
	TargetHandoffDisabledCapability = "site.handoff.target.restore_disabled"
	TargetHandoffAccessCapability   = "site.handoff.target.access_baseline"
)

var siteSourceRetirementPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/source-handoffs/([a-f0-9]{32})/(retirement|domain-retirement)$")

// SourceRetirementSpec describes the original destination's verified
// activation. The caller needs an independent retirement grant; the source
// seal by itself never authorizes changing the source ingress.
type SourceRetirementSpec struct {
	TargetNode    string                      `json:"target_node_id"`
	TargetRequest string                      `json:"target_request_id"`
	TargetTask    string                      `json:"target_task_id"`
	TargetHold    string                      `json:"target_hold_id"`
	TargetVersion int                         `json:"target_resource_version"`
	AccessMode    string                      `json:"target_access_mode"`
	Manifest      string                      `json:"manifest_sha256"`
	Payload       string                      `json:"payload_sha256"`
	MySQLContent  string                      `json:"mysql_content_sha256,omitempty"`
	TargetPolicy  int                         `json:"target_access_policy_version,omitempty"`
	Domain        TargetDomainRuntimeEvidence `json:"domain_installation,omitzero"`
}

func (s SourceRetirementSpec) Valid(key ActivationKey) bool {
	if !key.Valid() || !idPattern.MatchString(s.TargetNode) || s.TargetNode == key.Node ||
		!idPattern.MatchString(s.TargetRequest) || s.TargetRequest == key.Request || !idPattern.MatchString(s.TargetTask) ||
		!idPattern.MatchString(s.TargetHold) || s.AccessMode != "disabled" || s.TargetVersion < 2 || s.TargetVersion >= 2_000_000_000 ||
		!certPattern.MatchString(s.Manifest) || !certPattern.MatchString(s.Payload) {
		return false
	}
	if s.Domain != (TargetDomainRuntimeEvidence{}) {
		return s.Domain.Valid() && s.Domain.Source.SourceNode == key.Node && s.Domain.Source.Site == key.Site &&
			s.Domain.Source.SourceRequest == key.Request && s == DomainSourceRetirementSpec(s.Domain)
	}
	return s.MySQLContent == "" && s.TargetPolicy == 0 ||
		certPattern.MatchString(s.MySQLContent) && s.TargetPolicy > 0 && s.TargetPolicy < 2_000_000_000
}

func DomainSourceRetirementSpec(e TargetDomainRuntimeEvidence) SourceRetirementSpec {
	return SourceRetirementSpec{TargetNode: e.Source.TargetNode, TargetRequest: e.Source.TargetRequest,
		TargetTask: e.Task, TargetHold: e.Spec.Payload, TargetVersion: e.Spec.Version, AccessMode: "disabled",
		Manifest: e.Spec.Manifest, Payload: e.Source.Payload.SHA256, MySQLContent: e.Proof.MySQLContent,
		TargetPolicy: e.Proof.PolicyVersion, Domain: e}
}

func (s SourceRetirementSpec) Matches(sealed SiteLifecycleReceipt) bool {
	if sealed.State != "recorded" || s.TargetNode != sealed.TargetNode || s.TargetRequest != sealed.TargetRequest || s.Manifest != sealed.Manifest {
		return false
	}
	if sealed.HandoffDomains != "" {
		claim := s.Domain.Source
		if !s.Domain.Valid() || claim.DomainsSHA != sealed.HandoffDomains || claim.SourceNode != sealed.Node ||
			claim.Site != sealed.Site || claim.SourceRequest != sealed.Request || claim.Recycle != sealed.Recycle ||
			claim.Archive != sealed.Archive || claim.SourceVersion != sealed.Stopped.ResourceVersion ||
			claim.Release != sealed.Stopped.Installed || claim.SealedAt != sealed.SealedAt {
			return false
		}
		if proof := sealed.MySQLAttestation; proof != nil {
			return sealed.SQLite == nil && claim == proof.HandoffClaim && s.MySQLContent == proof.Database.Content
		}
		return sealed.SQLite != nil && claim.Payload == *sealed.SQLite && s.MySQLContent == ""
	}
	if s.Domain != (TargetDomainRuntimeEvidence{}) {
		return false
	}
	if proof := sealed.MySQLAttestation; proof != nil {
		return sealed.SQLite == nil && s.TargetPolicy > 0 && s.Payload == proof.Payload.SHA256 && s.MySQLContent == proof.Database.Content
	}
	return sealed.SQLite != nil && s.Payload == sealed.SQLite.SHA256 && s.MySQLContent == "" && s.TargetPolicy == 0
}

type SourceRetirementReceipt struct {
	Node    string `json:"node_id"`
	Site    string `json:"site_id"`
	Request string `json:"request_id"`
	State   string `json:"state"`
	SourceRetirementSpec
	Archive   string                             `json:"archive_sha256"`
	Entrance  string                             `json:"entrance_sha256"`
	RetiredAt string                             `json:"retired_at,omitempty"`
	Live      *SourceDomainRetirementAttestation `json:"live_attestation,omitempty"`
}

func SourceRetirementResult(key ActivationKey, sealed SiteLifecycleReceipt, ingress string, result model.Config) (SourceRetirementReceipt, error) {
	var r SourceRetirementReceipt
	if result.String("state") == "missing" {
		return r, ErrActivationMissing
	}
	r = SourceRetirementReceipt{Node: result.String("node_id"), Site: result.String("site_id"), Request: result.String("request_id"), State: result.String("state"),
		SourceRetirementSpec: SourceRetirementSpec{TargetNode: result.String("target_node_id"), TargetRequest: result.String("target_request_id"),
			TargetTask: result.String("target_task_id"), TargetHold: result.String("target_hold_id"), TargetVersion: result.Int("target_resource_version"),
			Manifest: result.String("manifest_sha256"), Payload: result.String("payload_sha256"), AccessMode: result.String("target_access_mode"),
			MySQLContent: result.String("mysql_content_sha256"), TargetPolicy: result.Int("target_access_policy_version")},
		Archive: result.String("archive_sha256"), Entrance: result.String("entrance_sha256"), RetiredAt: result.String("retired_at")}
	if raw := result["domain_installation"]; raw != nil {
		b, err := json.Marshal(raw)
		if err != nil || len(b) > 4096 || json.Unmarshal(b, &r.Domain) != nil || r.Domain.Source.Entrance != ingress {
			return SourceRetirementReceipt{}, ErrActivationConflict
		}
	}
	if raw := result["live_attestation"]; raw != nil {
		b, err := json.Marshal(raw)
		r.Live = new(SourceDomainRetirementAttestation)
		if err != nil || len(b) > 4096 || json.Unmarshal(b, r.Live) != nil || !r.Live.Valid(time.Now()) ||
			r.Live.Domain != r.Domain || r.Live.RetiredAt != r.RetiredAt || r.State != "retired" {
			return SourceRetirementReceipt{}, ErrActivationConflict
		}
	}
	if r.Node != key.Node || r.Site != key.Site || r.Request != key.Request || !r.SourceRetirementSpec.Valid(key) || !r.Matches(sealed) ||
		r.Archive != sealed.Archive || r.Entrance != ingress || !certPattern.MatchString(r.Entrance) {
		return SourceRetirementReceipt{}, ErrActivationConflict
	}
	switch r.State {
	case "reconcile":
		if r.RetiredAt == "" {
			return r, nil
		}
	case "retired":
		if at, err := time.Parse(time.RFC3339Nano, r.RetiredAt); err == nil && !at.IsZero() {
			return r, nil
		}
	}
	return SourceRetirementReceipt{}, ErrActivationConflict
}

type SiteSourceRetirementBackend interface {
	SourceRetirement(context.Context, ActivationKey, string, *SourceRetirementSpec, LifecycleAuthorization) (SourceRetirementReceipt, error)
}

type SiteSourceDomainRetirementBackend interface {
	SourceDomainRetirement(context.Context, ActivationKey, string, *TargetDomainRuntimeAttestation, LifecycleAuthorization) (SourceRetirementReceipt, error)
}

func sourceDomainRetirementAllowed(cfg Config, client access) bool {
	_, supported := cfg.SiteSourceRetirement.(SiteSourceDomainRetirementBackend)
	return supported && sourceHandoffDomainSealAllowed(cfg, client) && slices.Contains(client.Scopes, SiteSourceRetirementScope) &&
		slices.Contains(client.Scopes, SiteSourceDomainRetirementScope)
}

func serveSiteSourceRetirement(cfg Config, backend SiteSourceRetirementBackend, node string, w http.ResponseWriter, r *http.Request, site, request string, group bool) {
	if r.Method != http.MethodGet && r.Method != http.MethodPut {
		methodFailure(w, "GET, PUT")
		return
	}
	client, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	if !slices.Contains(client.Scopes, SiteSourceHandoffScope) || !slices.Contains(client.Scopes, SiteSourceRetirementScope) || group && !sourceDomainRetirementAllowed(cfg, client) {
		writeReleaseError(w, errRevoked)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	key := ActivationKey{Node: node, Principal: client.Principal, Site: site, Request: request}
	if r.URL.RawQuery != "" || r.Header.Get("Content-Encoding") != "" || r.Method == http.MethodGet && (r.ContentLength != 0 || len(r.TransferEncoding) != 0) {
		writeReleaseError(w, errInput)
		return
	}
	var in *SourceRetirementSpec
	var live *TargetDomainRuntimeAttestation
	if r.Method == http.MethodPut {
		body, err := receiveBytes(w, r, "application/json", 4096)
		if err != nil {
			writeReleaseError(w, errInput)
			return
		}
		if group {
			live = new(TargetDomainRuntimeAttestation)
			if decodeJSON(body, live) != nil || !live.Valid(time.Now()) || !DomainSourceRetirementSpec(live.TargetDomainRuntimeEvidence).Valid(key) {
				writeReleaseError(w, errInput)
				return
			}
		} else {
			in = new(SourceRetirementSpec)
			if decodeJSON(body, in) != nil || !in.Valid(key) || in.Domain != (TargetDomainRuntimeEvidence{}) {
				writeReleaseError(w, errInput)
				return
			}
		}
	}
	select {
	case cfg.siteSourceHandoffSlots <- struct{}{}:
		defer func() { <-cfg.siteSourceHandoffSlots }()
	default:
		writeActivationError(w, ErrActivationBusy)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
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
	if err != nil {
		writeActivationError(w, err)
		return
	}
	if registered == nil || !registered.TLS || len(registered.Domains) != 1 || !validPreflightDomain(registered.Domains[0]) {
		writeActivationError(w, ErrActivationConflict)
		return
	}
	var aliases SiteAliasPlan
	if group {
		aliases, err = cfg.SiteLifecycle.(sourceHandoffDomainBackend).SourceHandoffAliasPlan(ctx, key, resource)
		if err != nil {
			writeActivationError(w, err)
			return
		}
	}
	owner := ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site}
	cert := r.TLS.PeerCertificates[0]
	digest := sha256.Sum256(cert.Raw)
	grant := ProvisionGrant{Fingerprint: hex.EncodeToString(digest[:]), Expires: cert.NotAfter.Unix()}
	authorize := func(spec SiteLifecycleSpec) bool {
		if ctx.Err() != nil {
			return false
		}
		latest, err := machineAccess(cfg, node, r)
		if err != nil || !managedAdmissionEqual(latest, client) || !slices.Contains(latest.Scopes, SiteSourceHandoffScope) ||
			!slices.Contains(latest.Scopes, SiteSourceRetirementScope) {
			return false
		}
		if group && (!sourceDomainRetirementAllowed(cfg, latest) ||
			spec.HandoffDomains != "" && !sourceDomainSealAliasGrant(latest, site, registered.Domains[0], spec.HandoffDomains, aliases)) {
			return false
		}
		bound, err := resolveManagedSite(ctx, cfg, node, latest, site)
		return err == nil && bound == resource &&
			authorizeManagedBinding(cfg.Allowlist, owner, resource, registered.Domains[0], grant, SiteSourceRetirementScope) &&
			(spec.SourceMySQL == (MySQLHandoffSourceBinding{}) ||
				cfg.EnableSiteMySQLSourceHandoff && AuthorizeMySQLSourceHandoff(cfg.Allowlist, owner, resource, registered.Domains[0], grant, spec))
	}
	if !authorize(SiteLifecycleSpec{}) {
		writeReleaseError(w, errRevoked)
		return
	}
	if r.Method == http.MethodPut && cfg.AuditRelease != nil {
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		cfg.AuditRelease("source-retirement-request", site, request, client.Principal, ip)
	}
	var out SourceRetirementReceipt
	if group {
		out, err = backend.(SiteSourceDomainRetirementBackend).SourceDomainRetirement(ctx, key, resource, live, authorize)
	} else {
		out, err = backend.SourceRetirement(ctx, key, resource, in, authorize)
	}
	if !authorize(SiteLifecycleSpec{}) {
		writeReleaseError(w, errRevoked)
		return
	}
	if err != nil {
		writeActivationError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodPut {
		// Always obtain a separate fresh GET proof before adopting placement.
		out.State, out.RetiredAt, out.Live = "recorded", "", nil
		w.WriteHeader(http.StatusAccepted)
	}
	_ = json.NewEncoder(w).Encode(out)
}
