package saasintegration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasruntime"
)

const SiteRecycleScope = "site.recycle"
const SiteRestoreScope = "site.restore"
const SiteSourceHandoffScope = "site.handoff.source"
const SiteSourceHandoffDomainsScope = "site.handoff.source.domains_seal"

var siteSourceHandoffPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/source-handoffs/([a-f0-9]{32})(/(preflight|continue|cancel|download))?$")

var siteLifecyclePath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/(recycle|restore)-requests/([a-f0-9]{32})(/(preflight|continue|cancel))?$")

type SiteLifecycleSpec struct {
	SiteRecycleBaseline
	Recycle        string                    `json:"recycle_request_id,omitempty"`
	Archive        string                    `json:"archive_sha256,omitempty"`
	TargetNode     string                    `json:"target_node_id,omitempty"`
	TargetRequest  string                    `json:"target_request_id,omitempty"`
	HandoffDomains string                    `json:"source_domains_sha256,omitempty"`
	SourceMySQL    MySQLHandoffSourceBinding `json:"mysql_source,omitzero"`
}

// MySQLHandoffSourceBinding contains registered resource identifiers, never
// connection details. A zero binding retains the original SQLite protocol.
type MySQLHandoffSourceBinding struct {
	Database       string `json:"source_database_id"`
	Instance       string `json:"source_mysql_instance_id"`
	Version        int    `json:"source_database_version"`
	TargetInstance string `json:"target_mysql_instance_id"`
	Messages       bool   `json:"mysql_messages"`
}

func (b MySQLHandoffSourceBinding) Valid() bool {
	return idPattern.MatchString(b.Database) && idPattern.MatchString(b.Instance) &&
		idPattern.MatchString(b.TargetInstance) && b.Version > 0 && b.Version < 2000000000
}

func (b MySQLHandoffSourceBinding) Matches(d MySQLHandoffDatabase) bool {
	return b.Valid() && b.Database == d.Resource && b.Instance == d.Instance && b.Version == d.Version &&
		b.TargetInstance == d.TargetServer && b.Messages == d.Messages
}

func (b MySQLHandoffSourceBinding) PutParams(p model.Config) {
	if b == (MySQLHandoffSourceBinding{}) {
		return
	}
	p["saasSourceDatabase"] = b.Database
	p["saasSourceMySQLInstance"] = b.Instance
	p["saasSourceDatabaseVersion"] = b.Version
	p["saasTargetMySQLInstance"] = b.TargetInstance
	p["saasSourceMySQLMessages"] = b.Messages
}

func SourceMySQLBinding(p model.Config) MySQLHandoffSourceBinding {
	return MySQLHandoffSourceBinding{
		Database: p.String("saasSourceDatabase"), Instance: p.String("saasSourceMySQLInstance"),
		Version: p.Int("saasSourceDatabaseVersion"), TargetInstance: p.String("saasTargetMySQLInstance"),
		Messages: p.Bool("saasSourceMySQLMessages"),
	}
}

func (s SiteLifecycleSpec) Valid(key ActivationKey, scope string) bool {
	if !key.Valid() || !s.SiteRecycleBaseline.Valid() || key.Request == s.Stopped.Installed {
		return false
	}
	original := idPattern.MatchString(s.Recycle) && s.Recycle != key.Request && s.Recycle != s.Stopped.Installed && certPattern.MatchString(s.Archive)
	switch scope {
	case SiteRecycleScope:
		return s.HandoffDomains == "" && s.Recycle == "" && s.Archive == "" && s.TargetNode == "" && s.TargetRequest == "" && s.SourceMySQL == (MySQLHandoffSourceBinding{})
	case SiteRestoreScope:
		return s.HandoffDomains == "" && original && s.TargetNode == "" && s.TargetRequest == "" && s.SourceMySQL == (MySQLHandoffSourceBinding{})
	case SiteSourceHandoffScope:
		return (s.HandoffDomains == "" || certPattern.MatchString(s.HandoffDomains)) && original && (s.SourceMySQL == (MySQLHandoffSourceBinding{}) || s.SourceMySQL.Valid()) && idPattern.MatchString(s.TargetNode) && s.TargetNode != key.Node &&
			idPattern.MatchString(s.TargetRequest) && s.TargetRequest != key.Request && s.TargetRequest != s.Recycle && s.TargetRequest != s.Stopped.Installed
	}
	return false
}

type SiteLifecycleConfirmation struct {
	Node         string `json:"node_id"`
	Site         string `json:"site_id"`
	Request      string `json:"request_id"`
	Confirmation string `json:"confirmation"`
	Expires      string `json:"expires_at"`
	Database     string `json:"database"`
}

type SiteLifecycleReceipt struct {
	Node    string `json:"node_id"`
	Site    string `json:"site_id"`
	Request string `json:"request_id"`
	Task    string `json:"task_id"`
	State   string `json:"state"`
	SiteLifecycleSpec
	SQLite           *saasruntime.PortableSQLiteState `json:"sqlite,omitempty"`
	MySQLAttestation *MySQLHandoffAttestation         `json:"mysql_attestation,omitempty"`
	Attestation      *HandoffAttestation              `json:"attestation,omitempty"`
	SealedAt         string                           `json:"sealed_at,omitempty"`
	Backup           *DatabaseArtifact                `json:"backup,omitempty"`
	DomainsSHA       string                           `json:"domains_sha256,omitempty"`
	CanContinue      bool                             `json:"can_continue"`
	CanCancel        bool                             `json:"can_cancel"`
}

type LifecycleAuthorization func(SiteLifecycleSpec) bool

type SiteLifecycleBackend interface {
	PreflightLifecycle(context.Context, ActivationKey, string, string, SiteLifecycleSpec, LifecycleAuthorization) (SiteLifecycleConfirmation, error)
	SubmitLifecycle(context.Context, ActivationKey, string, string, SiteLifecycleSpec, string, ProvisionGrant, string, LifecycleAuthorization) (SiteLifecycleReceipt, error)
	ContinueLifecycle(context.Context, ActivationKey, string, string, ProvisionGrant, string, LifecycleAuthorization) (SiteLifecycleReceipt, error)
	CancelLifecycle(context.Context, ActivationKey, string, string, string, LifecycleAuthorization) (SiteLifecycleReceipt, error)
	ObserveLifecycle(context.Context, ActivationKey, string, string, LifecycleAuthorization) (SiteLifecycleReceipt, error)
}

// SiteSourceHandoffBackend streams only a persisted, actively verified source
// receipt. This does not authorize restoring, activating or retiring a site.
type SiteSourceHandoffBackend interface {
	FetchSourceHandoff(context.Context, ActivationKey, string, LifecycleAuthorization, func(SourceHandoffStreamInfo) io.Writer) error
}

// SourceHandoffStreamInfo carries both bounded descriptors for a v2 stream.
type SourceHandoffStreamInfo struct {
	Spec    SiteLifecycleSpec
	Payload saasruntime.PortableSQLiteState
	MySQL   *MySQLHandoffAttestation
}

func (s SourceHandoffStreamInfo) Bytes() int64 {
	if s.Payload.Bytes <= 0 || s.Payload.Bytes > saasruntime.MaxPortableSQLiteStateBytes {
		return 0
	}
	if s.MySQL == nil {
		return s.Payload.Bytes
	}
	if !s.MySQL.MySQLHandoffClaim.Valid() || !s.MySQL.HasCanonicalSignature() || s.MySQL.Payload != s.Payload {
		return 0
	}
	return s.Payload.Bytes + s.MySQL.Database.DumpBytes
}

// EqualSourceHandoffSeal compares the original persisted proofs before and
// after executor readback. A proof may never change format on the same task.
func EqualSourceHandoffSeal(a, b SiteLifecycleReceipt) bool {
	if a.State != "recorded" || b.State != "recorded" || a.Task != b.Task ||
		a.SiteLifecycleSpec != b.SiteLifecycleSpec || a.SealedAt == "" || a.SealedAt != b.SealedAt {
		return false
	}
	if a.SourceMySQL.Valid() {
		return a.SQLite == nil && b.SQLite == nil && a.MySQLAttestation != nil &&
			b.MySQLAttestation != nil && *a.MySQLAttestation == *b.MySQLAttestation
	}
	return a.SourceMySQL == (MySQLHandoffSourceBinding{}) && a.MySQLAttestation == nil &&
		b.MySQLAttestation == nil && a.SQLite != nil && b.SQLite != nil && *a.SQLite == *b.SQLite
}

type SaaSSourceHandoffDownload struct {
	Node          string                          `json:"node_id"`
	Principal     string                          `json:"principal"`
	Site          string                          `json:"site_id"`
	Resource      string                          `json:"resource_id"`
	Request       string                          `json:"request_id"`
	Target        string                          `json:"target_node_id"`
	TargetRequest string                          `json:"target_request_id"`
	Payload       saasruntime.PortableSQLiteState `json:"payload"`
	DomainsSHA    string                          `json:"source_domains_sha256,omitempty"`
	MySQL         *MySQLHandoffAttestation        `json:"mysql_attestation,omitempty"`
}

func (q SaaSSourceHandoffDownload) Valid() bool {
	for _, s := range []string{q.Node, q.Principal, q.Site, q.Resource, q.Request, q.Target, q.TargetRequest} {
		if !idPattern.MatchString(s) {
			return false
		}
	}
	if q.DomainsSHA != "" && !certPattern.MatchString(q.DomainsSHA) || q.Target == q.Node || q.TargetRequest == q.Request || q.Payload.Site != q.Site || q.Payload.Format != 1 ||
		q.Payload.Bytes <= 0 || q.Payload.Bytes > saasruntime.MaxPortableSQLiteStateBytes || !certPattern.MatchString(q.Payload.SHA256) {
		return false
	}
	a := q.MySQL
	return a == nil || a.MySQLHandoffClaim.Valid() && a.HasCanonicalSignature() && a.DomainsSHA == q.DomainsSHA && a.Payload == q.Payload &&
		a.SourceNode == q.Node && a.Site == q.Site && a.SourceRequest == q.Request && a.TargetNode == q.Target && a.TargetRequest == q.TargetRequest
}

// ValidateSourceHandoffResult binds executor evidence to the original recycle,
// its exact 410 configuration and the requested destination.
func ValidateSourceHandoffResult(key ActivationKey, spec SiteLifecycleSpec, ingress string, result model.Config) (saasruntime.PortableSQLiteState, error) {
	size := int64(result.Int("sqlite_bytes"))
	if direct, ok := result["sqlite_bytes"].(int64); ok {
		size = direct
	}
	state := saasruntime.PortableSQLiteState{Format: result.Int("sqlite_format"), Site: result.String("site_id"), Bytes: size, SHA256: result.String("sqlite_sha256")}
	sealed, tsErr := time.Parse(time.RFC3339Nano, result.String("sealed_at"))
	if spec.SourceMySQL != (MySQLHandoffSourceBinding{}) || !spec.Valid(key, SiteSourceHandoffScope) || !certPattern.MatchString(ingress) || tsErr != nil || sealed.IsZero() ||
		result.String("domains_sha256") != spec.HandoffDomains || result.String("state") != "sealed" || result.String("node_id") != key.Node || state.Site != key.Site || result.String("request_id") != key.Request ||
		result.String("target_node_id") != spec.TargetNode || result.String("target_request_id") != spec.TargetRequest ||
		result.String("recycle_request_id") != spec.Recycle || result.String("archive_sha256") != spec.Archive || result.String("entrance_sha256") != ingress ||
		result.Int("resource_version") != spec.Stopped.ResourceVersion || result.String("installed_revision") != spec.Stopped.Installed ||
		result.String("manifest_sha256") != spec.Manifest ||
		state.Format != 1 || state.Bytes <= 0 || state.Bytes > saasruntime.MaxPortableSQLiteStateBytes || !certPattern.MatchString(state.SHA256) {
		return saasruntime.PortableSQLiteState{}, ErrActivationConflict
	}
	return state, nil
}

// ValidateMySQLSourceHandoffResult accepts only the separate signed v2 proof.
func ValidateMySQLSourceHandoffResult(key ActivationKey, spec SiteLifecycleSpec, ingress string, a MySQLHandoffAttestation) bool {
	return a.DomainsSHA == spec.HandoffDomains && spec.Valid(key, SiteSourceHandoffScope) && spec.SourceMySQL.Matches(a.Database) &&
		a.MySQLHandoffClaim.Valid() && a.HasCanonicalSignature() &&
		a.SourceNode == key.Node && a.Site == key.Site && a.SourceRequest == key.Request &&
		a.TargetNode == spec.TargetNode && a.TargetRequest == spec.TargetRequest &&
		a.Recycle == spec.Recycle && a.Archive == spec.Archive && a.Entrance == ingress &&
		a.SourceVersion == spec.Stopped.ResourceVersion && a.Release == spec.Stopped.Installed && a.Manifest == spec.Manifest
}

// SourceAttestation reconstructs the signed claim from the already verified
// result. Only the receiver, whose operator pinned the source key, can
// authenticate it; a status response alone cannot supply that trust.
func SourceAttestation(key ActivationKey, spec SiteLifecycleSpec, ingress string, state saasruntime.PortableSQLiteState, result model.Config) (HandoffAttestation, error) {
	a := HandoffAttestation{HandoffClaim: HandoffClaim{
		SourceNode: key.Node, Site: key.Site, SourceRequest: key.Request, TargetNode: spec.TargetNode, TargetRequest: spec.TargetRequest,
		Recycle: spec.Recycle, Archive: spec.Archive, Entrance: ingress, SourceVersion: spec.Stopped.ResourceVersion,
		Release: spec.Stopped.Installed, Manifest: spec.Manifest, Payload: state, SealedAt: result.String("sealed_at"), DomainsSHA: spec.HandoffDomains,
	}, Signature: result.String("signature")}
	if !a.Valid() || !a.HasCanonicalSignature() {
		return HandoffAttestation{}, ErrActivationConflict
	}
	return a, nil
}

func AuthorizeSiteLifecycle(path string, key ProvisionKey, resource, domain string, grant ProvisionGrant, scope string) bool {
	if scope != SiteRecycleScope && scope != SiteRestoreScope && scope != SiteSourceHandoffScope {
		return false
	}
	return authorizeManagedBinding(path, key, resource, domain, grant, scope)
}

const SiteMySQLSourceHandoffScope = "site.handoff.source.mysql"

type MySQLHandoffSourceGrant struct {
	SourceInstance string `json:"source_mysql_instance_id"`
	TargetNode     string `json:"target_node_id"`
	TargetInstance string `json:"target_mysql_instance_id"`
}

func (g MySQLHandoffSourceGrant) valid(node string) bool {
	return idPattern.MatchString(g.SourceInstance) && idPattern.MatchString(g.TargetNode) && g.TargetNode != node &&
		idPattern.MatchString(g.TargetInstance)
}

func AuthorizeMySQLSourceHandoff(path string, key ProvisionKey, resource, domain string, grant ProvisionGrant, spec SiteLifecycleSpec) bool {
	if !spec.SourceMySQL.Valid() ||
		!authorizeManagedBinding(path, key, resource, domain, grant, SiteSourceHandoffScope) ||
		!authorizeManagedBinding(path, key, resource, domain, grant, SiteMySQLSourceHandoffScope) {
		return false
	}
	policy, err := readAllowlist(path)
	if err != nil || policy.NodeID != key.Node {
		return false
	}
	client := policy.Clients[grant.Fingerprint]
	pair := MySQLHandoffSourceGrant{SourceInstance: spec.SourceMySQL.Instance, TargetNode: spec.TargetNode, TargetInstance: spec.SourceMySQL.TargetInstance}
	return client.Principal == key.Principal && slices.Contains(client.Scopes, SiteMySQLSourceHandoffScope) &&
		slices.Contains(client.Scopes, SiteSourceHandoffScope) && slices.Contains(client.MySQL, pair.SourceInstance) &&
		slices.Contains(client.MySQLHandoffSources, pair)
}

func serveSiteLifecycle(cfg Config, node string, w http.ResponseWriter, r *http.Request, site, action, request, suffix string) {
	scope := SiteRecycleScope
	if action == "restore" {
		scope = SiteRestoreScope
	} else if action == "source-handoff" {
		scope = SiteSourceHandoffScope
	}
	if suffix == "" && r.Method != http.MethodGet && r.Method != http.MethodPut {
		methodFailure(w, "GET, PUT")
		return
	}
	if suffix == "download" && r.Method != http.MethodGet {
		methodFailure(w, "GET")
		return
	}
	if suffix != "" && suffix != "download" && r.Method != http.MethodPost {
		methodFailure(w, "POST")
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
		SiteLifecycleSpec
		Confirmation string `json:"confirmation,omitempty"`
	}
	if r.URL.RawQuery != "" {
		writeReleaseError(w, errInput)
		return
	}
	if suffix == "preflight" || r.Method == http.MethodPut {
		body, err := receiveBytes(w, r, "application/json", 2048)
		if err != nil || decodeJSON(body, &input) != nil || !input.Valid(key, scope) ||
			(suffix == "preflight" && input.Confirmation != "") ||
			(r.Method == http.MethodPut && !idPattern.MatchString(input.Confirmation)) {
			writeReleaseError(w, errInput)
			return
		}

	} else if r.ContentLength != 0 {
		writeReleaseError(w, errInput)
		return
	}
	slots, timeout := cfg.siteRecycleSlots, 15*time.Second
	if r.Method == http.MethodGet && suffix == "" && (scope == SiteRecycleScope || scope == SiteRestoreScope) {
		// Reconcile a recorded result by hashing its entire sealed archive.
		// Keep the budget below the caller's 32-second response-header timeout.
		timeout = 29 * time.Second
	}
	if suffix == "download" {
		slots, timeout = cfg.siteSourceHandoffSlots, 10*time.Minute
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		writeActivationError(w, ErrActivationBusy)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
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
	var aliases SiteAliasPlan
	if scope == SiteSourceHandoffScope && sourceHandoffDomainSealAllowed(cfg, client) {
		back := cfg.SiteLifecycle.(sourceHandoffDomainBackend)
		aliases, err = back.SourceHandoffAliasPlan(ctx, key, resource)
		if err != nil {
			writeActivationError(w, err)
			return
		}
	}
	peer := r.TLS.PeerCertificates[0]
	fp := sha256.Sum256(peer.Raw)
	grant := ProvisionGrant{Fingerprint: hex.EncodeToString(fp[:]), Expires: peer.NotAfter.Unix()}
	owner := ProvisionKey{Node: node, Principal: client.Principal, Site: site}
	authorize := func(spec SiteLifecycleSpec) bool {
		if ctx.Err() != nil || len(registered.Domains) != 1 ||
			!AuthorizeSiteLifecycle(cfg.Allowlist, owner, resource, registered.Domains[0], grant, scope) {
			return false
		}
		if spec.HandoffDomains != "" {
			latest, err := machineAccess(cfg, node, r)
			if err != nil || scope != SiteSourceHandoffScope || !managedAdmissionEqual(client, latest) ||
				!sourceHandoffDomainSealAllowed(cfg, latest) ||
				!sourceDomainSealAliasGrant(latest, site, registered.Domains[0], spec.HandoffDomains, aliases) {
				return false
			}
		}
		return spec.SourceMySQL == (MySQLHandoffSourceBinding{}) ||
			scope == SiteSourceHandoffScope && cfg.EnableSiteMySQLSourceHandoff &&
				AuthorizeMySQLSourceHandoff(cfg.Allowlist, owner, resource, registered.Domains[0], grant, spec)
	}
	if !authorize(input.SiteLifecycleSpec) {
		writeReleaseError(w, errRevoked)
		return
	}
	if suffix == "download" {
		serveSourceHandoffDownload(ctx, cfg.SiteSourceHandoff, w, key, resource, authorize, timeout)
		return
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	var result any
	var receipt SiteLifecycleReceipt
	switch {
	case suffix == "preflight":
		result, err = cfg.SiteLifecycle.PreflightLifecycle(ctx, key, resource, scope, input.SiteLifecycleSpec, authorize)
	case suffix == "continue":
		receipt, err = cfg.SiteLifecycle.ContinueLifecycle(ctx, key, resource, scope, grant, ip, authorize)
	case suffix == "cancel":
		receipt, err = cfg.SiteLifecycle.CancelLifecycle(ctx, key, resource, scope, ip, authorize)
	case r.Method == http.MethodGet:
		receipt, err = cfg.SiteLifecycle.ObserveLifecycle(ctx, key, resource, scope, authorize)
	default:
		receipt, err = cfg.SiteLifecycle.SubmitLifecycle(ctx, key, resource, scope, input.SiteLifecycleSpec, input.Confirmation, grant, ip, authorize)
	}
	if !authorize(input.SiteLifecycleSpec) || !authorize(receipt.SiteLifecycleSpec) {
		writeReleaseError(w, errRevoked)
		return
	}
	if suffix != "preflight" {
		result = receipt
	}
	if err != nil {
		writeActivationError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodPut || suffix == "continue" {
		w.WriteHeader(http.StatusAccepted)
	}
	_ = json.NewEncoder(w).Encode(result)
}
