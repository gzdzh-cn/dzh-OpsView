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

const TargetHandoffDomainRuntimeScope = "site.handoff.target.domains_restore"

var targetDomainRuntimePath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/target-handoffs/([a-f0-9]{32})/domain-runtime(/continue|/verify)?$")

type TargetDomainRuntimeSpec struct {
	Version  int    `json:"resource_version"`
	Payload  string `json:"payload_receipt_id"`
	Manifest string `json:"manifest_sha256"`
}

func (in TargetDomainRuntimeSpec) Valid() bool {
	return in.Version > 1 && idPattern.MatchString(in.Payload) && certPattern.MatchString(in.Manifest)
}

func (b TargetDomainReleaseBinding) RuntimeSpec() TargetDomainRuntimeSpec {
	return TargetDomainRuntimeSpec{b.Target.Version, b.Receipt, b.Target.Claim().Manifest}
}

type TargetDomainRuntimeProof struct {
	ConfigHash    string `json:"primary_ingress_sha256"`
	Ingress       string `json:"ingress_sha256"`
	Domains       string `json:"domains_sha256"`
	Certificates  string `json:"certificate_set_sha256"`
	Revision      string `json:"active_revision"`
	PolicyVersion int    `json:"access_policy_version"`
	MySQLContent  string `json:"mysql_content_sha256,omitempty"`
}

func (p TargetDomainRuntimeProof) Valid(key ActivationKey) bool {
	return certPattern.MatchString(p.ConfigHash) && certPattern.MatchString(p.Ingress) &&
		certPattern.MatchString(p.Domains) && certPattern.MatchString(p.Certificates) &&
		p.Revision == key.Request && p.PolicyVersion > 0 && (p.MySQLContent == "" || certPattern.MatchString(p.MySQLContent))
}

type TargetDomainRuntimeReceipt struct {
	TargetDomainRuntimeSpec
	Node     string                          `json:"node_id"`
	Site     string                          `json:"site_id"`
	Request  string                          `json:"request_id"`
	Task     string                          `json:"task_id"`
	State    string                          `json:"state"`
	Proof    *TargetDomainRuntimeProof       `json:"proof,omitempty"`
	Verified bool                            `json:"verified,omitempty"`
	Live     *TargetDomainRuntimeAttestation `json:"live_attestation,omitempty"`
}

func (r TargetDomainRuntimeReceipt) Valid(key ActivationKey) bool {
	if !key.Valid() || r.Node != key.Node || r.Site != key.Site || r.Request != key.Request ||
		!idPattern.MatchString(r.Task) || !r.TargetDomainRuntimeSpec.Valid() {
		return false
	}
	switch r.State {
	case "queued", "running", "failed", "interrupted", "cancelled":
		return !r.Verified && r.Proof == nil && r.Live == nil
	case "installed_disabled":
		if r.Proof == nil || !r.Proof.Valid(key) || r.Verified != (r.Live != nil) {
			return false
		}
		if r.Live == nil {
			return true
		}
		return r.Live.Valid(time.Now()) && r.Live.Source.TargetNode == r.Node && r.Live.Source.Site == r.Site &&
			r.Live.Source.TargetRequest == r.Request && r.Live.Task == r.Task &&
			r.Live.Spec == r.TargetDomainRuntimeSpec && r.Live.Proof == *r.Proof
	default:
		return false
	}
}

type TargetDomainRuntimeBackend interface {
	ReadTargetDomainRuntime(context.Context, ActivationKey, DomainPreparationAuthorization) (TargetDomainRuntimeReceipt, error)
	QueueTargetDomainRuntime(context.Context, ActivationKey, TargetDomainRuntimeSpec, ProvisionGrant, string, bool, DomainPreparationAuthorization) (TargetDomainRuntimeReceipt, error)
	VerifyTargetDomainRuntime(context.Context, ActivationKey, TargetDomainRuntimeSpec, DomainPreparationAuthorization) (TargetDomainRuntimeReceipt, error)
}

func targetDomainRuntimeAllowed(cfg Config, client access) bool {
	_, ok := cfg.SiteTargetHandoff.(TargetDomainRuntimeBackend)
	return ok && targetDomainReleaseAllowed(cfg, client) && slices.Contains(client.Scopes, TargetHandoffDomainRuntimeScope)
}

func AuthorizeTargetDomainRuntime(path string, key ActivationKey, in TargetHandoffDomainInput, spec ProvisionSpec, grant ProvisionGrant) bool {
	if grant.Expires <= time.Now().Unix() {
		return false
	}
	policy, err := readAllowlist(path)
	if err != nil || policy.NodeID != key.Node {
		return false
	}
	client := policy.Clients[grant.Fingerprint]
	scopes := []string{TargetHandoffDomainRuntimeScope, TargetHandoffDomainReleaseScope, TargetHandoffDomainPayloadScope,
		TargetHandoffDomainIngressScope, TargetHandoffDomainCertificateScope, "release.read", "release.write", candidateScope}
	for _, scope := range scopes {
		if !slices.Contains(client.Scopes, scope) {
			return false
		}
	}
	return client.Principal == key.Principal && domainPreparationAllowed(policy, client, key.Site, in, spec) &&
		(spec.MySQL == "" || slices.Contains(client.Scopes, MySQLHandoffPrepareScope))
}

func serveTargetDomainRuntime(cfg Config, node string, w http.ResponseWriter, r *http.Request, site, request, step string) {
	switch {
	case step == "" && r.Method != http.MethodGet && r.Method != http.MethodPut:
		methodFailure(w, "GET, PUT")
		return
	case step != "" && r.Method != http.MethodPost:
		methodFailure(w, "POST")
		return
	}
	initial, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	if !targetDomainRuntimeAllowed(cfg, initial) {
		writeReleaseError(w, errRevoked)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	if r.URL.RawQuery != "" || r.Header.Get("Content-Encoding") != "" ||
		r.Method == http.MethodGet && (r.ContentLength != 0 || len(r.TransferEncoding) != 0) {
		writeReleaseError(w, errInput)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	key := ActivationKey{Node: node, Principal: initial.Principal, Site: site, Request: request}
	auth := func(in TargetHandoffDomainInput, spec ProvisionSpec) bool {
		current, policy, err := machineAccessWithPolicy(cfg, node, r)
		return ctx.Err() == nil && err == nil && managedAdmissionEqual(initial, current) &&
			targetDomainRuntimeAllowed(cfg, current) && domainPreparationAllowed(policy, current, site, in, spec) &&
			(spec.MySQL == "" || cfg.EnableSiteMySQLTargetHandoff && slices.Contains(current.Scopes, MySQLHandoffPrepareScope)) &&
			(spec.MessageStorage != "mysql" || cfg.EnableMySQLMessages)
	}
	backend := cfg.SiteTargetHandoff.(TargetDomainRuntimeBackend)
	var out TargetDomainRuntimeReceipt
	var in TargetDomainRuntimeSpec
	code := http.StatusOK
	if r.Method == http.MethodGet {
		out, err = backend.ReadTargetDomainRuntime(ctx, key, auth)
	} else {
		raw, readErr := receiveBytes(w, r, "application/json", 1024)
		if readErr != nil || decodeJSON(raw, &in) != nil || !in.Valid() {
			writeReleaseError(w, errInput)
			return
		}
		if step == "/verify" {
			out, err = backend.VerifyTargetDomainRuntime(ctx, key, in, auth)
		} else {
			peer := r.TLS.PeerCertificates[0]
			fp := sha256.Sum256(peer.Raw)
			grant := ProvisionGrant{Fingerprint: hex.EncodeToString(fp[:]), Expires: peer.NotAfter.Unix()}
			ip, _, _ := net.SplitHostPort(r.RemoteAddr)
			out, err = backend.QueueTargetDomainRuntime(ctx, key, in, grant, ip, step == "/continue", auth)
			code = http.StatusAccepted
		}
	}
	if err != nil {
		writeActivationError(w, targetDomainActivationError(err))
		return
	}
	if !out.Valid(key) || out.Verified != (step == "/verify") ||
		r.Method != http.MethodGet && out.TargetDomainRuntimeSpec != in {
		writeActivationError(w, ErrActivationConflict)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(out)
}
