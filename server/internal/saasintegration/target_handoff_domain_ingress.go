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

const TargetHandoffDomainIngressScope = "site.handoff.target.domains_install"
const TargetHandoffDomainIngressOperation = "site.saas-target-handoff-domain-ingress-install"
const TargetHandoffDomainIngressObserve = "site.saas-target-handoff-domain-ingress-observe"

var targetHandoffDomainIngressPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/target-handoffs/([a-f0-9]{32})/domain-ingress(/continue|/verify)?$")

type TargetHandoffDomainIngressSpec struct {
	TargetHandoffDomainCertificateSpec
	CertificateSet string `json:"certificate_set_sha256"`
}

type TargetHandoffDomainIngressReceipt struct {
	Node           string `json:"node_id"`
	Site           string `json:"site_id"`
	Request        string `json:"request_id"`
	Task           string `json:"task_id"`
	Version        int    `json:"resource_version"`
	Admission      string `json:"admission_sha256"`
	CertificateSet string `json:"certificate_set_sha256"`
	State          string `json:"state"`
	Ingress        string `json:"ingress_sha256,omitempty"`
	Verified       bool   `json:"verified,omitempty"`
}

func (s TargetHandoffDomainIngressSpec) Valid(key ActivationKey) bool {
	return s.TargetHandoffDomainCertificateSpec.Valid(key, s.Domains.Primary) && certPattern.MatchString(s.CertificateSet)
}

func (r TargetHandoffDomainIngressReceipt) Valid(key ActivationKey) bool {
	if r.Node != key.Node || r.Site != key.Site || r.Request != key.Request || !idPattern.MatchString(r.Task) || r.Version < 2 ||
		!certPattern.MatchString(r.Admission) || !certPattern.MatchString(r.CertificateSet) {
		return false
	}
	switch r.State {
	case "queued", "running", "failed", "interrupted", "cancelled":
		return r.Ingress == "" && !r.Verified
	case "ingress_stopped":
		return certPattern.MatchString(r.Ingress)
	default:
		return false
	}
}

type TargetHandoffDomainIngressBackend interface {
	ReadHandoffDomainIngress(context.Context, ActivationKey, DomainPreparationAuthorization) (TargetHandoffDomainIngressReceipt, error)
	QueueHandoffDomainIngress(context.Context, ActivationKey, TargetHandoffDomainIngressSpec, ProvisionGrant, string, bool, DomainPreparationAuthorization) (TargetHandoffDomainIngressReceipt, error)
	VerifyHandoffDomainIngress(context.Context, ActivationKey, TargetHandoffDomainIngressSpec, DomainPreparationAuthorization) (TargetHandoffDomainIngressReceipt, error)
}

func targetHandoffDomainIngressAllowed(cfg Config, client access) bool {
	_, supported := cfg.HandoffDomainCertificate.(TargetHandoffDomainIngressBackend)
	return supported && targetHandoffDomainCertificateAllowed(cfg, client) && slices.Contains(client.Scopes, TargetHandoffDomainIngressScope)
}

func AuthorizeTargetDomainIngress(path string, key ActivationKey, in TargetHandoffDomainAdmission, grant ProvisionGrant) bool {
	spec, ok := in.PreparationSpec(key)
	if !ok || grant.Expires <= time.Now().Unix() {
		return false
	}
	p, err := readAllowlist(path)
	if err != nil || p.NodeID != key.Node {
		return false
	}
	client := p.Clients[grant.Fingerprint]
	return client.Principal == key.Principal && slices.Contains(client.Scopes, TargetHandoffDomainIngressScope) &&
		slices.Contains(client.Scopes, TargetHandoffDomainCertificateScope) && domainPreparationAllowed(p, client, key.Site, in.TargetHandoffDomainInput, spec)
}

func serveTargetHandoffDomainIngress(cfg Config, node string, w http.ResponseWriter, r *http.Request, site, request, step string) {
	if step == "" && r.Method != http.MethodGet && r.Method != http.MethodPut {
		methodFailure(w, "GET, PUT")
		return
	}
	if step != "" && r.Method != http.MethodPost {
		methodFailure(w, "POST")
		return
	}
	initial, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	if !targetHandoffDomainIngressAllowed(cfg, initial) {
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
	key := ActivationKey{Node: node, Principal: initial.Principal, Site: site, Request: request}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	authorize := func(in TargetHandoffDomainInput, spec ProvisionSpec) bool {
		client, policy, err := machineAccessWithPolicy(cfg, node, r)
		return ctx.Err() == nil && err == nil && managedAdmissionEqual(initial, client) &&
			targetHandoffDomainIngressAllowed(cfg, client) && domainPreparationAllowed(policy, client, site, in, spec) &&
			(spec.MessageStorage != "mysql" || cfg.EnableMySQLMessages) && (spec.MySQL == "" || cfg.EnableSiteMySQLTargetHandoff)
	}
	backend := cfg.HandoffDomainCertificate.(TargetHandoffDomainIngressBackend)
	var out TargetHandoffDomainIngressReceipt
	var in TargetHandoffDomainIngressSpec
	code := http.StatusOK
	if r.Method == http.MethodGet {
		out, err = backend.ReadHandoffDomainIngress(ctx, key, authorize)
	} else {
		body, err := receiveBytes(w, r, "application/json", 16<<10)
		if err != nil || decodeJSON(body, &in) != nil || !in.Valid(key) {
			writeReleaseError(w, errInput)
			return
		}
	}
	switch {
	case r.Method == http.MethodGet:
	case step == "/verify":
		out, err = backend.VerifyHandoffDomainIngress(ctx, key, in, authorize)
	default:
		peer := r.TLS.PeerCertificates[0]
		fp := sha256.Sum256(peer.Raw)
		grant := ProvisionGrant{Fingerprint: hex.EncodeToString(fp[:]), Expires: peer.NotAfter.Unix()}
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		code = http.StatusAccepted
		out, err = backend.QueueHandoffDomainIngress(ctx, key, in, grant, ip, step == "/continue", authorize)
	}
	if err != nil {
		writeActivationError(w, targetDomainActivationError(err))
		return
	}
	want, _ := in.Digest(key)
	if !out.Valid(key) || out.Verified != (step == "/verify") ||
		r.Method != http.MethodGet && (out.Admission != want || out.Version != in.ResourceVersion || out.CertificateSet != in.CertificateSet) {
		writeActivationError(w, ErrActivationConflict)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(out)
}
