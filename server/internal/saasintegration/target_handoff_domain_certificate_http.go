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

const TargetHandoffDomainCertificateScope = "site.handoff.target.domains_certify"
const TargetHandoffDomainCertificateOperation = "site.saas-target-handoff-domain-certificate-stage"

var targetHandoffDomainCertificatePath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/target-handoffs/([a-f0-9]{32})/domain-certificates/([a-z0-9.-]{1,253})(/continue)?$")

type TargetHandoffDomainCertificateSpec struct {
	TargetHandoffDomainAdmission
	ResourceVersion int `json:"resource_version"`
}

type TargetHandoffDomainCertificateReceipt struct {
	Node      string `json:"node_id"`
	Site      string `json:"site_id"`
	Request   string `json:"request_id"`
	Domain    string `json:"domain"`
	Task      string `json:"task_id"`
	Version   int    `json:"resource_version"`
	Admission string `json:"admission_sha256"`
	State     string `json:"state"`
	Leaf      string `json:"certificate_sha256,omitempty"`
	Expires   string `json:"certificate_not_after,omitempty"`
}

func (s TargetHandoffDomainCertificateSpec) Valid(key ActivationKey, domain string) bool {
	return s.ResourceVersion > 1 && s.ResourceVersion <= 2_147_483_647 && s.TargetHandoffDomainAdmission.Valid(key) &&
		slices.Contains(s.Domains.Names(), domain)
}

func (r TargetHandoffDomainCertificateReceipt) Valid(key ActivationKey, domain string) bool {
	if r.Node != key.Node || r.Site != key.Site || r.Request != key.Request || !idPattern.MatchString(r.Task) ||
		r.Domain != domain || !validPreflightDomain(domain) || r.Version < 2 || !certPattern.MatchString(r.Admission) {
		return false
	}
	switch r.State {
	case "queued", "running", "failed", "interrupted", "cancelled":
		return r.Leaf == "" && r.Expires == ""
	case "certificate_staged":
		_, err := time.Parse(time.RFC3339, r.Expires)
		return certPattern.MatchString(r.Leaf) && err == nil
	default:
		return false
	}
}

type TargetHandoffDomainCertificateBackend interface {
	ReadHandoffDomainCertificate(context.Context, ActivationKey, string, DomainPreparationAuthorization) (TargetHandoffDomainCertificateReceipt, error)
	QueueHandoffDomainCertificate(context.Context, ActivationKey, string, TargetHandoffDomainCertificateSpec, ProvisionGrant, string, bool, DomainPreparationAuthorization) (TargetHandoffDomainCertificateReceipt, error)
}

func targetHandoffDomainCertificateAllowed(cfg Config, client access) bool {
	return cfg.HandoffDomainCertificate != nil && targetHandoffDomainPreparationAllowed(cfg, client) &&
		slices.Contains(client.Scopes, TargetHandoffDomainCertificateScope)
}

func AuthorizeTargetDomainCertificate(path string, key ActivationKey, in TargetHandoffDomainAdmission, grant ProvisionGrant) bool {
	spec, ok := in.PreparationSpec(key)
	if !ok || grant.Expires <= time.Now().Unix() {
		return false
	}
	p, err := readAllowlist(path)
	if err != nil || p.NodeID != key.Node {
		return false
	}
	client := p.Clients[grant.Fingerprint]
	return client.Principal == key.Principal && slices.Contains(client.Scopes, TargetHandoffDomainCertificateScope) &&
		domainPreparationAllowed(p, client, key.Site, in.TargetHandoffDomainInput, spec)
}

func serveTargetHandoffDomainCertificate(cfg Config, node string, w http.ResponseWriter, r *http.Request, site, request, domain, step string) {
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
	if !targetHandoffDomainCertificateAllowed(cfg, initial) {
		writeReleaseError(w, errRevoked)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	if !validPreflightDomain(domain) || r.URL.RawQuery != "" || r.Header.Get("Content-Encoding") != "" ||
		r.Method == http.MethodGet && (r.ContentLength != 0 || len(r.TransferEncoding) != 0) {
		writeReleaseError(w, errInput)
		return
	}
	key := ActivationKey{Node: node, Principal: initial.Principal, Site: site, Request: request}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	authorize := func(in TargetHandoffDomainInput, spec ProvisionSpec) bool {
		client, policy, err := machineAccessWithPolicy(cfg, node, r)
		return ctx.Err() == nil && err == nil && managedAdmissionEqual(initial, client) &&
			targetHandoffDomainCertificateAllowed(cfg, client) && domainPreparationAllowed(policy, client, site, in, spec) &&
			(spec.MessageStorage != "mysql" || cfg.EnableMySQLMessages) && (spec.MySQL == "" || cfg.EnableSiteMySQLTargetHandoff)
	}
	var out TargetHandoffDomainCertificateReceipt
	var in TargetHandoffDomainCertificateSpec
	code := http.StatusOK
	if r.Method == http.MethodGet {
		out, err = cfg.HandoffDomainCertificate.ReadHandoffDomainCertificate(ctx, key, domain, authorize)
	} else {
		var body []byte
		body, err = receiveBytes(w, r, "application/json", 16<<10)
		if err != nil || decodeJSON(body, &in) != nil || !in.Valid(key, domain) {
			writeReleaseError(w, errInput)
			return
		}
		peer := r.TLS.PeerCertificates[0]
		fp := sha256.Sum256(peer.Raw)
		grant := ProvisionGrant{Fingerprint: hex.EncodeToString(fp[:]), Expires: peer.NotAfter.Unix()}
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		code = http.StatusAccepted
		out, err = cfg.HandoffDomainCertificate.QueueHandoffDomainCertificate(ctx, key, domain, in, grant, ip, step != "", authorize)
	}
	if err != nil {
		writeActivationError(w, targetDomainActivationError(err))
		return
	}
	want, _ := in.Digest(key)
	if !out.Valid(key, domain) || r.Method != http.MethodGet && (out.Admission != want || out.Version != in.ResourceVersion) {
		writeActivationError(w, ErrActivationConflict)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(out)
}

func targetDomainActivationError(err error) error {
	switch {
	case errors.Is(err, ErrProvisionMissing):
		return ErrActivationMissing
	case errors.Is(err, ErrProvisionDenied):
		return ErrActivationDenied
	case errors.Is(err, ErrProvisionConflict) || errors.Is(err, ErrDomainTaken):
		return ErrActivationConflict
	default:
		return err
	}
}
