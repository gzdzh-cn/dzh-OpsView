package saasintegration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/mail"
	"regexp"
	"slices"
	"strings"
	"time"
)

const preparedCertificateScope = "site.certificate.issue"
const RenewCertificateScope = "site.certificate.renew"
const ImportCertificateScope = "site.certificate.import"

var importCertificatePath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/certificate-imports/([a-f0-9]{32})(/continue|/cancel)?$")

var latestRenewalPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/certificate-renewals$")

var renewCertificatePath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/certificate-renewals/([a-f0-9]{32})(/continue|/cancel)?$")

var preparedCertificatePath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/certificates/([a-f0-9]{32})(/continue|/cancel)?$")

type CertificateSpec struct {
	Version     int    `json:"resource_version"`
	Installed   string `json:"installed_revision,omitempty"`
	PreviousSHA string `json:"expected_certificate_sha256,omitempty"`
	ChainPEM    string `json:"certificate_chain_pem,omitempty"`
	KeyPEM      string `json:"private_key_pem,omitempty"`
}

func (s CertificateSpec) Valid(renew bool) bool {
	if renew {
		return s.Version > 0 && idPattern.MatchString(s.Installed) && certPattern.MatchString(s.PreviousSHA)
	}
	return s.Version > 0 && s.Installed == "" && s.PreviousSHA == ""
}

// ImportDigest identifies the exact submitted pair without retaining private material
// in receipts or the general task payload. JSON encodes the two values unambiguously.
func (s CertificateSpec) ImportDigest() string {
	if s.ChainPEM == "" && s.KeyPEM == "" {
		return ""
	}
	raw, _ := json.Marshal([2]string{s.ChainPEM, s.KeyPEM})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (s CertificateSpec) ValidForScope(scope string) bool {
	switch scope {
	case ImportCertificateScope:
		return s.Valid(true) && len(s.ChainPEM) > 0 && len(s.ChainPEM) <= 256<<10 &&
			len(s.KeyPEM) > 0 && len(s.KeyPEM) <= 32<<10
	case RenewCertificateScope, preparedCertificateScope:
		return s.Valid(scope == RenewCertificateScope) && s.ImportDigest() == ""
	default:
		return false
	}
}

func AuthorizeImportCertificate(path string, key ActivationKey, resource, domain string, grant ProvisionGrant) bool {
	return key.Valid() && authorizeManagedBinding(path, ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site}, resource, domain, grant, ImportCertificateScope)
}

func AuthorizeRenewCertificate(path string, key ActivationKey, resource, domain string, grant ProvisionGrant) bool {
	return key.Valid() && authorizeManagedBinding(path, ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site}, resource, domain, grant, RenewCertificateScope)
}

type CertificateReceipt struct {
	Fault           *TaskFault `json:"fault,omitempty"`
	Node            string     `json:"node_id"`
	Site            string     `json:"site_id"`
	Request         string     `json:"request_id"`
	Task            string     `json:"task_id"`
	State           string     `json:"state"`
	Version         int        `json:"resource_version"`
	Expires         string     `json:"certificate_not_after,omitempty"`
	Blocker         string     `json:"blocker,omitempty"`
	Reconcile       bool       `json:"reconciliation_required"`
	CanContinue     bool       `json:"can_continue"`
	CanCancel       bool       `json:"can_cancel"`
	Claimed         bool       `json:"-"`
	BaselineVersion int        `json:"-"`
	Installed       string     `json:"installed_revision,omitempty"`
	PreviousSHA     string     `json:"-"`
	ImportDigest    string     `json:"-"`
	LeafSHA         string     `json:"certificate_sha256,omitempty"`
}

type RenewCertificateBackend interface {
	PreparedCertificateBackend
	Latest(context.Context, ProvisionKey, string) (CertificateReceipt, error)
}

type PreparedCertificateBackend interface {
	Submit(context.Context, ActivationKey, CertificateSpec, string, ProvisionGrant, string, func() bool) (CertificateReceipt, error)
	Cancel(context.Context, ActivationKey, string, string, func() bool) (CertificateReceipt, error)
	Continue(context.Context, ActivationKey, string, ProvisionGrant, string, func() bool) (CertificateReceipt, error)
	Status(context.Context, ActivationKey, string) (CertificateReceipt, error)
}

func ValidACMEContact(address string) bool {
	if len(address) > 254 || strings.ContainsAny(address, "\r\n\t") {
		return false
	}
	out, err := mail.ParseAddress(address)
	return err == nil && out.Name == "" && out.Address == address
}

func AuthorizePreparedCertificate(path string, key ActivationKey, domain string, grant ProvisionGrant) bool {
	if !key.Valid() || !validPreflightDomain(domain) || time.Now().Unix() >= grant.Expires {
		return false
	}
	p, err := readAllowlist(path)
	if err != nil || p.NodeID != key.Node {
		return false
	}
	client := p.Clients[grant.Fingerprint]
	return client.Principal == key.Principal && slices.Contains(client.Scopes, preparedCertificateScope) &&
		provisionAllowed(p, client, key.Site, &ProvisionSpec{Domain: domain})
}

func ValidCertificateBlocker(code string) bool {
	return slices.Contains([]string{"", "DNS_NOT_READY", "HTTP_CHALLENGE_NOT_READY", "CERTIFICATE_REQUEST_UNCONFIRMED",
		"PREPARED_SITE_CHANGED", "AUTHORIZATION_CHANGED", "CERTIFICATE_RESULT_UNCONFIRMED", "CERTIFICATE_BASELINE_CHANGED", "CERTIFICATE_ROLLED_BACK", "CERTIFICATE_IMPORT_INVALID"}, code)
}

func serveCertificateTask(cfg Config, node string, w http.ResponseWriter, r *http.Request, site, request, action, scope string) {
	backend := cfg.PreparedCertificates
	live := scope != preparedCertificateScope
	switch scope {
	case RenewCertificateScope:
		backend = cfg.RenewCertificates
	case ImportCertificateScope:
		backend = cfg.ImportCertificates
	}
	if request == "" && (scope != RenewCertificateScope || r.Method != http.MethodGet) {
		methodFailure(w, "GET")
		return
	}
	continuation := action != ""
	if continuation && r.Method != http.MethodPost {
		methodFailure(w, "POST")
		return
	}
	if !continuation && r.Method != http.MethodGet && r.Method != http.MethodPut {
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
	var spec CertificateSpec
	if r.Method == http.MethodPut {
		var limit int64 = 1024
		if scope == ImportCertificateScope {
			limit = 640 << 10
		}
		raw, err := receiveBytes(w, r, "application/json", limit)
		if err != nil || decodeJSON(raw, &spec) != nil || !spec.ValidForScope(scope) {
			writeReleaseError(w, errInput)
			return
		}
	} else if r.ContentLength != 0 {
		writeReleaseError(w, errInput)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	var resource string
	if live {
		resource, err = resolveManagedSite(ctx, cfg, node, client, site)
	} else {
		resource, err = cfg.Provision.Resolve(ctx, ProvisionKey{Node: node, Principal: client.Principal, Site: site})
	}
	if err != nil {
		failure(w, http.StatusServiceUnavailable, "CERTIFICATE_UNAVAILABLE")
		return
	}
	if resource == "" {
		failure(w, http.StatusNotFound, "SITE_NOT_FOUND")
		return
	}
	registered, err := cfg.ReadManagedSite(ctx, resource)
	if err != nil {
		failure(w, http.StatusServiceUnavailable, "CERTIFICATE_UNAVAILABLE")
		return
	}
	if registered == nil {
		failure(w, http.StatusNotFound, "SITE_NOT_FOUND")
		return
	}
	if len(registered.Domains) != 1 {
		failure(w, http.StatusConflict, "CERTIFICATE_CONFLICT")
		return
	}
	cert := r.TLS.PeerCertificates[0]
	fingerprint := sha256.Sum256(cert.Raw)
	grant := ProvisionGrant{Fingerprint: hex.EncodeToString(fingerprint[:]), Expires: cert.NotAfter.Unix()}
	key := ActivationKey{Node: node, Principal: client.Principal, Site: site, Request: request}
	authorize := func() bool {
		if ctx.Err() != nil {
			return false
		}
		if live {
			return authorizeManagedBinding(cfg.Allowlist, ProvisionKey{Node: node, Principal: client.Principal, Site: site}, resource, registered.Domains[0], grant, scope)
		}
		return AuthorizePreparedCertificate(cfg.Allowlist, key, registered.Domains[0], grant)
	}
	if !authorize() {
		writeReleaseError(w, errRevoked)
		return
	}
	var out CertificateReceipt
	status := http.StatusAccepted
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	switch r.Method {
	case http.MethodGet:
		status = http.StatusOK
		if request == "" {
			out, err = cfg.RenewCertificates.Latest(ctx, ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site}, resource)
		} else {
			out, err = backend.Status(ctx, key, resource)
		}
	case http.MethodPut:
		out, err = backend.Submit(ctx, key, spec, resource, grant, ip, authorize)
	case http.MethodPost:
		if action == "/cancel" {
			status = http.StatusOK
			out, err = backend.Cancel(ctx, key, resource, ip, authorize)
		} else {
			out, err = backend.Continue(ctx, key, resource, grant, ip, authorize)
		}
	}
	if !authorize() {
		writeReleaseError(w, errRevoked)
		return
	}
	if err != nil {
		switch {
		case errors.Is(err, ErrACMEEmailRequired), errors.Is(err, ErrACMETermsRequired):
			writeActivationError(w, err)
		case errors.Is(err, ErrActivationMissing):
			failure(w, http.StatusNotFound, "CERTIFICATE_NOT_FOUND")
		case errors.Is(err, ErrActivationConflict):
			failure(w, http.StatusConflict, "CERTIFICATE_CONFLICT")
		case errors.Is(err, ErrActivationBusy):
			failure(w, http.StatusConflict, "CERTIFICATE_RECONCILIATION_REQUIRED")
		case errors.Is(err, ErrActivationDenied):
			writeReleaseError(w, errRevoked)
		default:
			failure(w, http.StatusServiceUnavailable, "CERTIFICATE_UNAVAILABLE")
		}
		return
	}
	_, expiryErr := time.Parse(time.RFC3339, out.Expires)
	if out.Node != key.Node || out.Site != key.Site || !idPattern.MatchString(out.Request) || request != "" && out.Request != key.Request || !idPattern.MatchString(out.Task) ||
		out.Version < 1 || !ValidCertificateBlocker(out.Blocker) ||
		(live && !idPattern.MatchString(out.Installed) || !live && (out.Installed != "" || out.LeafSHA != "")) ||
		live && (out.LeafSHA != "" && !certPattern.MatchString(out.LeafSHA) || out.State == "ready" && out.LeafSHA == "") ||
		!slices.Contains([]string{"queued", "running", "interrupted", "cancelled", "failed", "recorded", "reconcile", "superseded", "ready"}, out.State) ||
		out.State == "ready" && (status != http.StatusOK || expiryErr != nil) || out.Expires != "" && expiryErr != nil {
		failure(w, http.StatusServiceUnavailable, "CERTIFICATE_UNAVAILABLE")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	out.CanCancel = out.State == "queued" && !out.Claimed
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(out)
}

// This is a local node-operator grant, independent of a machine TLS session.
// The caller must separately check that scheduled renewal is enabled. Require
// a current grant for the site's registered owner so removal stops future work.
func AuthorizeScheduledRenewal(path string, key ActivationKey, resource, domain string) bool {
	if !key.Valid() || !idPattern.MatchString(resource) || !validPreflightDomain(domain) {
		return false
	}
	p, err := readAllowlist(path)
	if err != nil || p.NodeID != key.Node {
		return false
	}
	for _, client := range p.Clients {
		if client.Principal != key.Principal || !slices.Contains(client.Scopes, RenewCertificateScope) {
			continue
		}
		if mapped := client.ManagedSites[key.Site]; mapped != "" {
			if mapped == resource {
				return true
			}
		} else if provisionAllowed(p, client, key.Site, &ProvisionSpec{Domain: domain}) {
			return true
		}
	}
	return false
}
