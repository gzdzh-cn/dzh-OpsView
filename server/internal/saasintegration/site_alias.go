package saasintegration

import (
	"slices"
	"time"
)

const SiteAliasScope = "site.domain.alias"

// AuthorizeSiteAlias applies the worker's current machine credential and
// both sides of the requested change. The node must separately enable the
// machine API; the allowlist scope alone does not expose routes.
func AuthorizeSiteAlias(path string, key ActivationKey, resource, canonical string, change SiteAliasChange, grant ProvisionGrant) bool {
	if !key.Valid() || !change.Valid() || !validPreflightDomain(canonical) ||
		change.Domain == canonical || change.Previous == canonical || grant.Expires <= time.Now().Unix() {
		return false
	}
	policy, err := readAllowlist(path)
	if err != nil || policy.NodeID != key.Node {
		return false
	}
	client := policy.Clients[grant.Fingerprint]
	if client.Principal != key.Principal || !slices.Contains(client.Scopes, SiteAliasScope) ||
		(change.RenewSHA != "" && !slices.Contains(client.Scopes, RenewCertificateScope)) ||
		(change.Domain != "" && !domainPreflightAllowed(client, key.Site, change.Domain)) ||
		(change.Previous != "" && !domainPreflightAllowed(client, key.Site, change.Previous)) {
		return false
	}
	if enrolled := client.ManagedSites[key.Site]; enrolled != "" {
		return enrolled == resource
	}
	return idPattern.MatchString(resource) && provisionAllowed(policy, client, key.Site, &ProvisionSpec{Domain: canonical})
}

// SiteAliasChange describes an add (domain only), remove (previous only), or
// change (both). Same-name changes update the HTTP-to-HTTPS policy or renew
// the pinned previous certificate without changing its redirect policy. The
// primary site and an existing alias have independent revision baselines.
type SiteAliasChange struct {
	Version        int    `json:"resource_version"`
	Active         string `json:"expected_active_revision"`
	Manifest       string `json:"active_manifest_sha256"`
	Previous       string `json:"previous_domain,omitempty"`
	BindingVersion int    `json:"binding_version,omitempty"`
	Domain         string `json:"domain,omitempty"`
	RenewSHA       string `json:"previous_certificate_sha256,omitempty"`
	RedirectHTTP   bool   `json:"redirect_http_to_https"`
}

func (s SiteAliasChange) Valid() bool {
	return s.Version > 0 && idPattern.MatchString(s.Active) && certPattern.MatchString(s.Manifest) &&
		(s.Previous == "" && s.BindingVersion == 0 || validPreflightDomain(s.Previous) && s.BindingVersion > 0) &&
		(s.RenewSHA == "" || s.Domain != "" && s.Previous == s.Domain && certPattern.MatchString(s.RenewSHA)) &&
		(validPreflightDomain(s.Domain) || s.Domain == "" && s.Previous != "" && !s.RedirectHTTP)
}

func (s SiteAliasChange) AcceptsRenewal(oldEnd, nextHash, nextEnd string) bool {
	old, oldErr := time.Parse(time.RFC3339, oldEnd)
	next, nextErr := time.Parse(time.RFC3339, nextEnd)
	return s.RenewSHA != "" && certPattern.MatchString(nextHash) && nextHash != s.RenewSHA &&
		oldErr == nil && nextErr == nil && next.After(old)
}

// SiteAliasReservation conveys only the authority and original revision. It
// is not evidence of an installed certificate or a live Nginx entry.
type SiteAliasReservation struct {
	Fault         *TaskFault `json:"fault,omitempty"`
	Task          string     `json:"task_id"`
	CanCancel     bool       `json:"can_cancel"`
	CanContinue   bool       `json:"can_continue"`
	ResultVersion int        `json:"result_binding_version,omitempty"`
	Node          string     `json:"node_id"`
	Site          string     `json:"site_id"`
	Request       string     `json:"request_id"`
	Canonical     string     `json:"canonical_domain"`
	State         string     `json:"state"`
	SiteAliasChange
}

// SiteAliasObservation comes from the executor after probing the registered
// TLS ingress and, for replacement/removal, checking the old entry is gone.
// An upload or a staged config is never an observation.
type SiteAliasObservation struct {
	ResultVersion   int
	Request         string
	PrimaryHash     string
	Active          string
	Manifest        string
	Previous        string
	Domain          string
	RedirectHTTP    bool
	PreviousRemoved bool
	IngressHash     string
	CertificateHash string
	CertificateEnd  string
}

// SiteAliasPlan is the worker's database baseline, not a machine API input.
// The executor must match it against its protected on-disk registry before
// rendering, and must observe Nginx before returning a completion proof.
type SiteAliasPlan struct {
	Generation int
	Bindings   []SiteAliasBinding
}

type SiteAliasBinding struct {
	Domain          string
	Version         int
	RedirectHTTP    bool
	CertificateHash string
	CertificateEnd  string
}
