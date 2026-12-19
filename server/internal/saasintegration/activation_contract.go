package saasintegration

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"time"
)

var (
	ErrActivationMissing  = errors.New("ACTIVATION_NOT_FOUND")
	ErrActivationConflict = errors.New("ACTIVATION_CONFLICT")
	ErrActivationBusy     = errors.New("ACTIVATION_RECONCILIATION_REQUIRED")
	ErrActivationDenied   = errors.New("ACTIVATION_DENIED")
)

type ActivationKey struct{ Node, Principal, Site, Request string }

func (k ActivationKey) Valid() bool {
	return idPattern.MatchString(k.Node) && idPattern.MatchString(k.Principal) && idPattern.MatchString(k.Site) && idPattern.MatchString(k.Request)
}

// No paths, domains, certificate identities or Nginx settings come from this
// payload. They are established by the registered resource and node policy.
type ActivationSpec struct {
	ResourceVersion int    `json:"resource_version"`
	Expected        string `json:"expected_active_revision,omitempty"`
	Candidate       string `json:"candidate_request_id,omitempty"`
	Manifest        string `json:"manifest_sha256,omitempty"`
	Rollback        string `json:"rollback_to_revision,omitempty"`
	TargetHandoff   string `json:"target_handoff_receipt_id,omitempty"`
	KeepDisabled    bool   `json:"keep_disabled,omitempty"`
}

func (in ActivationSpec) Valid() bool {
	if in.ResourceVersion < 1 || in.Expected != "" && !idPattern.MatchString(in.Expected) {
		return false
	}
	if in.KeepDisabled != (in.TargetHandoff != "") {
		return false
	}
	if in.TargetHandoff != "" && (!idPattern.MatchString(in.TargetHandoff) || in.Expected != "" || in.Rollback != "") {
		return false
	}
	if in.Rollback != "" {
		return in.Expected != "" && in.Rollback != in.Expected && idPattern.MatchString(in.Rollback) && in.Candidate == "" && in.Manifest == ""
	}
	return idPattern.MatchString(in.Candidate) && certPattern.MatchString(in.Manifest)
}

// Recorded is panel metadata. The external success response requires fresh
// executor/live reconciliation in addition to this persisted record.
type ActivationRecord struct {
	Fault               *TaskFault `json:"fault,omitempty"`
	Node                string     `json:"node_id"`
	Site                string     `json:"site_id"`
	Request             string     `json:"request_id"`
	Task                string     `json:"task_id"`
	State               string     `json:"state"`
	ResourceVersion     int        `json:"resource_version"`
	Manifest            string     `json:"manifest_sha256,omitempty"`
	CanCancel           bool       `json:"can_cancel"`
	TargetHandoff       string     `json:"target_handoff_receipt_id,omitempty"`
	AccessMode          string     `json:"access_mode,omitempty"`
	AccessPolicyVersion int        `json:"access_policy_version,omitempty"`
	MySQLContent        string     `json:"mysql_content_sha256,omitempty"`
	Started             bool       `json:"-"`
	DomainSwitch        bool       `json:"-"`
}

type VersionChanges struct {
	Added     int `json:"added"`
	Changed   int `json:"changed"`
	Removed   int `json:"removed"`
	Unchanged int `json:"unchanged"`
}

func (x VersionChanges) Valid() bool {
	return x.Added >= 0 && x.Added <= maxReleaseFiles && x.Changed >= 0 && x.Changed <= maxReleaseFiles &&
		x.Removed >= 0 && x.Removed <= maxReleaseFiles && x.Unchanged >= 0 && x.Unchanged <= maxReleaseFiles &&
		x.Added+x.Changed+x.Unchanged <= maxReleaseFiles && x.Removed+x.Changed+x.Unchanged <= maxReleaseFiles
}

type VersionDifference struct {
	Node          string         `json:"node_id"`
	Site          string         `json:"site_id"`
	Base          string         `json:"base_revision"`
	Target        string         `json:"target_revision"`
	Pages         VersionChanges `json:"pages"`
	Assets        VersionChanges `json:"assets"`
	RuntimeChange bool           `json:"runtime_changed"`
}

const activationScope = "release.activate"

func ValidIngressAddress(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.Zone() == "" && ip.IsGlobalUnicast() && !ip.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(ip)
}

// Validate the node operator's ingress registration before mounting routes.
func ValidateActivationAddresses(addresses []netip.Addr) error {
	if len(addresses) == 0 || len(addresses) > 16 {
		return errors.New("SaaS managed activation requires 1 to 16 node ingress addresses")
	}
	seen := make(map[netip.Addr]bool, len(addresses))
	for _, address := range addresses {
		ip := address.Unmap()
		if !ValidIngressAddress(ip) || seen[ip] {
			return errors.New("duplicate or invalid SaaS managed node ingress address")
		}
		seen[ip] = true
	}
	return nil
}

type IngressDNSLookup interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

// VerifyIngressDNS is shared by deployment admission and the executor's
// subsequent HTTPS check. The node's configuration is the only source of
// approved addresses; looking up a domain does not authorize dialing it.
func VerifyIngressDNS(ctx context.Context, resolver IngressDNSLookup, host string, approved []netip.Addr) ([]netip.Addr, error) {
	if resolver == nil || !validPreflightDomain(host) || ValidateActivationAddresses(approved) != nil {
		return nil, errors.New("invalid node ingress registration")
	}
	lookup, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	answers, err := resolver.LookupNetIP(lookup, "ip", host+".")
	if err != nil || len(answers) == 0 || len(answers) > len(approved) {
		return nil, errors.New("site DNS is not ready")
	}
	result := make([]netip.Addr, 0, len(answers))
	for _, raw := range answers {
		ip := raw.Unmap()
		if !slices.ContainsFunc(approved, func(a netip.Addr) bool { return a.Unmap() == ip }) || slices.Contains(result, ip) {
			return nil, errors.New("site DNS includes an unapproved or duplicate address")
		}
		result = append(result, ip)
	}
	return result, nil
}

func deploymentDNSBlocker(ctx context.Context, host string, approved []netip.Addr) string {
	if _, err := VerifyIngressDNS(ctx, net.DefaultResolver, host, approved); err != nil {
		return "DNS_NOT_READY"
	}
	return ""
}

// AuthorizeActivation is safe to call inside the task database transaction:
// it only re-reads the protected node allowlist, never the task store. Bound
// machine-owned sites are additionally checked in the worker's resource read.
func AuthorizeActivation(path string, key ActivationKey, resource, domain string, grant ProvisionGrant) bool {
	return key.Valid() && authorizeManagedVersionSite(path, ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site}, resource, domain, grant)
}

func authorizeManagedVersionSite(path string, key ProvisionKey, resource, domain string, grant ProvisionGrant) bool {
	return authorizeManagedBinding(path, key, resource, domain, grant, activationScope)
}

func authorizeManagedBinding(path string, key ProvisionKey, resource, domain string, grant ProvisionGrant, scope string) bool {
	if !idPattern.MatchString(key.Node) || !idPattern.MatchString(key.Principal) || !idPattern.MatchString(key.Site) ||
		!idPattern.MatchString(resource) || !validPreflightDomain(domain) || time.Now().Unix() >= grant.Expires {
		return false
	}
	p, err := readAllowlist(path)
	if err != nil || p.NodeID != key.Node {
		return false
	}
	client := p.Clients[grant.Fingerprint]
	if client.Principal != key.Principal || !slices.Contains(client.Scopes, scope) {
		return false
	}
	if enrolled := client.ManagedSites[key.Site]; enrolled != "" {
		return enrolled == resource
	}
	return provisionAllowed(p, client, key.Site, &ProvisionSpec{Domain: domain})
}
