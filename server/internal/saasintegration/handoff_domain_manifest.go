package saasintegration

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"opsview/internal/saasruntime"
)

// HandoffDomainManifest is the portable portion of an ingress registry.
// The destination issues its own certificates. Source certificate paths,
// addresses and credentials must never be passed to the destination.
type HandoffDomainManifest struct {
	Schema     int                  `json:"schema"`
	Primary    string               `json:"primary_domain"`
	Generation int                  `json:"source_alias_generation"`
	Domains    []HandoffDomainEntry `json:"domains"`
}

type HandoffDomainEntry struct {
	Domain       string `json:"domain"`
	Version      int    `json:"source_binding_version"`
	RedirectHTTP bool   `json:"redirect_http_to_https"`
}

func (m HandoffDomainManifest) Names() []string {
	names := make([]string, 1, 1+len(m.Domains))
	names[0] = m.Primary
	for _, alias := range m.Domains {
		names = append(names, alias.Domain)
	}
	return names
}

// PortableDomainDigest forms the registry half of a recycle observation.
// An empty registry uses the legacy form, even if it has a generation.
func (p SiteAliasPlan) PortableDomainDigest(primary string) (string, bool) {
	if len(p.Bindings) == 0 {
		return "", true
	}
	m := HandoffDomainManifest{Schema: 1, Primary: primary, Generation: p.Generation}
	for _, alias := range p.Bindings {
		m.Domains = append(m.Domains, HandoffDomainEntry{Domain: alias.Domain, Version: alias.Version, RedirectHTTP: alias.RedirectHTTP})
	}
	return m.Digest()
}

func (m HandoffDomainManifest) Digest() (string, bool) {
	if m.Schema != 1 || !validPreflightDomain(m.Primary) ||
		m.Generation < 1 || m.Generation > 2_147_483_647 || len(m.Domains) == 0 || len(m.Domains) > saasruntime.LocalAliasLimit {
		return "", false
	}
	last := ""
	for _, entry := range m.Domains {
		if !validPreflightDomain(entry.Domain) || entry.Domain == m.Primary || entry.Domain <= last ||
			entry.Version < 1 || entry.Version > m.Generation {
			return "", false
		}
		last = entry.Domain
	}
	b, err := json.Marshal(m)
	if err != nil {
		return "", false
	}
	h := sha256.New()
	_, _ = h.Write([]byte("opsview:saas:handoff-domains:v1\x00"))
	_, _ = h.Write(b)
	return hex.EncodeToString(h.Sum(nil)), true
}
