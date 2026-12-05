package saasruntime

import "slices"

const (
	LocalAliasFile  = "aliases.json"
	LocalAliasLimit = 32
)

// LocalAliases is an executor-owned, per-site grant. It does not change
// the canonical access policy or its revision and must never come from a
// published package. Written grants apply equally to all installed versions.
type LocalAliases struct {
	Schema  int      `json:"schema"`
	Site    string   `json:"site_id"`
	Primary string   `json:"canonical_domain"`
	Domains []string `json:"domains"`
}

func (a LocalAliases) Valid() bool {
	if a.Schema != 1 || !idPattern.MatchString(a.Site) || !validLocalDomain(a.Primary) ||
		len(a.Domains) == 0 || len(a.Domains) > LocalAliasLimit {
		return false
	}
	for i, domain := range a.Domains {
		if !validLocalDomain(domain) || domain == a.Primary || i > 0 && a.Domains[i-1] >= domain {
			return false
		}
	}
	return true
}

// A missing or untrusted grant removes secondary authorities. The primary
// remains subject to the original strictly versioned access policy.
func (r *LocalRelease) withLocalAliases(policy AccessPolicy) (AccessPolicy, string) {
	if r.scheme != "https" || len(policy.Authorities) != 1 || !validLocalDomain(policy.Authorities[0]) {
		return policy, ""
	}
	data, err := readLocalFile(r.root, LocalAliasFile, 16<<10, true)
	var grant LocalAliases
	if err != nil || strictLocalJSON(data, &grant) != nil || !grant.Valid() ||
		grant.Site != policy.Site || !r.acceptsAliasAuthority(grant.Primary, policy.Authorities[0]) || slices.Contains(grant.Domains, policy.Authorities[0]) {
		return policy, ""
	}
	policy.Authorities = append(slices.Clone(policy.Authorities), grant.Domains...)
	return policy, hash(data)
}

// The protected release registration bridges only the exact former primary
// while the candidate is being verified. The old primary is not added to
// the allowed hosts. After the switch, the ordinary canonical grant applies.
func (r *LocalRelease) acceptsAliasAuthority(grant, effective string) bool {
	return grant == effective || r.authority != nil && r.authority.Valid() &&
		r.authority.Previous == grant && r.authority.Current == effective
}
