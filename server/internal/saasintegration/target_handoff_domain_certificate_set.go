package saasintegration

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

// TargetHandoffDomainCertificateSet binds independently staged leaves to one
// prepared revision. The set contains no public readiness or runtime proof.
type TargetHandoffDomainCertificateSet struct {
	Schema    int                                   `json:"schema"`
	Node      string                                `json:"node_id"`
	Site      string                                `json:"site_id"`
	Request   string                                `json:"request_id"`
	Version   int                                   `json:"resource_version"`
	Admission string                                `json:"admission_sha256"`
	Domains   string                                `json:"domains_sha256"`
	Members   []TargetHandoffDomainCertificateProof `json:"members"`
}

type TargetHandoffDomainCertificateProof struct {
	Domain string `json:"domain"`
	Task   string `json:"task_id"`
	Leaf   string `json:"certificate_sha256"`
	Expiry string `json:"certificate_not_after"`
}

// BindTargetHandoffDomainCertificateSet accepts exactly one receipt for
// each domain. The group order is canonical regardless of completion order.
func BindTargetHandoffDomainCertificateSet(key ActivationKey, in TargetHandoffDomainAdmission, version int,
	receipts []TargetHandoffDomainCertificateReceipt, now time.Time) (TargetHandoffDomainCertificateSet, error) {
	var empty TargetHandoffDomainCertificateSet
	digest, ok := in.Digest(key)
	names := in.Domains.Names()
	if !ok || version < 2 || len(receipts) != len(names) {
		return empty, ErrActivationConflict
	}
	byDomain := make(map[string]TargetHandoffDomainCertificateReceipt, len(receipts))
	for _, r := range receipts {
		if !r.Valid(key, r.Domain) || r.State != "certificate_staged" || r.Version != version || r.Admission != digest || byDomain[r.Domain].Task != "" {
			return empty, ErrActivationConflict
		}
		byDomain[r.Domain] = r
	}
	set := TargetHandoffDomainCertificateSet{Schema: 1, Node: key.Node, Site: key.Site, Request: key.Request, Version: version,
		Admission: digest, Domains: in.DomainsSHA, Members: make([]TargetHandoffDomainCertificateProof, 0, len(names))}
	for _, name := range names {
		r := byDomain[name]
		set.Members = append(set.Members, TargetHandoffDomainCertificateProof{Domain: name, Task: r.Task, Leaf: r.Leaf, Expiry: r.Expires})
	}
	if _, ok := set.Digest(key, in, now); !ok {
		return empty, ErrActivationConflict
	}
	return set, nil
}

func (s TargetHandoffDomainCertificateSet) Digest(key ActivationKey, in TargetHandoffDomainAdmission, now time.Time) (string, bool) {
	digest, ok := in.Digest(key)
	names := in.Domains.Names()
	if !ok || s.Schema != 1 || s.Node != key.Node || s.Site != key.Site || s.Request != key.Request ||
		s.Version < 2 || s.Version > 2_147_483_647 || s.Admission != digest || s.Domains != in.DomainsSHA || len(s.Members) != len(names) {
		return "", false
	}
	tasks, leaves := make(map[string]bool, len(names)), make(map[string]bool, len(names))
	for i, name := range names {
		m := s.Members[i]
		expires, err := time.Parse(time.RFC3339, m.Expiry)
		if m.Domain != name || !idPattern.MatchString(m.Task) || !certPattern.MatchString(m.Leaf) ||
			tasks[m.Task] || leaves[m.Leaf] || err != nil || !expires.After(now.Add(5*time.Minute)) {
			return "", false
		}
		tasks[m.Task], leaves[m.Leaf] = true, true
	}
	b, err := json.Marshal(s)
	if err != nil {
		return "", false
	}
	h := sha256.New()
	_, _ = h.Write([]byte("opsview:saas:target-domain-certificate-set:v1\x00"))
	_, _ = h.Write(b)
	return hex.EncodeToString(h.Sum(nil)), true
}
