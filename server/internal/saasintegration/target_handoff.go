package saasintegration

import "slices"

type SaaSTargetHandoffBinding struct {
	Attestation     HandoffAttestation      `json:"attestation,omitzero"`
	MySQL           MySQLHandoffAttestation `json:"mysql_attestation,omitzero"`
	Principal       string                  `json:"principal"`
	Resource        string                  `json:"resource_id"`
	Version         int                     `json:"resource_version"`
	Ingress         string                  `json:"ingress_sha256"`
	Database        string                  `json:"database_id,omitempty"`
	DatabaseVersion int                     `json:"database_version,omitempty"`
	Group           TargetHandoffGroupProof `json:"domain_group,omitzero"`
}

// A group payload binds both the original prepared config (Ingress) and
// the separately installed stopped HTTPS config. It cannot use legacy activation.
type TargetHandoffGroupProof struct {
	Task      string `json:"task_id"`
	Admission string `json:"admission_sha256"`
	Set       string `json:"certificate_set_sha256"`
	Ingress   string `json:"ingress_sha256"`
}

func (p TargetHandoffGroupProof) Valid() bool {
	return idPattern.MatchString(p.Task) && certPattern.MatchString(p.Admission) &&
		certPattern.MatchString(p.Set) && certPattern.MatchString(p.Ingress)
}

func (q SaaSTargetHandoffBinding) IsDomainGroup() bool {
	return q.Group != (TargetHandoffGroupProof{})
}

func (q SaaSTargetHandoffBinding) IsMySQL() bool {
	return q.MySQL != (MySQLHandoffAttestation{})
}

func (q SaaSTargetHandoffBinding) Claim() HandoffClaim {
	if q.IsMySQL() {
		return q.MySQL.HandoffClaim
	}
	return q.Attestation.HandoffClaim
}

func (q SaaSTargetHandoffBinding) TransferBytes() int64 {
	return q.Claim().Payload.Bytes + q.MySQL.Database.DumpBytes
}

func (q SaaSTargetHandoffBinding) Valid() bool {
	if !idPattern.MatchString(q.Principal) || !idPattern.MatchString(q.Resource) || q.Version < 1 || q.Version >= 2000000000 ||
		!certPattern.MatchString(q.Ingress) || (q.Claim().DomainsSHA != "") != q.IsDomainGroup() {
		return false
	}
	if q.IsDomainGroup() && (!q.Group.Valid() || q.Ingress == q.Group.Ingress) {
		return false
	}
	if q.IsMySQL() {
		return q.Attestation == (HandoffAttestation{}) && q.MySQL.MySQLHandoffClaim.Valid() && q.MySQL.HasCanonicalSignature() &&
			idPattern.MatchString(q.Database) && q.DatabaseVersion > 0 && q.DatabaseVersion < 2000000000
	}
	return q.Attestation.Valid() && q.Attestation.HasCanonicalSignature() && q.Database == "" && q.DatabaseVersion == 0
}

type SaaSTargetHandoffStage struct {
	Node               string `json:"node_id"`
	Site               string `json:"site_id"`
	Request            string `json:"request_id"`
	State              string `json:"state"`
	Bytes              int64  `json:"bytes"`
	SHA256             string `json:"sha256"`
	MySQLDumpSHA256    string `json:"mysql_dump_sha256,omitempty"`
	MySQLContentSHA256 string `json:"mysql_content_sha256,omitempty"`
}

func (q SaaSTargetHandoffBinding) For(key ActivationKey, resource string) bool {
	a := q.Claim()
	return q.Valid() && key.Valid() && a.TargetNode == key.Node && q.Principal == key.Principal &&
		a.Site == key.Site && a.TargetRequest == key.Request && q.Resource == resource
}

func (q SaaSTargetHandoffBinding) Stage() SaaSTargetHandoffStage {
	a := q.Claim()
	return SaaSTargetHandoffStage{Node: a.TargetNode, Site: a.Site, Request: a.TargetRequest,
		State: "staged", Bytes: q.TransferBytes(), SHA256: a.Payload.SHA256,
		MySQLDumpSHA256: q.MySQL.Database.DumpSHA256, MySQLContentSHA256: q.MySQL.Database.Content}
}

type TargetHandoffReceipt struct {
	Node               string `json:"node_id"`
	Site               string `json:"site_id"`
	Request            string `json:"request_id"`
	Receipt            string `json:"receipt_id"`
	State              string `json:"state"`
	ResourceVersion    int    `json:"resource_version"`
	Bytes              int64  `json:"bytes"`
	SHA256             string `json:"sha256"`
	MySQLDumpSHA256    string `json:"mysql_dump_sha256,omitempty"`
	MySQLContentSHA256 string `json:"mysql_content_sha256,omitempty"`
	// Used only to recheck the original machine grant before returning.
	MySQLInstance string `json:"-"`
}

type TargetHandoffSpec struct {
	ResourceVersion int                     `json:"resource_version"`
	Attestation     HandoffAttestation      `json:"attestation,omitzero"`
	MySQL           MySQLHandoffAttestation `json:"mysql_attestation,omitzero"`
}

func (s TargetHandoffSpec) Valid(key ActivationKey) bool {
	if !key.Valid() || s.ResourceVersion <= 0 || s.ResourceVersion >= 2000000000 {
		return false
	}
	claim := s.Attestation.HandoffClaim
	if s.MySQL != (MySQLHandoffAttestation{}) {
		if s.Attestation != (HandoffAttestation{}) || !s.MySQL.MySQLHandoffClaim.Valid() || !s.MySQL.HasCanonicalSignature() {
			return false
		}
		claim = s.MySQL.HandoffClaim
	} else if !s.Attestation.Valid() || !s.Attestation.HasCanonicalSignature() {
		return false
	}
	// Legacy staging cannot install independent TLS ingress.
	return claim.DomainsSHA == "" && claim.TargetNode == key.Node && claim.TargetRequest == key.Request && claim.Site == key.Site
}

// Only the original target request can consume the verified staged state,
// and both transfer formats require the exact source publication manifest.
func (q SaaSTargetHandoffBinding) ForActivation(key ActivationKey, resource string, spec ActivationSpec) bool {
	return !q.IsDomainGroup() && q.For(key, resource) && q.Version == spec.ResourceVersion && spec.TargetHandoff != "" &&
		spec.Expected == "" && spec.Rollback == "" && spec.KeepDisabled && q.Claim().Manifest == spec.Manifest
}

func AuthorizeTargetHandoff(path string, key ActivationKey, resource, domain string, grant ProvisionGrant) bool {
	return key.Valid() && authorizeManagedBinding(path,
		ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site}, resource, domain, grant, SiteTargetHandoffScope)
}

func AuthorizeMySQLTargetHandoff(path string, key ActivationKey, resource, domain, instance string, grant ProvisionGrant) bool {
	if !idPattern.MatchString(instance) || !AuthorizeTargetHandoff(path, key, resource, domain, grant) ||
		!AuthorizeActivation(path, key, resource, domain, grant) {
		return false
	}
	p, err := readAllowlist(path)
	if err != nil || p.NodeID != key.Node {
		return false
	}
	client := p.Clients[grant.Fingerprint]
	return client.Principal == key.Principal && slices.Contains(client.Scopes, MySQLHandoffPrepareScope) && slices.Contains(client.MySQL, instance)
}
