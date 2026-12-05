package saasintegration

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// TargetHandoffDomainAdmission ties a source's signed, stopped state to the
// exact target domain check. It cannot authorize ordinary provisioning,
// staging, or activation.
type TargetHandoffDomainAdmission struct {
	TargetHandoffDomainInput
	Attestation HandoffAttestation      `json:"attestation,omitzero"`
	MySQL       MySQLHandoffAttestation `json:"mysql_attestation,omitzero"`
}

// TargetHandoffDomainReservation returns the identity of the durable name
// hold. It is not a readiness observation; even drifted holds stay reserved.
type TargetHandoffDomainReservation struct {
	TargetHandoffDomainCheck
	ProofSHA      string `json:"admission_sha256"`
	MySQLInstance string `json:"mysql_instance_id,omitempty"`
}

func (r TargetHandoffDomainReservation) Valid(key ActivationKey, in TargetHandoffDomainInput) bool {
	return r.Node == key.Node && r.Site == key.Site && r.Request == key.Request && in.Valid(key) &&
		r.Source == in.Source && r.Archive == in.Archive && r.Release == in.Release &&
		r.DomainsSHA == in.DomainsSHA && r.Bytes == in.Bytes && r.SiteExpiresAt == in.SiteExpiresAt &&
		idPattern.MatchString(r.Nginx) && r.NginxRevision > 0 && r.Blocker == "" && r.BlockingDomain == "" &&
		r.State == "domains_reserved" && certPattern.MatchString(r.ProofSHA) &&
		(r.MySQLInstance == "" || idPattern.MatchString(r.MySQLInstance))
}

func (a TargetHandoffDomainAdmission) TargetMySQL() string { return a.MySQL.Database.TargetServer }

// PreparationSpec derives everything from the reservation and portable claim;
// the caller cannot substitute a separate domain or database configuration.
func (a TargetHandoffDomainAdmission) PreparationSpec(key ActivationKey) (ProvisionSpec, bool) {
	if !a.Valid(key) {
		return ProvisionSpec{}, false
	}
	s := ProvisionSpec{Domain: a.Domains.Primary, Name: a.Domains.Primary, Bytes: a.Bytes, MySQL: a.TargetMySQL()}
	if s.MySQL != "" {
		d := a.MySQL.Database
		s.RestoreMySQL = &MySQLHandoffPreparation{Charset: d.Charset, Collation: d.Collation, Privilege: d.Privilege}
		if d.Messages {
			s.MessageStorage = "mysql"
		}
	}
	return s, validProvisionSpec(s)
}

func (a TargetHandoffDomainAdmission) Claim() HandoffClaim {
	if a.MySQL != (MySQLHandoffAttestation{}) {
		return a.MySQL.HandoffClaim
	}
	return a.Attestation.HandoffClaim
}

func (a TargetHandoffDomainAdmission) Valid(key ActivationKey) bool {
	if !a.TargetHandoffDomainInput.Valid(key) {
		return false
	}
	if a.MySQL != (MySQLHandoffAttestation{}) {
		if a.Attestation != (HandoffAttestation{}) || !a.MySQL.MySQLHandoffClaim.Valid() || !a.MySQL.HasCanonicalSignature() {
			return false
		}
	} else if !a.Attestation.HandoffClaim.Valid() || !a.Attestation.HasCanonicalSignature() {
		return false
	}
	c := a.Claim()
	return c.SourceNode == a.Source && c.Site == key.Site && c.TargetNode == key.Node &&
		c.TargetRequest == key.Request && c.Archive == a.Archive && c.Manifest == a.Release && c.DomainsSHA == a.DomainsSHA
}

func (a TargetHandoffDomainAdmission) Verify(key ActivationKey, pub ed25519.PublicKey) bool {
	if !a.Valid(key) {
		return false
	}
	if a.MySQL != (MySQLHandoffAttestation{}) {
		return a.MySQL.Verify(pub)
	}
	return a.Attestation.Verify(pub)
}

// Digest identifies the exact input for the durable target request. Database
// callers must obtain an independent executor verification before reserving.
func (a TargetHandoffDomainAdmission) Digest(key ActivationKey) (string, bool) {
	if !a.Valid(key) {
		return "", false
	}
	b, err := json.Marshal(a)
	if err != nil {
		return "", false
	}
	h := sha256.New()
	_, _ = h.Write([]byte("opsview:saas:target-domain-admission:v1\x00" + key.Principal + "\x00"))
	_, _ = h.Write(b)
	return hex.EncodeToString(h.Sum(nil)), true
}
