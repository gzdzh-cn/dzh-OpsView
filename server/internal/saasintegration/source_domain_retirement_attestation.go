package saasintegration

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"time"
)

// The source can issue this only after a fresh observation of its retired
// ingress. A disabled target receipt or a source seal cannot substitute.
type SourceDomainRetirementAttestation struct {
	Domain     TargetDomainRuntimeEvidence `json:"domain_installation"`
	RetiredAt  string                      `json:"retired_at"`
	ObservedAt string                      `json:"observed_at"`
	Signature  string                      `json:"signature"`
}

func (a SourceDomainRetirementAttestation) signedBytes() []byte {
	data, _ := json.Marshal(struct {
		Domain     TargetDomainRuntimeEvidence `json:"domain_installation"`
		RetiredAt  string                      `json:"retired_at"`
		ObservedAt string                      `json:"observed_at"`
	}{a.Domain, a.RetiredAt, a.ObservedAt})
	return append([]byte("opsview:saas:source-domain-retired:v1\x00"), data...)
}

func (a SourceDomainRetirementAttestation) validTimes(now time.Time) bool {
	sealed, sealErr := time.Parse(time.RFC3339Nano, a.Domain.Source.SealedAt)
	retired, retireErr := time.Parse(time.RFC3339Nano, a.RetiredAt)
	observed, observeErr := time.Parse(time.RFC3339Nano, a.ObservedAt)
	return sealErr == nil && retireErr == nil && observeErr == nil && retired.UTC().Format(time.RFC3339Nano) == a.RetiredAt &&
		!retired.Before(sealed) && !retired.After(observed) && observed.UTC().Format(time.RFC3339Nano) == a.ObservedAt &&
		!observed.After(now.Add(15*time.Second)) && observed.After(now.Add(-5*time.Minute))
}

func (a SourceDomainRetirementAttestation) signature() ([]byte, bool) {
	sig, err := base64.RawURLEncoding.Strict().DecodeString(a.Signature)
	return sig, err == nil && len(sig) == ed25519.SignatureSize && base64.RawURLEncoding.EncodeToString(sig) == a.Signature
}

func (a SourceDomainRetirementAttestation) Valid(now time.Time) bool {
	_, ok := a.signature()
	return ok && a.Domain.Valid() && a.validTimes(now)
}

func (a SourceDomainRetirementAttestation) Verify(pin ed25519.PublicKey, now time.Time) bool {
	sig, ok := a.signature()
	return ok && a.Domain.Valid() && a.validTimes(now) && len(pin) == ed25519.PublicKeySize &&
		ed25519.Verify(pin, a.signedBytes(), sig)
}

func (e TargetDomainRuntimeEvidence) SignSourceRetired(key ed25519.PrivateKey, retiredAt, now time.Time) (SourceDomainRetirementAttestation, error) {
	a := SourceDomainRetirementAttestation{Domain: e, RetiredAt: retiredAt.UTC().Format(time.RFC3339Nano), ObservedAt: now.UTC().Format(time.RFC3339Nano)}
	if len(key) != ed25519.PrivateKeySize || !e.Valid() || !a.validTimes(now) {
		return SourceDomainRetirementAttestation{}, ErrActivationConflict
	}
	a.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, a.signedBytes()))
	return a, nil
}
