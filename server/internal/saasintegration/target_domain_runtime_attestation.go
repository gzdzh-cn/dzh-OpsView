package saasintegration

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"time"
)

// TargetDomainRuntimeEvidence binds a live disabled site to exactly one sealed
// source and one installation. Source retirement pins this immutable portion
// before touching Nginx; a repeat observation may refresh its timestamp.
type TargetDomainRuntimeEvidence struct {
	Source HandoffClaim             `json:"source"`
	Spec   TargetDomainRuntimeSpec  `json:"installation"`
	Proof  TargetDomainRuntimeProof `json:"proof"`
	Task   string                   `json:"target_task_id"`
}

func (e TargetDomainRuntimeEvidence) Valid() bool {
	s := e.Source
	if !s.Valid() || s.DomainsSHA == "" || !e.Spec.Valid() || !idPattern.MatchString(e.Task) ||
		e.Spec.Manifest != s.Manifest || e.Proof.Domains != s.DomainsSHA || e.Proof.Ingress == s.Entrance {
		return false
	}
	// The source claim fixes the site and target request. The principal is
	// node-local and is independently checked when the target issues proof.
	return e.Proof.Revision == s.TargetRequest &&
		e.Proof.Valid(ActivationKey{Node: s.TargetNode, Site: s.Site, Request: s.TargetRequest})
}

type TargetDomainRuntimeAttestation struct {
	TargetDomainRuntimeEvidence
	ObservedAt string `json:"observed_at"`
	Signature  string `json:"signature"`
}

func (a TargetDomainRuntimeAttestation) signedBytes() []byte {
	msg, _ := json.Marshal(struct {
		TargetDomainRuntimeEvidence
		ObservedAt string `json:"observed_at"`
	}{a.TargetDomainRuntimeEvidence, a.ObservedAt})
	return append([]byte("opsview:saas:target-domain-runtime-disabled:v1\x00"), msg...)
}

func (a TargetDomainRuntimeAttestation) parsedSignature() ([]byte, bool) {
	sig, err := base64.RawURLEncoding.Strict().DecodeString(a.Signature)
	valid := err == nil && len(sig) == ed25519.SignatureSize && base64.RawURLEncoding.EncodeToString(sig) == a.Signature
	return sig, valid
}

func (a TargetDomainRuntimeAttestation) Fresh(now time.Time) bool {
	stamp, err := time.Parse(time.RFC3339Nano, a.ObservedAt)
	return err == nil && !stamp.IsZero() && stamp.UTC().Format(time.RFC3339Nano) == a.ObservedAt &&
		!stamp.After(now.Add(15*time.Second)) && stamp.After(now.Add(-5*time.Minute))
}

func (a TargetDomainRuntimeAttestation) Valid(now time.Time) bool {
	_, valid := a.parsedSignature()
	return valid && a.TargetDomainRuntimeEvidence.Valid() && a.Fresh(now)
}

func (e TargetDomainRuntimeEvidence) Sign(key ed25519.PrivateKey, now time.Time) (TargetDomainRuntimeAttestation, error) {
	if !e.Valid() || len(key) != ed25519.PrivateKeySize || now.IsZero() {
		return TargetDomainRuntimeAttestation{}, ErrActivationConflict
	}
	a := TargetDomainRuntimeAttestation{TargetDomainRuntimeEvidence: e, ObservedAt: now.UTC().Format(time.RFC3339Nano)}
	a.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, a.signedBytes()))
	return a, nil
}

func (a TargetDomainRuntimeAttestation) Verify(key ed25519.PublicKey, now time.Time) bool {
	sig, valid := a.parsedSignature()
	return valid && a.TargetDomainRuntimeEvidence.Valid() && a.Fresh(now) && len(key) == ed25519.PublicKeySize &&
		ed25519.Verify(key, a.signedBytes(), sig)
}
