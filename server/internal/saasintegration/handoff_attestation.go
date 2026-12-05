package saasintegration

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"time"

	"opsview/internal/saasruntime"
)

// HandoffClaim binds the exact portable state to one destination operation.
// It proves a source seal only; it does not prove physical source retirement.
type HandoffClaim struct {
	SourceNode    string                          `json:"source_node_id"`
	Site          string                          `json:"site_id"`
	SourceRequest string                          `json:"source_request_id"`
	TargetNode    string                          `json:"target_node_id"`
	TargetRequest string                          `json:"target_request_id"`
	Recycle       string                          `json:"recycle_request_id"`
	Archive       string                          `json:"archive_sha256"`
	Entrance      string                          `json:"entrance_sha256"`
	SourceVersion int                             `json:"source_resource_version"`
	Release       string                          `json:"source_installed_revision"`
	Manifest      string                          `json:"source_manifest_sha256"`
	Payload       saasruntime.PortableSQLiteState `json:"sqlite"`
	SealedAt      string                          `json:"sealed_at"`
	DomainsSHA    string                          `json:"domains_sha256,omitempty"`
}

type HandoffAttestation struct {
	HandoffClaim
	Signature string `json:"signature"`
}

func (c HandoffClaim) Valid() bool {
	for _, id := range []string{c.SourceNode, c.Site, c.SourceRequest, c.Recycle, c.Release, c.TargetNode, c.TargetRequest} {
		if !idPattern.MatchString(id) {
			return false
		}
	}
	if c.SourceNode == c.TargetNode || c.SourceRequest == c.Recycle || c.SourceRequest == c.Release || c.Recycle == c.Release ||
		c.TargetRequest == c.SourceRequest || c.TargetRequest == c.Recycle || c.TargetRequest == c.Release ||
		c.SourceVersion < 1 || c.SourceVersion >= 2000000000 ||
		c.DomainsSHA != "" && !certPattern.MatchString(c.DomainsSHA) {
		return false
	}
	for _, digest := range []string{c.Archive, c.Entrance, c.Manifest, c.Payload.SHA256} {
		if !certPattern.MatchString(digest) {
			return false
		}
	}
	ts, err := time.Parse(time.RFC3339Nano, c.SealedAt)
	return err == nil && !ts.IsZero() && ts.UTC().Format(time.RFC3339Nano) == c.SealedAt &&
		c.Payload.Format == 1 && c.Payload.Site == c.Site && c.Payload.Bytes > 0 && c.Payload.Bytes <= saasruntime.MaxPortableSQLiteStateBytes
}

func (c HandoffClaim) signedBytes() []byte {
	// Explicit purpose/version, followed by deterministic JSON for a fixed
	// Go struct. The private-signing and verification sides use this type;
	// the SaaS intermediary transfers the signed claim without signing it.
	b, _ := json.Marshal(c)
	purpose := "opsview:saas:source-sqlite-seal:v1\x00"
	if c.DomainsSHA != "" {
		purpose = "opsview:saas:source-sqlite-seal-with-domains:v1\x00"
	}
	return append([]byte(purpose), b...)
}

func (c HandoffClaim) Sign(key ed25519.PrivateKey) (HandoffAttestation, error) {
	if !c.Valid() || len(key) != ed25519.PrivateKeySize {
		return HandoffAttestation{}, ErrActivationConflict
	}
	return HandoffAttestation{HandoffClaim: c, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, c.signedBytes()))}, nil
}

func (a HandoffAttestation) HasCanonicalSignature() bool {
	b, err := base64.RawURLEncoding.Strict().DecodeString(a.Signature)
	return err == nil && len(b) == ed25519.SignatureSize && base64.RawURLEncoding.EncodeToString(b) == a.Signature
}

func (a HandoffAttestation) Verify(key ed25519.PublicKey) bool {
	if !a.HandoffClaim.Valid() || !a.HasCanonicalSignature() || len(key) != ed25519.PublicKeySize {
		return false
	}
	b, _ := base64.RawURLEncoding.Strict().DecodeString(a.Signature)
	return ed25519.Verify(key, a.HandoffClaim.signedBytes(), b)
}
