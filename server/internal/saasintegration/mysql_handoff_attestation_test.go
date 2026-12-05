package saasintegration

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestMySQLHandoffV2WireVector(t *testing.T) {
	// This public vector is mirrored in the SaaS deployment client.
	raw, err := os.ReadFile("testdata/mysql-handoff-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Public      string                  `json:"public_key"`
		SQLite      string                  `json:"sqlite_bytes"`
		Dump        string                  `json:"dump_bytes"`
		Attestation MySQLHandoffAttestation `json:"attestation"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	key, err := base64.RawURLEncoding.DecodeString(fixture.Public)
	if err != nil || !fixture.Attestation.Verify(key) {
		t.Fatal("fixture is not compatible with the v2 signature")
	}
	signingFixture := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, ed25519.SeedSize))
	if actual, err := fixture.Attestation.Sign(signingFixture); err != nil || actual != fixture.Attestation {
		t.Fatal("node signing changed relative to the SaaS wire contract", err)
	}
	var companion, dump strings.Builder
	if err := fixture.Attestation.ReceiveMySQLHandoffPayload(t.Context(), key, strings.NewReader(fixture.SQLite+fixture.Dump), &companion, &dump); err != nil ||
		companion.String() != fixture.SQLite || dump.String() != fixture.Dump {
		t.Fatal("node receive changed relative to the signed framing", err)
	}
	withDomains := fixture.Attestation.MySQLHandoffClaim
	withDomains.DomainsSHA = handoffDomainVectorSHA
	attested, err := withDomains.Sign(signingFixture)
	if err != nil || !attested.Verify(key) {
		t.Fatal("domain-bound MySQL seal could not be verified", err)
	}
	k := ActivationKey{Node: attested.TargetNode, Site: attested.Site, Request: attested.TargetRequest, Principal: strings.Repeat("a", 32)}
	if !(TargetHandoffSpec{ResourceVersion: 1, MySQL: fixture.Attestation}).Valid(k) ||
		(TargetHandoffSpec{ResourceVersion: 1, MySQL: attested}).Valid(k) {
		t.Fatal("the legacy target admitted a seal requiring alias installation or rejected the old format")
	}
	sqlite, err := withDomains.HandoffClaim.Sign(signingFixture)
	if err != nil || !sqlite.Verify(key) || (TargetHandoffSpec{ResourceVersion: 1, Attestation: sqlite}).Valid(k) {
		t.Fatal("domain-bound SQLite seal was invalid or passed the legacy target", err)
	}
	sqlite.DomainsSHA, attested.DomainsSHA = "", ""
	if sqlite.Verify(key) || attested.Verify(key) {
		t.Fatal("a domain-bound seal could be downgraded to the legacy format")
	}
}
