package saasintegration

import (
	"slices"
	"testing"
)

const handoffDomainVectorSHA = "63989cac6157e7a08b21730d1f61f6c891243e609225bcee9904564e854df0c4"

func TestHandoffDomainsVector(t *testing.T) {
	manifest := HandoffDomainManifest{Schema: 1, Primary: "main.example.test", Generation: 8, Domains: []HandoffDomainEntry{
		{Domain: "a.example.test", Version: 2, RedirectHTTP: true},
		{Domain: "b.example.test", Version: 5},
	}}
	if digest, ok := manifest.Digest(); !ok || digest != handoffDomainVectorSHA {
		t.Fatalf("domain manifest changed from the shared vector: %s", digest)
	}
	for _, change := range []func(*HandoffDomainManifest){
		func(m *HandoffDomainManifest) { m.Schema = 2 },
		func(m *HandoffDomainManifest) { m.Domains[1].Domain = m.Domains[0].Domain },
		func(m *HandoffDomainManifest) { m.Domains[1].Domain = m.Primary },
		func(m *HandoffDomainManifest) { m.Domains[1].Domain = "a.example.test:443" },
		func(m *HandoffDomainManifest) { m.Domains[1].Domain = "A.example.test" },
		func(m *HandoffDomainManifest) { m.Domains[1].Version = m.Generation + 1 },
		func(m *HandoffDomainManifest) { slices.Reverse(m.Domains) },
		func(m *HandoffDomainManifest) { m.Domains = nil },
	} {
		changed := manifest
		changed.Domains = slices.Clone(manifest.Domains)
		change(&changed)
		if digest, ok := changed.Digest(); ok || digest != "" {
			t.Fatalf("noncanonical manifest accepted: %+v", changed)
		}
	}
	manifest.Domains[0].RedirectHTTP = false
	if digest, ok := manifest.Digest(); !ok || digest == handoffDomainVectorSHA {
		t.Fatal("redirect policy did not change the digest")
	}
}
