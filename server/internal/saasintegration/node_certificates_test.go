package saasintegration

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

type certificateProvisionFixture struct {
	ProvisionBackend
	owned []string
}

func (b certificateProvisionFixture) List(_ context.Context, _ ProvisionKey, _ string, limit int) ([]string, error) {
	return b.owned[:min(len(b.owned), limit)], nil
}

func (b certificateProvisionFixture) Resolve(_ context.Context, k ProvisionKey) (string, error) {
	return k.Site, nil
}

func TestCertificateSummarySeparatesExpiryAndIncompleteInventory(t *testing.T) {
	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	expiry := func(in time.Duration) *ManagedSite {
		return &ManagedSite{TLS: true, TLSNotAfter: now.Add(in).Format(time.RFC3339)}
	}
	read := map[string]*ManagedSite{"a": expiry(0), "b": expiry(30 * 24 * time.Hour), "c": expiry(30*24*time.Hour + time.Second), "d": {},
		"e": {TLS: true}, "f": {TLS: true, Lifecycle: "recycle_recorded"}}
	client := access{ManagedSites: map[string]string{"a": "a", "b": "b", "c": "c", "d": "d", "e": "e", "f": "f"}}
	cfg := Config{ReadManagedSite: func(_ context.Context, id string) (*ManagedSite, error) { return read[id], nil }}
	got := nodeCertificateSummary(t.Context(), cfg, "node", client, now)
	if want := (NodeCertificateSummary{State: "complete", Expired: 1, DueSoon: 1, Later: 1, Missing: 1, Unknown: 1}); *got != want {
		t.Fatalf("summary = %+v; want %+v", *got, want)
	}
	var ids []string
	for i := 0; i <= nodeCertificateReadLimit; i++ {
		ids = append(ids, fmt.Sprintf("%032x", i))
	}
	client = access{ProvisionAutoEnroll: true}
	cfg.Provision, cfg.provisionSlots = certificateProvisionFixture{owned: ids}, make(chan struct{}, 1)
	cfg.ReadManagedSite = func(_ context.Context, _ string) (*ManagedSite, error) { return expiry(0), nil }
	got = nodeCertificateSummary(t.Context(), cfg, "node", client, now)
	if want := (NodeCertificateSummary{State: "limited", Expired: nodeCertificateReadLimit}); *got != want {
		t.Fatalf("summary = %+v; want %+v", *got, want)
	}
	cfg.ReadManagedSite = func(_ context.Context, id string) (*ManagedSite, error) {
		if id == ids[1] {
			return nil, errors.New("fixture read failed")
		}
		return expiry(0), nil
	}
	got = nodeCertificateSummary(t.Context(), cfg, "node", client, now)
	if want := (NodeCertificateSummary{State: "unavailable"}); *got != want {
		t.Fatalf("partial failed read reported usable counts: %+v", *got)
	}
}
