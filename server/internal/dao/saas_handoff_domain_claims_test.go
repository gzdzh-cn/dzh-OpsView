package dao

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
	"opsview/internal/security"
)

func TestSaaSHandoffDomainClaimsProtectAllNames(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.DB.Close() })
	nginx := model.Resource{Kind: "instance", Name: "nginx", Status: "ready", Config: model.Config{"software": "nginx", "mode": "native", "port": 80}}
	if err := s.Create(&nginx); err != nil {
		t.Fatal(err)
	}
	key := api.ActivationKey{Node: security.ID(), Principal: security.ID(), Site: security.ID(), Request: security.ID()}
	in := api.TargetHandoffDomainInput{SiteExpiresAt: time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339Nano),
		Source: security.ID(), Archive: strings.Repeat("a", 64), Release: strings.Repeat("b", 64), Bytes: 1024,
		Domains: api.HandoffDomainManifest{Schema: 1, Primary: "primary.example.test", Generation: 4, Domains: []api.HandoffDomainEntry{
			{Domain: "alternate.example.test", Version: 2, RedirectHTTP: true},
			{Domain: "last.example.test", Version: 4},
		}},
	}
	in.DomainsSHA, _ = in.Domains.Digest()
	taken := func(c model.Config, _ int, want string) (bool, bool) {
		for _, host := range strings.Fields(c.String("domains")) {
			if h, _, e := net.SplitHostPort(host); e == nil {
				host = h
			}
			if host == want || strings.HasPrefix(host, "*.") && strings.HasSuffix(want, host[1:]) {
				return true, true
			}
		}
		return false, true
	}
	allow := func() bool { return true }
	reserve := func(k api.ActivationKey, in api.TargetHandoffDomainInput, rev int, auth func() bool) error {
		return s.ReserveSaaSHandoffDomains(ctx, k, nginx.ID, rev, in, strings.Repeat("d", 64), "", "fixture", taken, auth)
	}
	other := key
	other.Site, other.Request = security.ID(), security.ID()
	n := 0
	if err := reserve(key, in, 1, func() bool { n++; return n == 1 }); !errors.Is(err, api.ErrActivationDenied) {
		t.Fatalf("authorization changed during reservation: %v", err)
	}
	panel := model.Resource{Kind: "site", Name: "original", Status: "ready", Config: model.Config{"domains": "last.example.test:8080"}}
	if err := s.Create(&panel); err != nil {
		t.Fatal(err)
	}
	if err := reserve(key, in, 1, allow); !errors.Is(err, api.ErrDomainTaken) {
		t.Fatalf("last alias already in use: %v", err)
	}
	// A failure on the last alias must not take the first names.
	free := model.Resource{Kind: "site", Name: "free", Status: "ready", Config: model.Config{"domains": "primary.example.test"}}
	if err := s.Create(&free); err != nil {
		t.Fatalf("earlier name claimed after failed reservation: %v", err)
	}
	panel.Config["domains"], free.Config["domains"] = "unrelated.example.test", "unrelated.example.org"
	for _, r := range []*model.Resource{&panel, &free} {
		if err := s.Update(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := reserve(key, in, 2, allow); !errors.Is(err, api.ErrProvisionPreflight) {
		t.Fatalf("stale Nginx revision: %v", err)
	}
	// Concurrent claims by two site owners may not split the inventory.
	results := make(chan error, 2)
	for _, k := range []api.ActivationKey{key, other} {
		go func() { results <- reserve(k, in, 1, allow) }()
	}
	granted := 0
	for range 2 {
		switch err := <-results; {
		case err == nil:
			granted++
		case errors.Is(err, api.ErrDomainTaken):
		default:
			t.Fatalf("competing claim: %v", err)
		}
	}
	if granted != 1 {
		t.Fatalf("wanted one winning request, got %d", granted)
	}
	var owner string
	if err := s.DB.QueryRow(`SELECT site_id FROM saas_target_handoff_domain_claims`).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	if owner == other.Site {
		key, other = other, key
	}
	if err := s.DB.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := reserve(key, in, 1, allow); err != nil {
		t.Fatalf("original replay after restart: %v", err)
	}
	readAllowed := func(spec api.TargetHandoffDomainInput, mysql string) bool {
		return mysql == "" && spec.DomainsSHA == in.DomainsSHA && spec.Archive == in.Archive
	}
	got, err := s.ReadSaaSHandoffDomainReservation(ctx, key, readAllowed)
	if err != nil || !got.Valid(key, in) || got.ProofSHA != strings.Repeat("d", 64) {
		t.Fatalf("readback did not preserve the original reservation after restart: %+v %v", got, err)
	}
	wrongOwner := key
	wrongOwner.Principal = security.ID()
	if _, err := s.ReadSaaSHandoffDomainReservation(ctx, wrongOwner, readAllowed); !errors.Is(err, api.ErrActivationMissing) {
		t.Fatalf("cross-principal reservation readback: %v", err)
	}
	if err := s.ReserveSaaSHandoffDomains(ctx, key, nginx.ID, 1, in, strings.Repeat("e", 64), "", "fixture", taken, allow); !errors.Is(err, api.ErrActivationConflict) {
		t.Fatalf("changed signed proof matched the original claim: %v", err)
	}
	changed := in
	changed.Archive = strings.Repeat("c", 64)
	if err := reserve(key, changed, 1, allow); !errors.Is(err, api.ErrActivationConflict) {
		t.Fatalf("modified original request: %v", err)
	}
	for _, name := range []string{"primary.example.test", "alternate.example.test:8080", "*.example.test"} {
		err := s.Update(&model.Resource{ID: panel.ID, Kind: "site", Name: panel.Name, Revision: panel.Revision,
			Config: model.Config{"domains": name}})
		if !errors.Is(err, api.ErrDomainTaken) {
			t.Fatalf("panel edit overlapped %q: %v", name, err)
		}
	}
	tx, err := s.DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.checkSaaSRegisteredAuthority(ctx, tx, 80, "last.example.test", panel.ID, taken); !errors.Is(err, api.ErrProvisionConflict) {
		t.Fatalf("registered authority allowed alias mutation: %v", err)
	}
	_ = tx.Rollback()
	if available, err := s.IsAvailableSaaSManualBinding(ctx, key.Site, panel.ID); err != nil || available {
		t.Fatalf("manual binding reused target site: %v %v", available, err)
	}
	if domain, err := s.CheckFreshSaaSHandoffDomains(ctx, other, nginx.ID, 1, in.Domains, taken); domain != in.Domains.Primary || !errors.Is(err, api.ErrDomainTaken) {
		t.Fatalf("fresh preflight ignored existing reservation: %q %v", domain, err)
	}
	if _, err := s.Enqueue(model.Operation{Name: "instance.uninstall", Resource: nginx}); err == nil ||
		!strings.Contains(err.Error(), in.Domains.Primary+"（SaaS 交接）") {
		t.Fatalf("uninstall ignored the pending SaaS handoff: %v", err)
	}
	pk := api.ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site, Request: security.ID()}
	spec := api.ProvisionSpec{Domain: "elsewhere.example.net", Name: "fixture", Bytes: 64}
	token, _, err := s.IssueSaaSProvision(ctx, pk, spec, nginx.ID, nginx.Revision, 0, allow)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SubmitSaaSProvision(ctx, pk, spec, token, api.ProvisionGrant{}, "fixture", allow, taken); !errors.Is(err, api.ErrProvisionConflict) {
		t.Fatalf("regular provisioning reused target site: %v", err)
	}
	var claims, names, audits int
	if err := s.DB.QueryRow(`SELECT (SELECT count(*) FROM saas_target_handoff_domain_claims),
 (SELECT count(*) FROM saas_target_handoff_domain_names), (SELECT count(*) FROM audit WHERE action='saas.handoff.target.domains.reserve')`).
		Scan(&claims, &names, &audits); err != nil || claims != 1 || names != 3 || audits != 1 {
		t.Fatalf("unexpected claims/names/audit: %d %d %d %v", claims, names, audits, err)
	}
	if _, err := s.DB.Exec("DELETE FROM saas_target_handoff_domain_names WHERE domain=?", in.Domains.Primary); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReadSaaSHandoffDomainReservation(ctx, key, readAllowed); !errors.Is(err, api.ErrActivationConflict) {
		t.Fatalf("incomplete registry produced a reservation receipt: %v", err)
	}
}
