package dao

import (
	"errors"
	"strings"
	"testing"
	"time"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
	"opsview/internal/security"
)

func TestSaaSAliasReservationsFenceSiteAndAuthorityAcrossRestart(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.DB.Close() })
	allow := func() bool { return true }
	deny := func() bool { return false }
	taken := func(config model.Config, _ int, host string) (bool, bool) {
		return config.String("domains") == host, true
	}
	manifest := strings.Repeat("b", 64)

	activate := func(domain string) (model.Resource, api.ActivationKey, api.SiteAliasChange) {
		t.Helper()
		site := model.Resource{Kind: "site", Name: domain, Status: "stopped", Config: model.Config{
			"type": "static", "tls": true, "disabled": true, "domains": domain, "configHash": strings.Repeat("a", 64)}}
		if err := s.Create(&site); err != nil {
			t.Fatal(err)
		}
		active := api.ActivationKey{Node: security.ID(), Principal: security.ID(), Site: security.ID(), Request: security.ID()}
		rec, err := s.SubmitSaaSActivation(ctx, active, api.ActivationSpec{ResourceVersion: site.Revision, Candidate: security.ID(), Manifest: manifest},
			site.ID, api.ProvisionGrant{Fingerprint: strings.Repeat("1", 64), Expires: 2000000000}, "fixture", allow)
		if err != nil {
			t.Fatal(err)
		}
		task, _, err := s.Claim()
		if err != nil || task.ID != rec.Task {
			t.Fatalf("claim: %+v %v", task, err)
		}
		if err = s.CompleteSaaSActivation(ctx, active, site.ID, task.ID, manifest, strings.Repeat("c", 64), allow); err != nil {
			t.Fatal(err)
		}
		alias := api.SiteAliasChange{Version: site.Revision + 1, Active: active.Request, Manifest: manifest, Domain: "alternate.example.test", RedirectHTTP: true}
		req := active
		req.Request = security.ID()
		return site, req, alias
	}

	site, req, spec := activate("first.example.test")
	other, otherReq, otherSpec := activate("second.example.test")
	grant := api.ProvisionGrant{Fingerprint: strings.Repeat("1", 64), Expires: 2000000000}
	reserve := func(resource string, key api.ActivationKey, in api.SiteAliasChange, authorized func() bool) (api.SiteAliasReservation, error) {
		t.Helper()
		return s.SubmitSaaSSiteAlias(ctx, key, resource, in, grant, "fixture", taken, authorized)
	}
	if base, err := s.CheckSaaSSiteAliasBaseline(ctx, req, site.ID, spec, taken); err != nil || base.ID != site.ID {
		t.Fatalf("read-only preflight: %+v %v", base, err)
	}
	if _, err := s.SaaSSiteAliasRequest(ctx, req, site.ID); !errors.Is(err, api.ErrActivationMissing) {
		t.Fatalf("preflight created a reservation: %v", err)
	}
	if _, err := reserve(site.ID, req, spec, deny); !errors.Is(err, api.ErrActivationDenied) {
		t.Fatalf("revoked request: %v", err)
	}
	stale := spec
	stale.Version--
	if _, err := reserve(site.ID, req, stale, allow); !errors.Is(err, api.ErrActivationConflict) {
		t.Fatalf("stale version: %v", err)
	}
	if got, err := reserve(site.ID, req, spec, allow); err != nil || got.Canonical != "first.example.test" || got.State != "queued" || !got.CanCancel {
		t.Fatalf("reserve: %+v %v", got, err)
	}
	if _, err = reserve(other.ID, otherReq, otherSpec, allow); !errors.Is(err, api.ErrDomainTaken) {
		t.Fatalf("second site could reserve same authority: %v", err)
	}
	for _, binding := range []string{"alternate.example.test:8080", "*.example.test"} {
		foreign := model.Resource{Kind: "site", Name: binding, Status: "ready", Config: model.Config{"domains": binding}}
		if err := s.Create(&foreign); !errors.Is(err, api.ErrDomainTaken) {
			t.Fatalf("panel admitted %q overlapping reservation: %v", binding, err)
		}
	}
	if err := s.Delete(site.ID); !errors.Is(err, api.ErrActivationBusy) {
		t.Fatalf("panel removed site with unresolved alias: %v", err)
	}
	rec, err := s.SaaSSiteAliasRequest(ctx, req, site.ID)
	if err != nil {
		t.Fatal(err)
	}
	task, op, err := s.Claim()
	if err != nil || task.ID != rec.Task {
		t.Fatalf("claim: %+v %v", task, err)
	}
	if got, err := s.ValidateSaaSSiteAliasTask(ctx, req, task, op, taken); err != nil || got.CanCancel || got.State != "running" {
		t.Fatalf("validate claim: %+v %v", got, err)
	}
	if _, err := s.CancelSaaSSiteAlias(ctx, req, site.ID, "fixture", allow); !errors.Is(err, api.ErrActivationConflict) {
		t.Fatalf("cancel released already running ingress mutation: %v", err)
	}
	if err := s.Finish(task.ID, "interrupted", "fixture"); err != nil {
		t.Fatal(err)
	}
	// Restart must not discard an unconfirmed reservation.
	if err := s.DB.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaaSSiteAliasRequest(ctx, req, other.ID); !errors.Is(err, api.ErrActivationMissing) {
		t.Fatalf("cross-site lookup found request: %v", err)
	}
	if _, err := reserve(site.ID, req, spec, allow); err != nil {
		t.Fatalf("idempotent reservation after restart: %v", err)
	}
	changed := spec
	changed.RedirectHTTP = false
	if _, err := reserve(site.ID, req, changed, allow); !errors.Is(err, api.ErrActivationConflict) {
		t.Fatalf("request reused with different policy: %v", err)
	}
	revision := req
	revision.Request = security.ID()
	changed.Domain = "changed.example.test"
	if _, err := reserve(site.ID, revision, changed, allow); !errors.Is(err, api.ErrActivationBusy) {
		t.Fatalf("second operation on original site passed fence: %v", err)
	}
	otherSpec.Domain = "independent.example.test"
	otherPending, err := reserve(other.ID, otherReq, otherSpec, allow)
	if err != nil {
		t.Fatalf("unrelated site/authority was blocked: %v", err)
	}
	if _, err := s.ContinueSaaSSiteAlias(ctx, req, site.ID, grant, "fixture", taken, deny); !errors.Is(err, api.ErrActivationDenied) {
		t.Fatalf("revoked continuation: %v", err)
	}
	// Shared Nginx changes cannot be requeued while the other site has a task.
	if _, err := s.ContinueSaaSSiteAlias(ctx, req, site.ID, grant, "fixture", taken, allow); !errors.Is(err, api.ErrActivationBusy) {
		t.Fatalf("competing nginx task: %v", err)
	}
	// A process restart marks all queued jobs interrupted even if they
	// have never been claimed. That state must not strand the hostname.
	if _, err := s.DB.ExecContext(ctx, "UPDATE tasks SET state='interrupted' WHERE id=? AND state='queued'", otherPending.Task); err != nil {
		t.Fatal(err)
	}
	if got, err := s.SaaSSiteAliasRequest(ctx, otherReq, other.ID); err != nil || !got.CanCancel || !got.CanContinue {
		t.Fatalf("a queued alias interrupted by restart became stranded: %+v %v", got, err)
	}
	if got, err := s.CancelSaaSSiteAlias(ctx, otherReq, other.ID, "fixture", allow); err != nil || got.State != "cancelled" {
		t.Fatalf("cancel unclaimed: %+v %v", got, err)
	}
	if got, err := reserve(other.ID, otherReq, otherSpec, allow); err != nil || got.State != "cancelled" {
		t.Fatalf("replayed cancellation: %+v %v", got, err)
	}
	if got, err := s.ContinueSaaSSiteAlias(ctx, req, site.ID, grant, "fixture", taken, allow); err != nil || got.Task != task.ID || got.CanCancel || got.State != "queued" {
		t.Fatalf("continuation did not retain the original request: %+v %v", got, err)
	}
	if t2, op, err := s.Claim(); err != nil || t2.ID != task.ID || !op.Params.Bool("saasResume") {
		t.Fatalf("continuation did not enforce reconciliation: %+v %v", t2, err)
	}
	// Reservation is not a claim that any file was installed or an alias was public.
	var count int
	if err := s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM saas_site_alias_bindings").Scan(&count); err != nil || count != 0 {
		t.Fatalf("reservation exposed a binding: %d %v", count, err)
	}
	proof := api.SiteAliasObservation{ResultVersion: 1, Request: req.Request, PrimaryHash: strings.Repeat("c", 64), Active: spec.Active,
		Manifest: spec.Manifest, Domain: spec.Domain, RedirectHTTP: spec.RedirectHTTP, IngressHash: strings.Repeat("d", 64),
		CertificateHash: strings.Repeat("e", 64), CertificateEnd: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
	wrong := proof
	wrong.Manifest = strings.Repeat("f", 64)
	if err := s.CompleteSaaSSiteAlias(ctx, req, site.ID, task.ID, wrong, taken, allow); !errors.Is(err, api.ErrActivationConflict) {
		t.Fatalf("mismatched observed release: %v", err)
	}
	wrong = proof
	wrong.ResultVersion++
	if err := s.CompleteSaaSSiteAlias(ctx, req, site.ID, task.ID, wrong, taken, allow); !errors.Is(err, api.ErrActivationConflict) {
		t.Fatalf("completion trusted a different alias version: %v", err)
	}
	if err := s.CompleteSaaSSiteAlias(ctx, req, site.ID, task.ID, proof, taken, deny); !errors.Is(err, api.ErrActivationDenied) {
		t.Fatalf("revoked completion: %v", err)
	}
	if err := s.CompleteSaaSSiteAlias(ctx, req, site.ID, task.ID, proof, taken, allow); err != nil {
		t.Fatal(err)
	}
	got, err := s.SaaSSiteAliasRequest(ctx, req, site.ID)
	if err != nil || got.State != "recorded" || got.ResultVersion != 1 {
		t.Fatalf("binding was not recorded: %+v %v", got, err)
	}
	after, err := s.Resource(site.ID)
	if err != nil || after.Revision != spec.Version || after.Config.String("saasManagedRevision") != spec.Active ||
		after.Config.String("domains") != got.Canonical || after.Config.String("configHash") != proof.PrimaryHash {
		t.Fatalf("alias changed the primary runtime registration: %+v %v", after, err)
	}
	panelDelete := model.Operation{Name: "sites.delete", Params: model.Config{
		"items": []model.SiteDeleteItem{{ID: site.ID, Revision: spec.Version}},
	}}
	if _, err := s.Enqueue(panelDelete); !errors.Is(err, api.ErrActivationBusy) {
		t.Fatalf("panel delete could orphan installed ingress: %v", err)
	}
	deleteKey := req
	deleteKey.Request = security.ID()
	remove := spec
	remove.Previous, remove.Domain, remove.BindingVersion, remove.RedirectHTTP = spec.Domain, "", 1, false
	deletion, err := reserve(site.ID, deleteKey, remove, allow)
	if err != nil {
		t.Fatal(err)
	}
	if task, _, err := s.Claim(); err != nil || task.ID != deletion.Task {
		t.Fatalf("claim removal: %+v %v", task, err)
	}
	removed := api.SiteAliasObservation{ResultVersion: 2, Request: deleteKey.Request, PrimaryHash: proof.PrimaryHash, Active: proof.Active,
		Manifest: proof.Manifest, Previous: spec.Domain}
	if err := s.CompleteSaaSSiteAlias(ctx, deleteKey, site.ID, deletion.Task, removed, taken, allow); !errors.Is(err, api.ErrActivationConflict) {
		t.Fatalf("removal without observing the old entry gone: %v", err)
	}
	removed.PreviousRemoved = true
	if err := s.CompleteSaaSSiteAlias(ctx, deleteKey, site.ID, deletion.Task, removed, taken, allow); err != nil {
		t.Fatal(err)
	}
	readdKey := req
	readdKey.Request = security.ID()
	readd, err := reserve(site.ID, readdKey, spec, allow)
	if err != nil {
		t.Fatal(err)
	}
	if task, _, err := s.Claim(); err != nil || task.ID != readd.Task {
		t.Fatalf("claim readd: %+v %v", task, err)
	}
	proof.Request = readdKey.Request
	proof.ResultVersion = 3
	if err := s.CompleteSaaSSiteAlias(ctx, readdKey, site.ID, readd.Task, proof, taken, allow); err != nil {
		t.Fatal(err)
	}
	if got, err := s.SaaSSiteAliasRequest(ctx, readdKey, site.ID); err != nil || got.ResultVersion != 3 {
		t.Fatalf("readded binding reused a revision: %+v %v", got, err)
	}
	deleteKey.Request = security.ID()
	if _, err := reserve(site.ID, deleteKey, remove, allow); !errors.Is(err, api.ErrActivationConflict) {
		t.Fatalf("stale removal applied to a re-created alias: %v", err)
	}

}
