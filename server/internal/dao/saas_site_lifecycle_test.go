package dao

import (
	"errors"
	"strings"
	"testing"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
	"opsview/internal/security"
)

func TestSaaSSiteLifecycleCancellationKeepsHistoryAndReleasesOnlyItsHold(t *testing.T) {
	ctx := t.Context()
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.DB.Close()
	site := model.Resource{Kind: "site", Name: "lifecycle.example", Status: "stopped", Config: model.Config{
		"type": "static", "tls": true, "disabled": true, "configHash": strings.Repeat("a", 64),
	}}
	if err := store.Create(&site); err != nil {
		t.Fatal(err)
	}
	grant := api.ProvisionGrant{Fingerprint: strings.Repeat("b", 64), Expires: 2100000000}
	owner := api.ActivationKey{Node: security.ID(), Principal: security.ID(), Site: security.ID(), Request: security.ID()}
	yes, no := func() bool { return true }, func() bool { return false }
	manifest := strings.Repeat("c", 64)
	in := api.ActivationSpec{ResourceVersion: site.Revision, Candidate: security.ID(), Manifest: manifest}
	at, err := store.SubmitSaaSActivation(ctx, owner, in, site.ID, grant, "fixture", yes)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Claim(); err != nil {
		t.Fatal(err)
	}
	if err := store.CompleteSaaSActivation(ctx, owner, site.ID, at.Task, manifest, strings.Repeat("d", 64), yes); err != nil {
		t.Fatal(err)
	}
	policyKey := owner
	policyKey.Request = security.ID()
	spec := api.SiteLifecycleSpec{SiteRecycleBaseline: api.SiteRecycleBaseline{
		Stopped: api.SitePolicySpec{ResourceVersion: site.Revision + 1, PolicyVersion: 1, Installed: owner.Request, Mode: "disabled"}, Manifest: manifest,
	}}
	stopped, err := store.SubmitSitePolicy(ctx, policyKey, site.ID, spec.Stopped, grant, "fixture", yes)
	if err != nil {
		t.Fatal(err)
	}
	task, op, err := store.Claim()
	if err != nil || task.ID != stopped.Task {
		t.Fatal(task, err)
	}
	if err := store.CompleteSitePolicy(ctx, policyKey, task, op, 2, strings.Repeat("e", 64), yes); err != nil {
		t.Fatal(err)
	}
	spec.Stopped.PolicyVersion = 2
	recycle := owner
	recycle.Request = security.ID()
	confirm := func(k api.ActivationKey) string {
		t.Helper()
		_, baseline, err := store.SiteLifecycleBaseline(ctx, k, site.ID, api.SiteRecycleScope, spec)
		if err != nil {
			t.Fatal(err)
		}
		token, err := store.IssueSiteLifecycleConfirmation(ctx, k, site.ID, api.SiteRecycleScope, spec, baseline, yes)
		if err != nil {
			t.Fatal(err)
		}
		return token.Confirmation
	}
	token := confirm(recycle)
	repeatKey := recycle
	repeatKey.Request = security.ID()
	oldToken := confirm(repeatKey)
	first, err := store.SubmitSiteLifecycle(ctx, recycle, site.ID, api.SiteRecycleScope, spec, token, grant, "fixture", yes)
	if err != nil || !first.CanCancel {
		t.Fatal(first, err)
	}
	if _, err := store.CancelSiteLifecycle(ctx, recycle, site.ID, api.SiteRecycleScope, "fixture", no); !errors.Is(err, api.ErrActivationDenied) {
		t.Fatalf("cancel bypassed auth: %v", err)
	}
	if err := fenceSaaSSiteLifecycle(ctx, store.DB, site.ID); !errors.Is(err, api.ErrActivationBusy) {
		t.Fatalf("failed cancellation released the site: %v", err)
	}
	cancelled, err := store.CancelSiteLifecycle(ctx, recycle, site.ID, api.SiteRecycleScope, "fixture", yes)
	if err != nil || first.Task != cancelled.Task || cancelled.State != "cancelled" || cancelled.CanCancel {
		t.Fatal(cancelled, err)
	}
	if duplicate, err := store.CancelSiteLifecycle(ctx, recycle, site.ID, api.SiteRecycleScope, "fixture", yes); err != nil || duplicate.Task != first.Task {
		t.Fatal(duplicate, err)
	}
	if duplicate, err := store.SubmitSiteLifecycle(ctx, recycle, site.ID, api.SiteRecycleScope, spec, token, grant, "fixture", yes); err != nil || duplicate.Task != first.Task || duplicate.State != "cancelled" {
		t.Fatal(duplicate, err)
	}
	if _, err := store.SubmitSiteLifecycle(ctx, repeatKey, site.ID, api.SiteRecycleScope, spec, oldToken, grant, "fixture", yes); !errors.Is(err, api.ErrActivationConflict) {
		t.Fatalf("preflight from before cancellation remained usable: %v", err)
	}
	second, err := store.SubmitSiteLifecycle(ctx, repeatKey, site.ID, api.SiteRecycleScope, spec, confirm(repeatKey), grant, "fixture", yes)
	if err != nil || second.Task == first.Task {
		t.Fatal(second, err)
	}
	if _, err := store.CancelSiteLifecycle(ctx, recycle, site.ID, api.SiteRecycleScope, "fixture", yes); err != nil {
		t.Fatal(err)
	}
	if err := fenceSaaSSiteLifecycle(ctx, store.DB, site.ID); !errors.Is(err, api.ErrActivationBusy) {
		t.Fatalf("history released a different task's hold: %v", err)
	}
}
