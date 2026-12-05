package dao

import (
	"errors"
	"strings"
	"testing"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/security"
)

func TestSaaSActivationFencesOriginalRequestAndBaseline(t *testing.T) {
	ctx := t.Context()
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.DB.Close()
	site := model.Resource{Kind: "site", Name: "activation.example", Status: "stopped", Config: model.Config{"type": "static", "tls": true, "disabled": true, "configHash": strings.Repeat("a", 64)}}
	if err := store.Create(&site); err != nil {
		t.Fatal(err)
	}
	grant := saasintegration.ProvisionGrant{Fingerprint: strings.Repeat("1", 64), Expires: 2000000000}
	yes := func() bool { return true }
	no := func() bool { return false }
	key := saasintegration.ActivationKey{Node: security.ID(), Principal: security.ID(), Site: security.ID(), Request: security.ID()}
	first := saasintegration.ActivationSpec{ResourceVersion: site.Revision, Candidate: security.ID(), Manifest: strings.Repeat("b", 64)}
	submit := func(k saasintegration.ActivationKey, spec saasintegration.ActivationSpec) (saasintegration.ActivationRecord, error) {
		return store.SubmitSaaSActivation(ctx, k, spec, site.ID, grant, "fixture", yes)
	}
	discard := key
	discard.Request = security.ID()
	unclaimed, err := submit(discard, first)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CancelSaaSActivation(ctx, discard, site.ID, "fixture", no); !errors.Is(err, saasintegration.ErrActivationDenied) {
		t.Fatalf("unauthorized cancel: %v", err)
	}
	if _, err := store.CancelSaaSActivation(ctx, discard, security.ID(), "fixture", yes); !errors.Is(err, saasintegration.ErrActivationMissing) {
		t.Fatalf("cross-site cancel: %v", err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		cancelled, err := store.CancelSaaSActivation(ctx, discard, site.ID, "fixture", yes)
		if err != nil || cancelled.Task != unclaimed.Task || cancelled.State != "cancelled" {
			t.Fatalf("did not preserve the original cancelled request: %+v %v", cancelled, err)
		}
		if duplicate, err := submit(discard, first); err != nil || duplicate != cancelled {
			t.Fatalf("duplicate submission recreated a cancelled task: %+v %v", duplicate, err)
		}
	}
	accepted, err := submit(key, first)
	if err != nil || accepted.State != "queued" {
		t.Fatalf("failed to persist original task: %+v %v", accepted, err)
	}
	if duplicate, err := submit(key, first); err != nil || duplicate != accepted {
		t.Fatalf("duplicate changed receipt: %+v %v", duplicate, err)
	}
	changed := first
	changed.Manifest = strings.Repeat("c", 64)
	if _, err := submit(key, changed); !errors.Is(err, saasintegration.ErrActivationConflict) {
		t.Fatalf("changed package accepted: %v", err)
	}
	foreign := key
	foreign.Principal = security.ID()
	if _, err := store.SaaSActivationStatus(ctx, foreign); !errors.Is(err, saasintegration.ErrActivationMissing) {
		t.Fatalf("wrong principal was able to read receipt: %v", err)
	}
	next := key
	next.Request = security.ID()
	if _, err := submit(next, first); !errors.Is(err, saasintegration.ErrActivationBusy) {
		t.Fatalf("second task could overtake first: %v", err)
	}
	task, _, err := store.Claim()
	if err != nil || task.ID != accepted.Task {
		t.Fatal("wrong task claimed", err)
	}
	if err := store.Finish(task.ID, "interrupted", "fixture interruption"); err != nil {
		t.Fatal(err)
	}
	if _, err := submit(next, first); !errors.Is(err, saasintegration.ErrActivationBusy) {
		t.Fatalf("unconfirmed original task was bypassed: %v", err)
	}
	if _, err := store.ContinueSaaSActivation(ctx, key, site.ID, grant, "fixture", no); !errors.Is(err, saasintegration.ErrActivationDenied) {
		t.Fatalf("revoked continuation accepted: %v", err)
	}
	resumed, err := store.ContinueSaaSActivation(ctx, key, site.ID, grant, "fixture", yes)
	if err != nil || resumed.Task != task.ID || !resumed.Started {
		t.Fatalf("did not resume original interrupted task: %+v, %v", resumed, err)
	}
	if _, err := store.CancelSaaSActivation(ctx, key, site.ID, "fixture", yes); !errors.Is(err, saasintegration.ErrActivationConflict) {
		t.Fatalf("requeued but previously claimed task was cancelled: %v", err)
	}
	task, op, err := store.Claim()
	if err != nil || !op.Params.Bool("saasResume") {
		t.Fatal("resumed task did not require reconciliation", err)
	}
	complete := func(k saasintegration.ActivationKey, manifest string, allow func() bool) error {
		return store.CompleteSaaSActivation(ctx, k, site.ID, task.ID, manifest, strings.Repeat("d", 64), allow)
	}
	if err := complete(key, first.Manifest, no); !errors.Is(err, saasintegration.ErrActivationDenied) {
		t.Fatalf("revoked completion committed: %v", err)
	}
	if err := complete(key, changed.Manifest, yes); !errors.Is(err, saasintegration.ErrActivationConflict) {
		t.Fatalf("wrong bytes committed: %v", err)
	}
	if err := complete(key, first.Manifest, yes); err != nil {
		t.Fatal(err)
	}
	meta, err := store.SaaSActivationStatus(ctx, key)
	if err != nil || meta.State != "recorded" || meta.ResourceVersion != site.Revision+1 {
		t.Fatalf("executor receipt metadata was not durable: %+v %v", meta, err)
	}
	if _, err := submit(next, first); !errors.Is(err, saasintegration.ErrActivationConflict) {
		t.Fatalf("stale baseline accepted: %v", err)
	}
	second := saasintegration.ActivationSpec{ResourceVersion: meta.ResourceVersion, Expected: key.Request, Candidate: security.ID(), Manifest: changed.Manifest}
	if _, err := submit(next, second); err != nil {
		t.Fatal(err)
	}
	if task, _, err = store.Claim(); err != nil {
		t.Fatal(err)
	}
	if err := complete(next, second.Manifest, yes); err != nil {
		t.Fatal(err)
	}
	rollback := next
	rollback.Request = security.ID()
	undo, err := submit(rollback, saasintegration.ActivationSpec{ResourceVersion: meta.ResourceVersion + 1, Expected: next.Request, Rollback: key.Request})
	if err != nil || undo.Manifest != first.Manifest {
		t.Fatalf("rollback did not bind original content: %+v %v", undo, err)
	}
}
