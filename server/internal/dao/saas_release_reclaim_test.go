package dao

import (
	"errors"
	"strings"
	"testing"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
	"opsview/internal/security"
)

func TestReleaseReclaimRequiresEveryAliasRetiredAndPreservesOriginalTask(t *testing.T) {
	ctx := t.Context()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB.Close()
	site := model.Resource{Kind: "site", Name: "reclaim.example", Status: "stopped", Config: model.Config{"type": "static",
		"tls": true, "disabled": true, "configHash": strings.Repeat("a", 64)}}
	if err := s.Create(&site); err != nil {
		t.Fatal(err)
	}
	key := api.ActivationKey{Node: security.ID(), Principal: security.ID(), Site: security.ID(), Request: security.ID()}
	fresh := func() api.ActivationKey { k := key; k.Request = security.ID(); return k }
	yes := func() bool { return true }
	submit := func(k api.ActivationKey, version int, prev, manifest string) (api.ActivationRecord, error) {
		return s.SubmitSaaSActivation(ctx, k, api.ActivationSpec{ResourceVersion: version, Expected: prev, Candidate: security.ID(), Manifest: manifest},
			site.ID, api.ProvisionGrant{}, "fixture", yes)
	}
	publish := func(k api.ActivationKey, version int, prev, manifest string) {
		t.Helper()
		r, err := submit(k, version, prev, manifest)
		if err != nil {
			t.Fatal(err)
		}
		task, _, err := s.Claim()
		if err != nil || task.ID != r.Task {
			t.Fatalf("wrong task: %+v %v", task, err)
		}
		if err := s.CompleteSaaSActivation(ctx, k, site.ID, task.ID, manifest, strings.Repeat("a", 64), yes); err != nil {
			t.Fatal(err)
		}
	}
	oldManifest, activeManifest := strings.Repeat("b", 64), strings.Repeat("c", 64)
	alias, active := fresh(), fresh()
	publish(key, site.Revision, "", oldManifest)
	publish(alias, site.Revision+1, key.Request, oldManifest)
	publish(active, site.Revision+2, alias.Request, activeManifest)
	spec := api.ReleaseRetireSpec{Version: site.Revision + 3, Active: active.Request, Target: key.Request}
	retire := func(request api.ActivationKey, spec api.ReleaseRetireSpec) {
		t.Helper()
		b, err := s.ReleaseRetirementBaseline(ctx, request, site.ID, spec)
		if err != nil {
			t.Fatal(err)
		}
		p, err := s.IssueReleaseRetirement(ctx, request, site.ID, spec, b, yes)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.CommitReleaseRetirement(ctx, request, site.ID, spec, p.Confirmation, "fixture", b, yes); err != nil {
			t.Fatal(err)
		}
	}
	retire(fresh(), spec)
	r := fresh()
	if _, err := s.ReleaseReclaimBaseline(ctx, r, site.ID, spec); !errors.Is(err, api.ErrActivationConflict) {
		t.Fatalf("another unretired revision still uses the installed manifest: %v", err)
	}
	otherAlias := spec
	otherAlias.Target = alias.Request
	retire(fresh(), otherAlias)
	request := func(request api.ActivationKey) api.ReleaseReclaimReceipt {
		t.Helper()
		b, err := s.ReleaseReclaimBaseline(ctx, request, site.ID, spec)
		if err != nil {
			t.Fatal(err)
		}
		preview, err := s.IssueReleaseReclaim(ctx, request, site.ID, spec, b, yes)
		if err != nil {
			t.Fatal(err)
		}
		out, err := s.SubmitReleaseReclaim(ctx, request, site.ID, spec, preview.Confirmation, "fixture", api.ProvisionGrant{}, yes)
		if err != nil || !out.CanCancel || out.Manifest != oldManifest {
			t.Fatalf("incorrect task: %+v %v", out, err)
		}
		return out
	}
	cancellable := fresh()
	stop := request(cancellable)
	if cancelled, err := s.CancelReleaseReclaim(ctx, cancellable, site.ID, "fixture", yes); err != nil || cancelled.State != "cancelled" || cancelled.Task != stop.Task {
		t.Fatalf("could not cancel unclaimed task: %+v %v", cancelled, err)
	}
	receipt := request(r)
	if _, err := s.CancelReleaseReclaim(ctx, cancellable, site.ID, "fixture", yes); err != nil {
		t.Fatal(err)
	}
	task, _, err := s.Claim()
	if err != nil || task.ID != receipt.Task {
		t.Fatalf("should claim original task: %+v %v", task, err)
	}
	if _, err := s.CancelReleaseReclaim(ctx, r, site.ID, "fixture", yes); !errors.Is(err, api.ErrActivationConflict) {
		t.Fatalf("running task was cancellable: %v", err)
	}
	if err := s.Finish(task.ID, "interrupted", "fixture"); err != nil {
		t.Fatal(err)
	}
	if _, err := submit(fresh(), spec.Version, spec.Active, strings.Repeat("d", 64)); !errors.Is(err, api.ErrActivationBusy) {
		t.Fatalf("interrupted reclaim did not reserve the site: %v", err)
	}
	if err := fenceSaaSReleaseReclaim(ctx, s.DB, security.ID(), ""); err != nil {
		t.Fatalf("persistent hold leaked to another resource: %v", err)
	}
	resumed, err := s.ContinueReleaseReclaim(ctx, r, site.ID, "fixture", api.ProvisionGrant{}, yes)
	if err != nil || resumed.Task != task.ID || resumed.State != "queued" || resumed.CanCancel {
		t.Fatalf("did not resume the original task: %+v %v", resumed, err)
	}
	task, op, err := s.Claim()
	if err != nil || task.ID != receipt.Task {
		t.Fatalf("claim after interruption: %+v %v", task, err)
	}
	if err := s.CompleteReleaseReclaim(ctx, r, task, op, yes); err != nil {
		t.Fatal(err)
	}
	done, err := s.ReleaseReclaim(ctx, r, site.ID)
	if err != nil || done.State != "reclaimed" || done.ReclaimedAt == "" || done.Task != task.ID {
		t.Fatalf("lost completion receipt: %+v %v", done, err)
	}
	if _, err := submit(fresh(), spec.Version, spec.Active, oldManifest); !errors.Is(err, api.ErrActivationConflict) {
		t.Fatalf("removed manifest could be reused: %v", err)
	}
	if _, err := submit(fresh(), spec.Version, spec.Active, strings.Repeat("d", 64)); err != nil {
		t.Fatalf("new manifest was blocked after confirmed cleanup: %v", err)
	}
}
