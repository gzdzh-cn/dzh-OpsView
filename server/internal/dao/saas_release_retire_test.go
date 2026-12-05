package dao

import (
	"errors"
	"strings"
	"testing"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
	"opsview/internal/security"
)

func TestReleaseRetirementCommitsOriginalReceiptAndFencesRollback(t *testing.T) {
	ctx := t.Context()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB.Close()
	site := model.Resource{Kind: "site", Name: "retire.example", Status: "stopped", Config: model.Config{"type": "static",
		"tls": true, "disabled": true, "configHash": strings.Repeat("a", 64)}}
	if err := s.Create(&site); err != nil {
		t.Fatal(err)
	}
	key := api.ActivationKey{Node: security.ID(), Principal: security.ID(), Site: security.ID(), Request: security.ID()}
	next := func(k api.ActivationKey) api.ActivationKey { k.Request = security.ID(); return k }
	yes := func() bool { return true }
	submit := func(k api.ActivationKey, spec api.ActivationSpec) (api.ActivationRecord, error) {
		return s.SubmitSaaSActivation(ctx, k, spec, site.ID, api.ProvisionGrant{}, "fixture", yes)
	}
	publish := func(k api.ActivationKey, version int, prev, manifest string) {
		t.Helper()
		r, err := submit(k, api.ActivationSpec{ResourceVersion: version, Expected: prev, Candidate: security.ID(), Manifest: manifest})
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
	// Same installed manifest, two independent history receipts.
	manifest := strings.Repeat("b", 64)
	active := next(key)
	publish(key, site.Revision, "", manifest)
	publish(active, site.Revision+1, key.Request, manifest)
	retire := next(key)
	spec := api.ReleaseRetireSpec{Version: site.Revision + 2, Active: active.Request, Target: key.Request}
	fingerprint, err := s.ReleaseRetirementBaseline(ctx, retire, site.ID, spec)
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.IssueReleaseRetirement(ctx, retire, site.ID, spec, fingerprint, yes)
	if err != nil || p.Manifest != manifest {
		t.Fatalf("wrong preview: %+v %v", p, err)
	}
	rollback := next(active)
	rollbackSpec := api.ActivationSpec{ResourceVersion: spec.Version, Expected: active.Request, Rollback: key.Request}
	task, err := submit(rollback, rollbackSpec)
	if err != nil || task.State != "queued" {
		t.Fatalf("unconfirmed retirement unexpectedly blocked rollback: %+v %v", task, err)
	}
	if _, err := s.CommitReleaseRetirement(ctx, retire, site.ID, spec, p.Confirmation, "fixture", fingerprint, yes); !errors.Is(err, api.ErrActivationBusy) {
		t.Fatalf("pending rollback did not block commit: %v", err)
	}
	if _, err := s.CancelSaaSActivation(ctx, rollback, site.ID, "fixture", yes); err != nil {
		t.Fatal(err)
	}
	revoke := 0
	if _, err := s.CommitReleaseRetirement(ctx, retire, site.ID, spec, p.Confirmation, "fixture", fingerprint, func() bool {
		revoke++
		return revoke == 1
	}); !errors.Is(err, api.ErrActivationDenied) {
		t.Fatalf("expected revoked confirmation to roll back: %v", err)
	}
	r, err := s.CommitReleaseRetirement(ctx, retire, site.ID, spec, p.Confirmation, "fixture", fingerprint, yes)
	if err != nil || r.RetiredAt == "" || r.ReleaseRetireSpec != spec {
		t.Fatalf("commit did not return a retirement receipt: %+v %v", r, err)
	}
	if retry, err := s.CommitReleaseRetirement(ctx, retire, site.ID, spec, p.Confirmation, "fixture", ReleaseRetireBaseline{}, yes); err != nil || retry != r {
		t.Fatalf("idempotent commit did not preserve the receipt: %+v %v", retry, err)
	}
	other := retire
	other.Site = security.ID()
	if _, err := s.ReleaseRetirement(ctx, other, site.ID); !errors.Is(err, api.ErrActivationMissing) {
		t.Fatalf("foreign site learned a retirement receipt: %v", err)
	}
	if _, err := submit(next(active), rollbackSpec); !errors.Is(err, api.ErrActivationConflict) {
		t.Fatalf("retired version was accepted for rollback: %v", err)
	}
	list, err := s.ListSaaSManagedVersions(ctx, api.ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site}, site.ID, 0)
	if err != nil || len(list.Versions) != 2 || list.Versions[0].Revision != active.Request || list.Versions[0].RetiredAt != "" ||
		list.Versions[1].Revision != key.Request || list.Versions[1].RetiredAt != r.RetiredAt || list.Versions[0].Manifest != list.Versions[1].Manifest {
		t.Fatalf("history or active alias changed: %+v %v", list, err)
	}
}
