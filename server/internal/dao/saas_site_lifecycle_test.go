package dao

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

	t.Run("delete only after original owner retires", func(t *testing.T) {
		if _, err := store.DB.Exec(`INSERT INTO saas_provisions(node_id,principal,site_id,request_id,payload_sha256,domain,resource_id,task_id) VALUES (?,?,?,?,?,?,?,?)`,
			owner.Node, owner.Principal, owner.Site, security.ID(), manifest, site.Name, site.ID, security.ID()); err != nil {
			t.Fatal(err)
		}
		task, op, err := store.Claim()
		if err != nil || task.ID != second.Task {
			t.Fatal(task, err)
		}
		arch, ingress := strings.Repeat("f", 64), strings.Repeat("1", 64)
		if err := store.CompleteSiteLifecycle(ctx, repeatKey, task, op, api.SiteRecycleScope, model.Config{
			"state": "recycled", "request_id": repeatKey.Request, "recycle_request_id": repeatKey.Request,
			"installed_revision": owner.Request, "manifest_sha256": manifest, "bytes": 4096,
			"sha256": arch, "created_at": time.Now().UTC().Format(time.RFC3339Nano), "config_hash": ingress,
		}, yes); err != nil {
			t.Fatal(err)
		}
		current, err := store.Resource(site.ID)
		if err != nil {
			t.Fatal(err)
		}
		allowlist := filepath.Join(t.TempDir(), "allowlist.json")
		writePolicy := func(active bool) {
			t.Helper()
			raw, err := json.Marshal(model.Config{"node_id": owner.Node, "clients": model.Config{}, "enrollment": model.Config{
				"identities": map[string]bool{owner.Principal: active},
			}})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(allowlist, raw, 0600); err != nil {
				t.Fatal(err)
			}
		}
		writePolicy(true)
		if _, _, err := store.RetiredSiteDeletion(ctx, current, allowlist); err == nil {
			t.Fatal("active owner allowed to lose its recycled site")
		}
		writePolicy(false)
		wipe, recycleTask, err := store.RetiredSiteDeletion(ctx, current, allowlist)
		if err != nil || recycleTask != second.Task || wipe.Params.String("saasExpectedArchive") != arch || wipe.Params.String("saasExpectedTombstone") != ingress {
			t.Fatal(recycleTask, err)
		}
		if err := store.DeleteRetiredSite(ctx, current, first.Task, allowlist); err == nil {
			t.Fatal("superseded recycle accepted")
		}
		if err := store.DeleteRetiredSite(ctx, current, recycleTask, allowlist); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Resource(site.ID); !errors.Is(err, sql.ErrNoRows) {
			t.Fatal("resource still registered", err)
		}
		if receipt, err := readSiteLifecycle(ctx, store.DB, repeatKey, site.ID, api.SiteRecycleScope); err != nil || receipt.Backup == nil || receipt.Backup.SHA256 != arch {
			t.Fatal("original archive receipt lost", err)
		}
	})
}
