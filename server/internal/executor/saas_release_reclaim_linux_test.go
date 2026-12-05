//go:build linux

package executor

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"opsview/internal/dao"
	"opsview/internal/model"
	api "opsview/internal/saasintegration"
	"opsview/internal/security"
)

func checkSaaSPhysicalReclaim(t *testing.T, ctx context.Context, e *Engine, instance, site model.Resource, store *dao.Store,
	base, foreign, address string, pinned, alias, old api.ActivationRecord, visit func(string, int, bool) string,
	send func(string, string, any, int, ...string) []byte, allow func(bool)) {
	t.Helper()
	checkNeighbor := func() {
		t.Helper()
		probe, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(probe, http.MethodGet, "http://"+address+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "neighbor.opsview.invalid"
		tr := &http.Transport{DisableKeepAlives: true}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if err != nil || resp.StatusCode != http.StatusOK || string(body) != "neighbor unchanged" {
			t.Fatalf("another site changed during release cleanup: %d %q (%v)", resp.StatusCode, body, err)
		}
	}
	checkNeighbor()
	request := managedWorkflowReleaseReclaim
	route := base + "release-reclaims/" + request
	spec := api.ReleaseRetireSpec{Version: pinned.ResourceVersion, Active: pinned.Request, Target: alias.Request}
	send("POST", route+"/preflight", spec, 409)
	spec.Target = old.Request
	send("POST", "sites/"+foreign+"/release-reclaims/"+request+"/preflight", spec, 404)
	dir := filepath.Join(e.Root, "instances", instance.ID)
	otherConf := filepath.Join(dir, "conf", "sites", "retired-reference-fixture.conf")
	if err := os.WriteFile(otherConf, []byte("# reference "+old.Manifest+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	send("POST", route+"/preflight", spec, 409)
	if err := os.Remove(otherConf); err != nil {
		t.Fatal(err)
	}
	prior, err := saasNginxProcesses(ctx, dir)
	if err != nil {
		t.Fatal("could not establish old Nginx generation:", err)
	}
	decode := func(raw []byte, out any) {
		t.Helper()
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("invalid cleanup receipt: %s (%v)", raw, err)
		}
	}
	var preview api.ReleaseRetirePreview
	decode(send("POST", route+"/preflight", spec, 200), &preview)
	if preview.Manifest != old.Manifest || preview.Request != request {
		t.Fatal(preview)
	}
	input := struct {
		api.ReleaseRetireSpec
		Confirmation string `json:"confirmation"`
	}{spec, preview.Confirmation}
	newRoute := base + "release-reclaims/" + security.ID()
	send("PUT", newRoute, input, 409)
	allow(false)
	send("PUT", route, input, 403)
	allow(true)
	var accepted, status, duplicate api.ReleaseReclaimReceipt
	decode(send("PUT", route, input, 202), &accepted)
	wait := func(want string) {
		t.Helper()
		for deadline := time.Now().Add(14 * time.Second); time.Now().Before(deadline); {
			decode(send("GET", route, nil, 200), &status)
			if status.State == want {
				return
			}
			time.Sleep(70 * time.Millisecond)
		}
		events, _ := store.Events(accepted.Task, 0)
		t.Fatalf("cleanup did not reach %s: %+v %+v", want, status, events)
	}
	wait("interrupted")
	if status.Task != accepted.Task || !status.CanContinue || status.CanCancel {
		t.Fatal(status)
	}
	events, _ := store.Events(accepted.Task, 0)
	var exited bool
	for _, event := range events {
		exited = exited || strings.Contains(event.Message, "fixture executor exited at the verified boundary")
	}
	if !exited {
		t.Fatalf("cleanup did not reach durable quarantine before process exit: %+v", events)
	}
	checkNeighbor()
	next, err := saasNginxProcesses(ctx, dir)
	if err != nil || !prior.drained(next) {
		t.Fatalf("cleanup did not prove old workers had exited: %+v -> %+v (%v)", prior, next, err)
	}
	tree := filepath.Join(e.Root, "saas-managed", site.ID)
	if _, err := os.Stat(filepath.Join(tree, "reclaims", request+".hold", "version", "routes.json")); err != nil {
		t.Fatal("original retired files must be recognizable in the same request's quarantine", err)
	}
	send("POST", newRoute+"/preflight", spec, 409)
	send("POST", route+"/cancel", nil, 409)
	send("PUT", base+"activations/"+security.ID(), api.ActivationSpec{ResourceVersion: pinned.ResourceVersion,
		Expected: pinned.Request, Candidate: security.ID(), Manifest: strings.Repeat("f", 64)}, 409)
	if _, err := store.Enqueue(model.Operation{Name: "site.certificate", Resource: site}); !errors.Is(err, api.ErrActivationBusy) {
		t.Fatalf("ordinary panel task bypassed the original cleanup hold: %v", err)
	}
	allow(false)
	send("POST", route+"/continue", nil, 403)
	allow(true)
	decode(send("POST", route+"/continue", nil, 202), &duplicate)
	if duplicate.Task != accepted.Task {
		t.Fatal(duplicate)
	}
	wait("reclaimed")
	decode(send("PUT", route, input, 202), &duplicate)
	if duplicate != status || status.ReclaimedAt == "" || status.CanContinue || status.CanCancel {
		t.Fatalf("cleanup did not preserve final receipt: %+v %+v", status, duplicate)
	}
	for _, path := range []string{filepath.Join(tree, "versions", old.Manifest), filepath.Join(tree, "registrations", old.Manifest+".json"),
		filepath.Join(tree, "reclaims", request+".hold"), filepath.Join("/etc/systemd/system", "opsview-saas-"+site.ID+"-"+old.Manifest+".service"),
		filepath.Join(e.Root, "sr", saasHash([]byte(site.ID + ":" + old.Manifest))[:32])} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("retired release bytes remain: %s (%v)", path, err)
		}
	}
	for _, path := range []string{filepath.Join(tree, "versions", pinned.Manifest, "routes.json"), filepath.Join(tree, "state", "messages.sqlite"),
		filepath.Join(tree, "switches", old.Request+".json")} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("active site bytes, state or history are missing: %s (%v)", path, err)
		}
	}
	var inventory api.ManagedVersions
	decode(send("GET", base+"versions", nil, 200), &inventory)
	if len(inventory.Versions) != 3 || inventory.Versions[1].Revision != old.Request || inventory.Versions[1].ReclaimedAt != status.ReclaimedAt {
		t.Fatalf("cleanup lost its release history: %+v", inventory)
	}
	send("GET", base+"activations/"+old.Request+"/diff/"+pinned.Request, nil, 409)
	send("PUT", base+"activations/"+security.ID(), api.ActivationSpec{ResourceVersion: pinned.ResourceVersion,
		Expected: pinned.Request, Candidate: security.ID(), Manifest: old.Manifest}, 409)
	if visit("/", 200, false) != "v1 pc" || visit("/", 200, true) != "v1 mobile" {
		t.Fatal("cleanup changed the actual active publication")
	}
	checkNeighbor()
	state, err := sql.Open("sqlite", "file:"+filepath.Join(tree, "state", "messages.sqlite")+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	var count int
	if err := state.QueryRowContext(ctx, `SELECT count(*) FROM messages WHERE id=?`, managedWorkflowSiteRecycle).Scan(&count); err != nil || count != 1 {
		t.Fatalf("cleanup discarded shared visitor messages: %d %v", count, err)
	}
	if err := state.QueryRowContext(ctx, `SELECT value FROM counters WHERE document=431270`).Scan(&count); err != nil || count != 71 {
		t.Fatalf("cleanup changed counters: %d %v", count, err)
	}
}
