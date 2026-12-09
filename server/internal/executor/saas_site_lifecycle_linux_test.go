//go:build linux

package executor

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"opsview/internal/dao"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/security"
)

// Seed committed visitor state without relying on OCR for the test captcha.
func seedSaaSLifecycleState(t *testing.T, ctx context.Context, e *Engine, resource string) {
	t.Helper()
	path := filepath.Join(e.Root, "saas-managed", resource, "state", "messages.sqlite")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	msg := []byte(`{"fixture":"recycle checkpoint"}`)
	res, err := tx.ExecContext(ctx, `INSERT INTO messages(id,payload,digest,form,ip,submitted) VALUES(?,?,?,'0:17','192.0.2.2',1)`, managedWorkflowSiteRecycle, msg, saasHash(msg))
	if err != nil {
		t.Fatal(err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO outbox VALUES(?)`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO counters(document,value) VALUES(431270,71)`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func verifySaaSLifecycleState(t *testing.T, ctx context.Context, path string, stopped bool) {
	t.Helper()
	dsn := "file:" + path + "?mode=ro"
	if stopped {
		dsn += "&immutable=1"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var raw []byte
	var digest string
	if err := db.QueryRowContext(ctx, `SELECT payload,digest FROM messages JOIN outbox USING(seq) WHERE id=?`, managedWorkflowSiteRecycle).Scan(&raw, &digest); err != nil ||
		string(raw) != `{"fixture":"recycle checkpoint"}` || saasHash(raw) != digest {
		t.Fatalf("restored site lost the visitor submission or outbox: %s %s %v", raw, digest, err)
	}
	var value int
	if err := db.QueryRowContext(ctx, `SELECT value FROM counters WHERE document=431270`).Scan(&value); err != nil || value != 71 {
		t.Fatalf("restored site lost visitor counts: %v %v", value, err)
	}
}

func installSaaSLifecycleNeighbor(t *testing.T, ctx context.Context, e *Engine, inst model.Resource) string {
	t.Helper()
	sibling := filepath.Join(e.Root, "instances", inst.ID, "conf", "sites", "neighbor-fixture.conf")
	config := "server { listen 80; server_name neighbor.opsview.invalid; return 200 'neighbor unchanged'; }\n"
	if inst.Config.String("software") == "caddy" {
		config = "http://neighbor.opsview.invalid {\n respond \"neighbor unchanged\" 200\n}\n"
	}
	if err := os.WriteFile(sibling, []byte(config), 0644); err != nil {
		t.Fatal(err)
	}
	report := func(line string) { t.Log(line) }
	if err := e.webConfig(ctx, inst, report, false); err != nil {
		t.Fatal(err)
	}
	if err := e.webConfig(ctx, inst, report, true); err != nil {
		t.Fatal(err)
	}
	return sibling
}

func checkSaaSSiteLifecycleFixture(t *testing.T, ctx context.Context, e *Engine, inst model.Resource, store *dao.Store,
	backup model.Operation, archive model.Config, address string, visit func(string, int, bool) string, base, foreign string,
	baseline saasintegration.SiteRecycleBaseline, send func(string, string, any, int, ...string) []byte, writePolicy func(bool), mysql *mysqlSourceRetirementFixture) {
	t.Helper()
	sibling := installSaaSLifecycleNeighbor(t, ctx, e, inst)
	report := func(line string) { t.Log(line) }
	neighbor := func() {
		t.Helper()
		probe, cancel := context.WithCancel(ctx)
		defer cancel()
		err := retrySaaSLifecycleProbe(probe, func(ctx context.Context) error {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address+"/", nil)
			if err != nil {
				return err
			}
			req.Host = "neighbor.opsview.invalid"
			resp, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
			if err != nil {
				return err
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			if err != nil || resp.StatusCode != http.StatusOK || string(body) != "neighbor unchanged" {
				return errSaaSConflict
			}
			return nil
		})
		if err != nil {
			t.Fatalf("another site's web entry did not survive: %v", err)
		}
	}
	neighbor()
	api := func(method, path string, data any, status int, out any) {
		t.Helper()
		raw := send(method, path, data, status)
		if out != nil && json.Unmarshal(raw, out) != nil {
			t.Fatalf("invalid lifecycle response: %s", raw)
		}
	}
	poll := func(path, state string) saasintegration.SiteLifecycleReceipt {
		t.Helper()
		var out saasintegration.SiteLifecycleReceipt
		for deadline := time.Now().Add(12 * time.Second); time.Now().Before(deadline); {
			api("GET", path, nil, 200, &out)
			if out.State == state {
				return out
			}
			if out.State == "failed" || out.State == "interrupted" {
				break
			}
			time.Sleep(60 * time.Millisecond)
		}
		task, _ := store.Task(out.Task)
		events, _ := store.Events(out.Task, 0)
		t.Fatalf("wanted %s; got %+v, task %+v, events %+v", state, out, task, events)
		return out
	}
	inventory := func(expected string) {
		t.Helper()
		var site saasintegration.ManagedSite
		api("GET", strings.TrimSuffix(base, "/"), nil, 200, &site)
		if site.Lifecycle != expected || !site.Disabled {
			t.Fatalf("wrong lifecycle inventory while stopped: %+v", site)
		}
	}
	type input struct {
		saasintegration.SiteLifecycleSpec
		Confirmation string `json:"confirmation,omitempty"`
	}
	siteRecycle := input{SiteLifecycleSpec: saasintegration.SiteLifecycleSpec{SiteRecycleBaseline: baseline}}
	recycle := base + "recycle-requests/" + managedWorkflowSiteRecycle
	restore := base + "restore-requests/" + managedWorkflowSiteRecover
	alt := base + "recycle-requests/" + strings.Repeat("5", 32)
	api("GET", recycle, nil, 404, nil)
	api("POST", "sites/"+foreign+"/recycle-requests/"+managedWorkflowSiteRecycle+"/preflight", siteRecycle, 404, nil)
	var confirmation saasintegration.SiteLifecycleConfirmation
	api("POST", recycle+"/preflight", siteRecycle, 200, &confirmation)
	if confirmation.Request != managedWorkflowSiteRecycle || confirmation.Confirmation == "" || confirmation.Expires == "" {
		t.Fatal(confirmation)
	}
	if _, err := store.DB.ExecContext(ctx, `UPDATE saas_site_lifecycle_confirmations SET expires_at=1 WHERE token_hash=?`, security.Hash(confirmation.Confirmation)); err != nil {
		t.Fatal(err)
	}
	submit := siteRecycle
	submit.Confirmation = confirmation.Confirmation
	api("PUT", recycle, submit, 409, nil)
	api("POST", recycle+"/preflight", siteRecycle, 200, &confirmation)
	submit.Confirmation = confirmation.Confirmation
	api("PUT", alt, submit, 409, nil)
	var accepted, duplicate saasintegration.SiteLifecycleReceipt
	api("PUT", recycle, submit, 202, &accepted)
	interrupted := poll(recycle, "interrupted")
	inventory("recycle_pending")
	if interrupted.Task != accepted.Task || !interrupted.CanContinue || interrupted.CanCancel {
		t.Fatal(interrupted)
	}
	api("PUT", recycle, submit, 202, &duplicate)
	if duplicate.Task != accepted.Task || duplicate.State != "interrupted" {
		t.Fatal(duplicate)
	}
	api("POST", alt+"/preflight", siteRecycle, 409, nil)
	api("POST", recycle+"/cancel", nil, 409, nil)
	if _, err := store.Enqueue(model.Operation{Name: "site.certificate", Resource: backup.Resource}); !errors.Is(err, saasintegration.ErrActivationBusy) {
		t.Fatalf("standard panel task bypassed recycle hold: %v", err)
	}
	writePolicy(false)
	api("POST", recycle+"/continue", nil, 403, nil)
	api("GET", recycle, nil, 403, nil)
	writePolicy(true)
	visit("/", 410, true)
	visit("/assets/site.css", 410, false)
	visit("/__site/forms/0/17/challenge", 410, false)
	neighbor()
	api("POST", recycle+"/continue", nil, 202, &duplicate)
	if duplicate.Task != accepted.Task {
		t.Fatal(duplicate)
	}
	recycled := poll(recycle, "recycled")
	inventory("recycle_recorded")
	if recycled.Task != accepted.Task || recycled.Backup == nil || recycled.Backup.SHA256 != archive.String("sha256") {
		t.Fatalf("original recycle did not reuse its archive: %+v", recycled)
	}
	treePath := filepath.Join(e.Root, "saas-managed", backup.Resource.ID)
	engineRecord := filepath.Join(treePath, "lifecycle", "recycle-"+managedWorkflowSiteRecycle+".json")
	baselineRecordBytes, err := os.ReadFile(engineRecord)
	var baselineRecord saasRecycleRecord
	if err != nil || json.Unmarshal(baselineRecordBytes, &baselineRecord) != nil {
		t.Fatal("could not read recycled site journal", err)
	}
	if recycled.DomainsSHA != baselineRecord.DomainsSHA {
		t.Fatal("machine recycle proof differs from the verified on-disk domain digest")
	}
	if baselineRecord.Binding.SecondaryRegistry != "" {
		if !saasDigest.MatchString(baselineRecord.DomainsSHA) {
			t.Fatal("archive with an alias has no portable domain digest")
		}
		bad := baselineRecord
		bad.DomainsSHA = strings.Repeat("f", 64)
		changed, err := json.Marshal(bad)
		if err != nil || os.WriteFile(engineRecord, changed, 0600) != nil {
			t.Fatal("could not simulate a drifted domain digest", err)
		}
		var stale saasintegration.SiteLifecycleReceipt
		api("GET", recycle, nil, 200, &stale)
		if err := os.WriteFile(engineRecord, baselineRecordBytes, 0600); err != nil {
			t.Fatal(err)
		}
		if stale.State != "reconcile" {
			t.Fatal("recycle trusted the drifted domain set")
		}
		poll(recycle, "recycled")
		t.Log("recycled domain digest matched machine receipt; drift was rejected")
		verifySaaSRecycledSourceDomains(t, ctx, e, store, backup, recycled, baselineRecord, report, func() saasintegration.SourceHandoffDomainReadback {
			var readback saasintegration.SourceHandoffDomainReadback
			api("GET", recycle+"/handoff-domains", nil, 200, &readback)
			api("PUT", recycle+"/handoff-domains", nil, 405, nil)
			api("GET", alt+"/handoff-domains", nil, 404, nil)
			writePolicy(false)
			api("GET", recycle+"/handoff-domains", nil, 403, nil)
			writePolicy(true)
			return readback
		})

	} else if baselineRecord.DomainsSHA != "" {
		t.Fatal("a site without aliases changed the legacy handoff")
	}
	siteRestore := input{SiteLifecycleSpec: saasintegration.SiteLifecycleSpec{SiteRecycleBaseline: baseline, Recycle: managedWorkflowSiteRecycle, Archive: strings.Repeat("f", 64)}}
	api("POST", restore+"/preflight", siteRestore, 409, nil)
	direct := backup
	direct.Name, direct.Params = saasSiteRecover, maps.Clone(backup.Params)
	direct.Params["saasRequest"] = managedWorkflowSiteRecover
	direct.Params["saasRecycleRequest"] = managedWorkflowSiteRecycle
	direct.Params["saasArchiveSHA"] = siteRestore.Archive
	if _, err := e.Execute(ctx, direct, report); err == nil {
		t.Fatal("executor accepted the wrong archive")
	}
	visit("/", 410, false)
	database := filepath.Join(e.Root, "saas-managed", backup.Resource.ID, "state", "messages.sqlite")
	verifySaaSLifecycleState(t, ctx, database, true)
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(database + suffix); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("fixture still has journal %s: %v", suffix, err)
		}
	}
	if mysql != nil {
		checkSaaSMySQLSourceRetirementFixture(t, ctx, e, store, backup, recycled, sibling, base, visit, neighbor, send, mysql)
		return
	}
	if sourceHandoffFixtureMode() {
		checkSaaSSourceHandoffFixture(t, ctx, e, store, backup, recycled, sibling, database, base, foreign, visit, neighbor, send, writePolicy)
		return
	}
	if os.Getenv("OPSVIEW_SAAS_TEST_LOST_TREE") == "1" {
		tree := filepath.Dir(filepath.Dir(database))
		if err := os.Rename(tree, tree+".retained-fixture"); err != nil {
			t.Fatal(err)
		}
		api("POST", restore+"/preflight", siteRestore, 409, nil)
		if _, err := e.Execute(ctx, direct, report); err == nil {
			t.Fatal("missing tree allowed a different archive")
		}
		if err := os.Mkdir(tree, 0700); err != nil {
			t.Fatal(err)
		}
		ownedElsewhere := filepath.Join(tree, "unrelated")
		if err := os.WriteFile(ownedElsewhere, []byte("retain"), 0600); err != nil {
			t.Fatal(err)
		}
		siteRestore.Archive = recycled.Backup.SHA256
		api("POST", restore+"/preflight", siteRestore, 409, nil)
		if b, err := os.ReadFile(ownedElsewhere); err != nil || string(b) != "retain" {
			t.Fatal("restore preflight changed an existing runtime directory", err)
		}
		if err := os.Remove(ownedElsewhere); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(tree); err != nil {
			t.Fatal(err)
		}
		// When there is a secondary entry, a missing runtime tree can only
		// be attributed using the exact registry pinned by the archive receipt.
		index := filepath.Join(e.Root, "saas-site-backups", backup.Resource.ID, managedWorkflowSiteRecycle, saasSecondaryRegistryFile)
		if raw, err := os.ReadFile(index); err == nil {
			checkDrift := func() {
				if err := os.WriteFile(index, append(slices.Clone(raw), '\n'), 0600); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if err := os.WriteFile(index, raw, 0600); err != nil {
						t.Error(err)
					}
				}()
				api("POST", restore+"/preflight", siteRestore, 409, nil)
				if _, err := os.Lstat(tree); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("drifted archive index created a runtime directory", err)
				}
			}
			checkDrift()
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		visit("/", 410, true)
		neighbor()
	} else if err := os.Rename(database, database+".retained-fixture"); err != nil {
		t.Fatal(err)
	}
	siteRestore.Archive = recycled.Backup.SHA256
	api("POST", restore+"/preflight", siteRestore, 200, &confirmation)
	if _, err := os.Lstat(database); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("restore preflight changed the filesystem", err)
	}
	siteRestore.Confirmation = confirmation.Confirmation
	api("PUT", restore, siteRestore, 202, &accepted)
	interrupted = poll(restore, "interrupted")
	if os.Getenv("OPSVIEW_SAAS_TEST_LOST_TREE") == "1" {
		stage := filepath.Join(e.Root, "saas-managed", ".restore-"+backup.Resource.ID+"-"+managedWorkflowSiteRecover)
		verifySaaSLifecycleState(t, ctx, filepath.Join(stage, "managed", "state", "messages.sqlite"), true)
		if _, err := os.Lstat(database); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("interrupted staging published the runtime tree", err)
		}
		visit("/", 410, false)
		neighbor()
		api("POST", restore+"/continue", nil, 202, &duplicate)
		if duplicate.Task != accepted.Task {
			t.Fatal(duplicate)
		}
		interrupted = poll(restore, "interrupted")
		if _, err := os.Lstat(stage); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("completed directory reconstruction retained the private stage", err)
		}
		var recovered saasRecycleRecord
		recordBytes, err := os.ReadFile(engineRecord)
		if err != nil || json.Unmarshal(recordBytes, &recovered) != nil || recovered.DomainsSHA != baselineRecord.DomainsSHA {
			t.Fatal("directory reconstruction changed the portable domain digest", err)
		}
	}
	inventory("restore_pending")
	if interrupted.Task != accepted.Task || !interrupted.CanContinue || interrupted.CanCancel {
		t.Fatal(interrupted)
	}
	var history saasintegration.SiteLifecycleReceipt
	api("GET", recycle, nil, 200, &history)
	if history.State != "reconcile" {
		t.Fatalf("prior 410 was reported live after interrupted restore: %+v", history)
	}
	events, _ := store.Events(accepted.Task, 0)
	var exited bool
	for _, event := range events {
		exited = exited || strings.Contains(event.Message, "fixture executor exited at the verified boundary")
	}
	if !exited {
		t.Fatalf("restore did not reach the verified entry before interruption: %+v", events)
	}
	visit("/", 403, true)
	neighbor()
	api("POST", restore+"/continue", nil, 202, &duplicate)
	if duplicate.Task != accepted.Task {
		t.Fatal(duplicate)
	}
	restored := poll(restore, "restored")
	inventory("")
	if restored.Task != accepted.Task || restored.Stopped != baseline.Stopped || restored.Manifest != baseline.Manifest ||
		restored.Backup == nil || restored.Backup.SHA256 != recycled.Backup.SHA256 {
		t.Fatal(restored)
	}
	api("GET", recycle, nil, 200, &history)
	if history.State != "superseded" {
		t.Fatalf("historical recycle reported as current: %+v", history)
	}
	api("POST", recycle+"/continue", nil, 409, nil)
	api("PUT", recycle, submit, 202, &duplicate)
	if duplicate.Task != recycled.Task {
		t.Fatal(duplicate)
	}
	visit("/", 403, false)
	verifySaaSLifecycleState(t, ctx, database, false)
	neighbor()
}

// Move both fixture DNS names off the source; the pinned readback must still
// prove the old 410 and must not let the legacy source seal accept aliases.
func verifySaaSRecycledSourceDomains(t *testing.T, ctx context.Context, e *Engine, store *dao.Store, backup model.Operation,
	recycled saasintegration.SiteLifecycleReceipt, rec saasRecycleRecord, report func(string), machine func() saasintegration.SourceHandoffDomainReadback) {
	t.Helper()
	if os.Getenv("OPSVIEW_SAAS_SITE_SYSTEMD_FIXTURE") != "isolated-container" {
		t.Fatal("source DNS reassignment requires the isolated fixture container")
	}
	key := saasintegration.ActivationKey{Node: rec.Binding.Owner.Node, Principal: rec.Binding.Owner.Principal, Site: rec.Binding.Owner.Site, Request: recycled.Request}
	_, op, hash, err := store.ReadSiteLifecycle(ctx, key, rec.Binding.Owner.Resource, saasintegration.SiteRecycleScope)
	if err != nil || hash != rec.Tombstone {
		t.Fatalf("missing original recycle task: %v", err)
	}
	aliases, err := store.SaaSSiteAliasRegistry(ctx, key, rec.Binding.Owner.Resource)
	if err != nil || len(aliases.Bindings) == 0 {
		t.Fatalf("missing complete recycle aliases: %v", err)
	}
	op.Params["aliasPlan"] = aliases
	op.Params["saasNodeAddresses"] = backup.Params["saasNodeAddresses"]
	op.Params["saasExpectedArchive"] = recycled.Backup.SHA256
	op.Params["saasExpectedTombstone"] = hash
	op.Name = saasSourceDomainObserve

	hosts, err := os.ReadFile("/etc/hosts")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.WriteFile("/etc/hosts", hosts, 0644); err != nil {
			t.Error(err)
		}
	}()
	names := []string{rec.Domain}
	for _, alias := range aliases.Bindings {
		names = append(names, alias.Domain)
	}
	var reassigned []string
	for line := range strings.SplitSeq(string(hosts), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !slices.Contains(names, fields[1]) {
			reassigned = append(reassigned, line)
		}
	}
	const targetIP = "192.0.2.71"
	for _, name := range names {
		reassigned = append(reassigned, targetIP+" "+name)
	}
	if err := os.WriteFile("/etc/hosts", []byte(strings.Join(reassigned, "\n")+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	deadline, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := retrySaaSLifecycleProbe(deadline, func(ctx context.Context) error {
		for _, name := range names {
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", name+".")
			if err != nil || len(ips) != 1 || ips[0].Unmap() != netip.MustParseAddr(targetIP) {
				return errors.New("fixture DNS has not moved")
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	legacy := op
	legacy.Name = saasSourceRecycleObserve
	if _, err := e.Execute(ctx, legacy, report); err == nil {
		t.Fatal("legacy source handoff preflight accepted aliased site")
	}
	observed, err := e.Execute(ctx, op, report)
	if err != nil || observed.String("state") != "recycled" || observed.String("sha256") != recycled.Backup.SHA256 ||
		observed.String("domains_sha256") != rec.DomainsSHA {
		t.Fatalf("old ingress readback after DNS moved: %v", err)
	}
	manifest, ok := observed["domains"].(saasintegration.HandoffDomainManifest)
	digest, valid := manifest.Digest()
	if !ok || !valid || digest != rec.DomainsSHA || !slices.Equal(manifest.Names(), names) {
		t.Fatal("wrong portable domain manifest from protected recycle")
	}
	wantBinding := "none"
	if op.Resource.Config.String("databaseId") != "" {
		wantBinding = "dedicated"
	}
	if observed.String("database_binding") != wantBinding {
		t.Fatal("executor did not verify the original database binding")
	}
	proof := machine()
	if proof.State != "source_domains_verified" || proof.Node != key.Node || proof.Site != key.Site || proof.Request != key.Request ||
		proof.Archive != recycled.Backup.SHA256 || proof.Installed != recycled.Stopped.Installed ||
		proof.Release != recycled.Manifest || proof.DomainsSHA != rec.DomainsSHA || proof.Database != wantBinding || !slices.Equal(proof.Domains.Names(), names) {
		t.Fatal("wrong authenticated source readback")
	}
	op.Params["saasExpectedTombstone"] = strings.Repeat("7", 64)
	if _, err := e.Execute(ctx, op, report); err == nil {
		t.Fatal("source readback accepted a different tombstone")
	}
	if err := os.WriteFile("/etc/hosts", hosts, 0644); err != nil {
		t.Fatal(err)
	}
	restored, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	addresses, err := saasOperationAddresses(op.Params)
	if err != nil {
		t.Fatal(err)
	}
	if err := retrySaaSLifecycleProbe(restored, func(ctx context.Context) error {
		for _, name := range names {
			if _, err := saasintegration.VerifyIngressDNS(ctx, net.DefaultResolver, name, addresses); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal("fixture DNS did not return to the source", err)
	}
	t.Log("source domain readback verified the old HTTP and HTTPS 410 for all archived names after DNS moved")
}
