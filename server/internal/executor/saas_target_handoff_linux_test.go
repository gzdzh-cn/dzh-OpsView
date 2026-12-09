//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"opsview/internal/dao"
	"opsview/internal/logic"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
	"opsview/internal/security"
)

func TestSaaSTargetHandoffSystemd(t *testing.T) {
	if os.Getenv("OPSVIEW_SAAS_SITE_SYSTEMD_FIXTURE") != "isolated-container" {
		t.Skip("requires an isolated native web server fixture on port 80")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 65*time.Second)
	defer cancel()
	var e *Engine
	var inst model.Resource
	if binary := os.Getenv("OPSVIEW_TEST_SYSTEM_CADDY"); binary != "" {
		e, inst = saasCaddySystemdFixture(t, ctx, binary)
	} else {
		e, inst, _, _ = saasNginxFixtureAt(t, "/var/lib", 80)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	source, target, principal, site, resource := security.ID(), security.ID(), security.ID(), security.ID(), security.ID()
	sourceEngine := &Engine{Root: t.TempDir()}
	key, err := sourceEngine.saasHandoffSigner()
	must(err)
	defer clear(key)
	trust := filepath.Join(e.Root, saasHandoffPeerDirectory)
	must(os.Mkdir(trust, 0700))
	must(os.WriteFile(filepath.Join(trust, source+".pub"),
		[]byte(base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))), 0600))

	const host = "handoff-target.opsview.invalid"
	ref := model.Resource{ID: resource, Kind: "site", Status: "pending", Revision: 1, Name: host,
		Config: model.Config{"domains": host, "instanceId": inst.ID, "disabled": true, "type": "static"}}
	_, err = e.Execute(ctx, model.Operation{Name: "site.saas-prepare", Resource: ref, Params: model.Config{
		"saasNode": target, "saasSite": site, "saasPrincipal": principal, "proof": saasHash([]byte("test prepare")),
	}}, func(line string) { t.Log(line) })
	must(err)
	ref, err = e.load(resource)
	must(err)
	if ref.Config.String("documentRoot") != filepath.Join(e.Root, "sites", resource, "www") {
		t.Fatalf("prepared site picked wrong root: %q", ref.Config.String("documentRoot"))
	}
	certDir := t.TempDir()
	cert, tlsKey, ca, roots, machine := saasTLSFixture(t, certDir, host)
	t.Setenv("SSL_CERT_FILE", ca)
	t.Setenv("SSL_CERT_DIR", filepath.Join(certDir, "empty"))
	addresses := []netip.Addr{netip.MustParseAddr("192.0.2.40")}
	chain, err := os.ReadFile(cert)
	must(err)
	priv, err := os.ReadFile(tlsKey)
	must(err)
	// The panel publication row never supplies the executor's private root.
	delete(ref.Config, "rootDirectory")
	_, err = e.Execute(ctx, model.Operation{Name: "site.certificate", Resource: ref, Params: model.Config{
		"certificate": string(chain), "privateKey": string(priv),
	}}, func(line string) { t.Log(line) })
	must(err)
	ref, err = e.load(resource)
	must(err)
	panelPath := t.TempDir()
	store, err := dao.Open(panelPath)
	must(err)
	t.Cleanup(func() { _ = store.DB.Close() })
	panelRef := ref
	delete(panelRef.Config, "rootDirectory")
	must(store.Create(&panelRef))
	must(store.Update(&panelRef))
	panelRef, err = store.ResourceContext(ctx, resource)
	must(err)
	now := dao.Now()
	provisionTask := security.ID()
	_, err = store.DB.Exec(`INSERT INTO tasks(id,resource_id,operation,state,payload,created_at,updated_at)
 VALUES(?,?,'site.saas-prepare','succeeded','',?,?)`, provisionTask, resource, now, now)
	must(err)
	_, err = store.DB.Exec(`INSERT INTO saas_provisions(node_id,principal,site_id,request_id,payload_sha256,domain,resource_id,task_id,prepared_revision)
 VALUES(?,?,?,?,?,?,?,?,?)`, target, principal, site, security.ID(), saasHash([]byte("prepared")), host, resource, provisionTask, panelRef.Revision)
	must(err)
	live, snapshot, exported := t.TempDir(), t.TempDir(), t.TempDir()
	for _, dir := range []string{live, snapshot, exported} {
		must(os.Chmod(dir, 0700))
	}
	db, err := saasruntime.OpenMessages(ctx, live, site)
	must(err)
	must(db.Close())
	sqlDB, err := sql.Open("sqlite", "file:"+filepath.Join(live, "messages.sqlite")+"?mode=rw")
	must(err)
	_, err = sqlDB.ExecContext(ctx, `INSERT INTO counters(document,value) VALUES(18,72)`)
	must(err)
	must(sqlDB.Close())
	must(saasruntime.SnapshotState(ctx, live, snapshot, site))
	desc, err := saasruntime.ExportPortableSQLiteState(ctx, filepath.Join(snapshot, "messages.sqlite"), exported, site)
	must(err)
	raw, err := os.ReadFile(filepath.Join(exported, saasruntime.PortableSQLiteStateFilename))
	must(err)
	candidate, upload := security.ID(), security.ID()
	def := saasruntime.Definition{Schema: 1, Site: site, Release: upload,
		Forms:    map[string]saasruntime.FormDefinition{"0:17": {TypeID: 17, Language: "cn", Name: "留言", Fields: []saasruntime.FormField{{ID: 4, Name: "姓名"}}}},
		Counters: map[string]saasruntime.CounterBinding{"18": {URL: "/", Baseline: 24}},
	}
	runtimeJSON, err := json.Marshal(def)
	must(err)
	pc, mobile := []byte("handoff desktop"), []byte("handoff mobile")
	// Match the inbox's canonical JSON representation. The signed digest
	// must come from those stored bytes, not JSON key order on the wire.
	type routeFile struct {
		URL    string `json:"url"`
		Device string `json:"device,omitempty"`
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
	}
	pkg := struct {
		Schema  int                         `json:"schema"`
		Release string                      `json:"release_id"`
		Source  string                      `json:"source_sha256"`
		Files   []routeFile                 `json:"files"`
		Runtime saasintegration.RuntimeFile `json:"runtime"`
	}{2, upload, saasHash([]byte("published source")), []routeFile{
		{"/", "mobile", saasHash(mobile), int64(len(mobile))},
		{"/", "pc", saasHash(pc), int64(len(pc))},
	}, saasintegration.RuntimeFile{SHA256: saasHash(runtimeJSON), Size: int64(len(runtimeJSON))}}
	packageJSON, err := json.Marshal(pkg)
	must(err)
	claim := saasintegration.HandoffClaim{SourceNode: source, Site: site, SourceRequest: security.ID(),
		TargetNode: target, TargetRequest: security.ID(), Recycle: security.ID(), Release: security.ID(),
		Archive: saasHash([]byte("archive")), Entrance: saasHash([]byte("tombstone")), SourceVersion: 3,
		Manifest: saasHash(packageJSON), Payload: desc, SealedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	attestation, err := claim.Sign(key)
	must(err)
	q := SaaSTargetHandoffBinding{Attestation: attestation, Principal: principal, Resource: resource,
		Version: panelRef.Revision, Ingress: ref.Config.String("configHash")}

	socket := filepath.Join(e.Root, "handoff.sock")
	ln, err := net.Listen("unix", socket)
	must(err)
	srv := &http.Server{Handler: http.HandlerFunc(e.handle)}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	client := NewClient(socket)
	checkSaaSSignedTargetDomainAdmission(t, ctx, store, client, inst, trust, key, principal, claim)
	assertAbsent := func() {
		t.Helper()
		if _, err := client.ObserveSaaSTargetHandoff(ctx, q); !errors.Is(err, saasintegration.ErrActivationMissing) {
			t.Fatalf("target unexpectedly staged: %v", err)
		}
	}
	reject := func(request SaaSTargetHandoffBinding, payload []byte) {
		t.Helper()
		if _, err := client.StageSaaSTargetHandoff(ctx, request, bytes.NewReader(payload)); err == nil {
			t.Fatal("invalid state accepted for destination")
		}
		assertAbsent()
	}
	allowlist := filepath.Join(certDir, "allowlist.json")
	policy := func(allowed bool) {
		t.Helper()
		scope := ""
		if allowed {
			scope = `,"site.handoff.target.stage"`
		}
		raw := fmt.Sprintf(`{"node_id":%q,"clients":{%q:{"principal":%q,"scopes":["node.read","site.provision","release.read","release.write","release.candidate","release.activate","site.policy.read","site.policy.write"%s],"release_owned_sites":true,"provision_sites":[%q],"provision_domain_suffixes":["opsview.invalid"]}}}`,
			target, saasHash(machine.Certificate[0]), principal, scope, site)
		must(os.WriteFile(allowlist+".next", []byte(raw), 0600))
		must(os.Rename(allowlist+".next", allowlist))
	}
	policy(true)
	app := &logic.App{Store: store, Executor: client, Root: e.Root}
	app.SetSaaSActivationPolicy(allowlist, addresses, true)
	app.SetSaaSSitePolicy(allowlist, addresses, false)
	api, err := saasintegration.Open(saasintegration.Config{Address: "127.0.0.1:0", CertFile: cert, KeyFile: tlsKey,
		ClientCA: ca, Allowlist: allowlist,
		EnableInbox: true, InboxParent: certDir, EnableCandidate: true,
		CheckCandidate: func(ctx context.Context, in saasintegration.CandidateInput) (saasintegration.CandidateReceipt, error) {
			return logic.CheckSaaSCandidate(ctx, store, client, certDir, in)
		},
		IngressAddresses: addresses,
		EnableProvision:  true, Provision: &logic.SaaSProvision{Store: store},
		EnableActivation: true, Activation: &logic.SaaSActivation{App: app},
		EnableSiteTargetHandoff: true, SiteTargetHandoff: &logic.SaaSTargetHandoff{App: app},
		EnableSitePolicy: true, SitePolicy: &logic.SaaSSitePolicy{App: app},
		Describe: func(context.Context, []string) (saasintegration.Node, error) { return saasintegration.Node{}, nil },
		ReadManagedSite: func(context.Context, string) (*saasintegration.ManagedSite, error) {
			return &saasintegration.ManagedSite{Domains: []string{host}, TLS: true}, nil
		},
	})
	must(err)
	go func() { _ = api.Run() }()
	t.Cleanup(func() { _ = api.Close() })
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{machine}, MinVersion: tls.VersionTLS13}}
	t.Cleanup(tr.CloseIdleConnections)
	broker := &http.Client{Transport: tr, Timeout: 6 * time.Second}
	base := "https://" + api.Addr().String() + "/api/v1/integrations/saas/sites/" + site
	route := base + "/target-handoffs/" + claim.TargetRequest
	call := func(method, path, mime string, payload []byte, status int) []byte {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, path, bytes.NewReader(payload))
		must(err)
		request.Header.Set("SaaS-Node-ID", target)
		if mime != "" {
			request.Header.Set("Content-Type", mime)
		}
		if strings.Contains(path, "/blobs/") {
			request.Header.Set("Upload-Offset", "0")
			request.Header.Set("Upload-SHA256", saasHash(payload))
		}
		response, err := broker.Do(request)
		must(err)
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		must(err)
		if response.StatusCode != status {
			t.Fatalf("%s %s: got %d, want %d: %s", method, path, response.StatusCode, status, body)
		}
		return body
	}
	try := func(method, suffix, mime string, payload []byte, status int) saasintegration.TargetHandoffReceipt {
		t.Helper()
		body := call(method, route+suffix, mime, payload, status)
		var v saasintegration.TargetHandoffReceipt
		if status < 300 {
			must(json.Unmarshal(body, &v))
		}
		return v
	}
	jsonCall := func(method, path string, input, output any, status int) {
		t.Helper()
		var body []byte
		mime := ""
		if input != nil {
			var err error
			body, err = json.Marshal(input)
			must(err)
			mime = "application/json"
		}
		result := call(method, path, mime, body, status)
		if output != nil {
			must(json.Unmarshal(result, output))
		}
	}
	up := base + "/uploads/" + upload
	var uploadReceipt struct {
		Manifest string `json:"manifest_sha256"`
	}
	must(json.Unmarshal(call("PUT", up, "application/json", packageJSON, 200), &uploadReceipt))
	if uploadReceipt.Manifest != claim.Manifest {
		t.Fatal("source digest does not match canonical release manifest")
	}
	for _, blob := range [][]byte{pc, mobile, runtimeJSON} {
		call("PUT", up+"/blobs/"+saasHash(blob), "application/octet-stream", blob, 200)
	}
	call("POST", up+"/verify", "", nil, 200)
	var approved saasintegration.CandidateReceipt
	jsonCall("PUT", base+"/candidates/"+candidate, map[string]any{
		"resource_version": q.Version, "upload_request_id": upload, "manifest_sha256": claim.Manifest,
	}, &approved, 200)
	if approved.State != "runtime_verified" {
		t.Fatalf("expected verified runtime candidate: %+v", approved)
	}

	assertAbsent()
	wrong := q
	wrong.Attestation.TargetNode = security.ID()
	wrong.Attestation, err = wrong.Attestation.HandoffClaim.Sign(key)
	must(err)
	reject(wrong, raw)
	wrong = q
	wrong.Principal = security.ID()
	reject(wrong, raw)
	wrong = q
	wrong.Resource = security.ID()
	reject(wrong, raw)
	_, unrelated, err := ed25519.GenerateKey(nil)
	must(err)
	defer clear(unrelated)
	wrong = q
	wrong.Attestation, err = claim.Sign(unrelated)
	must(err)
	reject(wrong, raw)
	wrong = q
	wrong.Ingress = saasHash([]byte("changed ingress"))
	reject(wrong, raw)
	changed := bytes.Clone(raw)
	changed[len(changed)-1] ^= 1
	reject(q, changed)
	// Exercise a short stream at the executor as well as the HTTP client's
	// Content-Length enforcement.
	if _, err := e.stageSaaSTargetHandoff(ctx, q, bytes.NewReader(raw[:len(raw)-1])); err == nil {
		t.Fatal("truncated file accepted")
	}
	assertAbsent()
	try("GET", "", "", nil, 404)
	try("PUT", "/payload", "application/octet-stream", raw, 404)
	spec := saasintegration.TargetHandoffSpec{ResourceVersion: q.Version, Attestation: q.Attestation}
	body, err := json.Marshal(spec)
	must(err)
	changedSpec := spec
	changedSpec.ResourceVersion++
	drift, err := json.Marshal(changedSpec)
	must(err)
	try("PUT", "", "application/json", drift, 409)
	policy(false)
	try("PUT", "", "application/json", body, 403)
	policy(true)
	reserved := try("PUT", "", "application/json", body, 202)
	if reserved.State != "reserved" || reserved.Receipt == "" {
		t.Fatalf("invalid admission: %+v", reserved)
	}
	if again := try("PUT", "", "application/json", body, 202); again != reserved {
		t.Fatal("admission changed the receipt")
	}
	restart, err := dao.Open(panelPath)
	must(err)
	if _, err := restart.Enqueue(model.Operation{Name: "site.resume", Resource: panelRef}); !errors.Is(err, saasintegration.ErrActivationBusy) {
		t.Fatalf("reopened panel did not retain the target fence: %v", err)
	}
	must(restart.DB.Close())
	try("PUT", "/payload", "application/octet-stream", raw[:len(raw)-1], 409)

	sent, feed := io.Pipe()
	defer sent.Close()
	defer feed.Close()
	done := make(chan error, 1)
	go func() {
		_, err := client.StageSaaSTargetHandoff(ctx, q, sent)
		done <- err
	}()
	_, err = feed.Write(raw[:1])
	must(err)
	// Once scratch exists, an in-flight upload must not block a fresh
	// status query or admit a second sender.
	scratch := filepath.Join(e.Root, "saas-site-handoffs", resource, ".target-"+claim.TargetRequest, "source.sqlite")
	for {
		if _, err := os.Stat(scratch); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("target not receiving")
		case <-time.After(10 * time.Millisecond):
		}
	}
	short, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	if _, err := client.ObserveSaaSTargetHandoff(short, q); !errors.Is(err, saasintegration.ErrActivationMissing) {
		t.Fatalf("status blocked behind inbound stream: %v", err)
	}
	reject(q, raw)
	replica := &Engine{Root: e.Root, Vault: e.Vault}
	if _, err := replica.stageSaaSTargetHandoff(short, q, bytes.NewReader(raw)); !errors.Is(err, saasintegration.ErrActivationBusy) {
		t.Fatalf("second executor received the same scratch: %v", err)
	}
	_, err = feed.Write(raw[1:])
	must(err)
	must(feed.Close())
	must(<-done)
	staged, err := client.ObserveSaaSTargetHandoff(ctx, q)
	must(err)
	if staged.State != "staged" || staged.SHA256 != desc.SHA256 || staged.Bytes != desc.Bytes {
		t.Fatalf("wrong receipt: %+v", staged)
	}
	repeated, err := client.StageSaaSTargetHandoff(ctx, q, bytes.NewReader(raw))
	must(err)
	if repeated != staged {
		t.Fatal("repeat changed destination receipt")
	}
	wrong = q
	wrong.Attestation.TargetRequest = security.ID()
	wrong.Attestation, err = wrong.Attestation.HandoffClaim.Sign(key)
	must(err)
	if _, err := client.StageSaaSTargetHandoff(ctx, wrong, bytes.NewReader(raw)); err == nil {
		t.Fatal("second request replaced the staged package")
	}
	if _, err := os.Stat(scratch); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("accepted archive left plaintext scratch")
	}
	if _, err := os.Lstat(filepath.Join(e.Root, "saas-managed", resource)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("staging created a live runtime")
	}

	if state := try("GET", "", "", nil, 200); state.State != "reconcile" || state.Receipt != reserved.Receipt {
		t.Fatalf("lost upload response incorrectly settled: %+v", state)
	}
	first := try("POST", "/reconcile", "", nil, 200)
	if first.State != "staged" || first.Receipt != reserved.Receipt || first.SHA256 != desc.SHA256 {
		t.Fatalf("reconciliation returned a new or invalid receipt: %+v", first)
	}
	if got := try("PUT", "/payload", "application/octet-stream", raw, 200); got != first {
		t.Fatal("duplicate transfer replaced the original receipt")
	}
	if got := try("GET", "", "", nil, 200); got != first {
		t.Fatal("status did not confirm staged data")
	}
	policy(false)
	try("GET", "", "", nil, 403)
	policy(true)

	// A status probe may not be reused against a different local state.
	accountRef := ref
	accountRef.Config = model.Config{"user": "isolated", "documentRoot": ref.Config.String("documentRoot")}
	account, err := e.ensureSiteAccount(ctx, accountRef, func(string) {})
	must(err)
	service, err := saasServiceFor(e.Root, resource, claim.Manifest, account, false)
	must(err)
	root, err := os.OpenRoot(e.Root)
	must(err)
	must(saasManagedMkdir(root, "saas-managed", 0, 0, 0711))
	must(saasManagedMkdir(root, "saas-managed/"+resource, 0, service.GID, 0751))
	must(root.Close())
	if _, err := client.ObserveSaaSTargetHandoff(ctx, q); !errors.Is(err, errSaaSConflict) {
		t.Fatalf("existing runtime was treated as staged: %v", err)
	}
	if got := try("GET", "", "", nil, 200); got.State != "reconcile" || got.Receipt != first.Receipt {
		t.Fatalf("drift was not reported against the original receipt: %+v", got)
	}
	// Test the installer with the original encrypted receipt, without opening
	// the candidate ingress. Prove a restart cannot replace a live state DB.
	stateDir := filepath.Join(e.Root, "saas-managed", resource)
	runtime, err := os.OpenRoot(stateDir)
	must(err)
	defer runtime.Close()
	must(saasManagedMkdir(runtime, "state", service.UID, service.GID, 0700))
	control, release, err := e.lockSaaSHandoff(ctx, resource, false)
	must(err)
	defer func() {
		if release != nil {
			release()
		}
	}()
	name := filepath.Join(stateDir, saasTargetMessagesFile)
	must(os.WriteFile(name, []byte("preserve a foreign state file"), 0600))
	if err := e.installSaaSTargetHandoff(ctx, control, runtime, service, q, candidate); err == nil {
		t.Fatal("installer replaced a pre-existing state file")
	}
	kept, err := os.ReadFile(name)
	must(err)
	if string(kept) != "preserve a foreign state file" {
		t.Fatal("pre-existing file changed")
	}
	must(os.Remove(name))
	must(e.installSaaSTargetHandoff(ctx, control, runtime, service, q, candidate))
	// Replay the exact committed journal as if the process exited just
	// before its no-replace rename.
	must(renameFileEntry(runtime, saasTargetMessagesFile, control, saasTargetInstallScratch, true))
	must(e.installSaaSTargetHandoff(ctx, control, runtime, service, q, candidate))
	must(checkTargetInstalled(control, runtime, q, candidate, claim.Manifest))
	sqlDB, err = sql.Open("sqlite", "file:"+name+"?mode=rw")
	must(err)
	var count int
	must(sqlDB.QueryRowContext(ctx, "SELECT value FROM counters WHERE document=18").Scan(&count))
	if count != 72 {
		t.Fatalf("installed wrong counter: %d", count)
	}
	_, err = sqlDB.ExecContext(ctx, `UPDATE counters SET value=73 WHERE document=18`)
	must(err)
	must(sqlDB.Close())
	must(e.installSaaSTargetHandoff(ctx, control, runtime, service, q, candidate))
	sqlDB, err = sql.Open("sqlite", "file:"+name+"?mode=ro")
	must(err)
	must(sqlDB.QueryRowContext(ctx, "SELECT value FROM counters WHERE document=18").Scan(&count))
	must(sqlDB.Close())
	if count != 73 {
		t.Fatalf("retry overwrote the active database, counter=%d", count)
	}
	if err := e.installSaaSTargetHandoff(ctx, control, runtime, service, q, security.ID()); err == nil {
		t.Fatal("changed candidate accepted after install")
	}
	must(os.Rename(name, name+".held"))
	if err := e.installSaaSTargetHandoff(ctx, control, runtime, service, q, candidate); err == nil {
		t.Fatal("lost installed runtime was silently overwritten")
	}
	must(os.Rename(name+".held", name))
	release()
	release = nil
	path := base + "/activations/" + claim.TargetRequest
	activation := saasintegration.ActivationSpec{ResourceVersion: q.Version, Candidate: candidate, Manifest: claim.Manifest}
	jsonCall("PUT", path, activation, nil, 409)
	activation.TargetHandoff = first.Receipt
	jsonCall("PUT", path, activation, nil, 400)
	activation.KeepDisabled = true
	different := activation
	different.Manifest = saasHash([]byte("another release"))
	jsonCall("PUT", path, different, nil, 409)
	policy(false)
	jsonCall("PUT", path, activation, nil, 403)
	policy(true)
	var queued, observed saasintegration.ActivationRecord
	jsonCall("PUT", path, activation, &queued, 202)
	if queued.Task == "" || queued.State != "queued" || queued.TargetHandoff != first.Receipt {
		t.Fatalf("unexpected activation acceptance: %+v", queued)
	}
	var replayed saasintegration.ActivationRecord
	jsonCall("PUT", path, activation, &replayed, 202)
	if replayed.Task != queued.Task || replayed.TargetHandoff != queued.TargetHandoff {
		t.Fatalf("activation replay changed its task or target receipt: %+v", replayed)
	}
	var cancelled, resumed saasintegration.ActivationRecord
	jsonCall("POST", path+"/cancel", nil, &cancelled, 200)
	if cancelled.State != "cancelled" || cancelled.Task != queued.Task || cancelled.TargetHandoff != first.Receipt {
		t.Fatalf("cancellation discarded the original restore request: %+v", cancelled)
	}
	app.Start()
	t.Cleanup(app.Stop)
	policy(false)
	jsonCall("POST", path+"/continue", nil, nil, 403)
	policy(true)
	jsonCall("POST", path+"/continue", nil, &resumed, 202)
	if resumed.State != "queued" || resumed.Task != queued.Task || resumed.TargetHandoff != first.Receipt {
		t.Fatalf("resume did not retain the original activation and target hold: %+v", resumed)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = output(cleanup, "systemctl", "disable", "--now", service.unit())
	})
	for {
		jsonCall("GET", path, nil, &observed, 200)
		if observed.State == "active" && observed.TargetHandoff == first.Receipt && observed.AccessMode == "disabled" {
			break
		}
		if observed.State == "interrupted" || observed.State == "failed" || ctx.Err() != nil {
			events, _ := store.Events(queued.Task, 0)
			journal, _ := output(ctx, "journalctl", "-u", service.unit(), "-n", "20", "--no-pager")
			t.Fatalf("target activation did not finish: %+v %+v %s", observed, events, journal)
		}
		time.Sleep(150 * time.Millisecond)
	}
	pubLeaf, _ := pem.Decode(chain)
	if pubLeaf == nil {
		t.Fatal("missing HTTPS fixture certificate")
	}
	visitor, closeProbe, err := saasPinnedTLSProbe(host, addresses[0], 443, saasHash(pubLeaf.Bytes), roots)
	must(err)
	defer closeProbe()
	page, err := visitor.Get("https://" + host + "/")
	must(err)
	got, err := io.ReadAll(page.Body)
	must(err)
	must(page.Body.Close())
	if page.StatusCode != http.StatusForbidden || string(got) != "SITE_DISABLED\n" {
		t.Fatalf("restored target was exposed without an enable request: %d %s", page.StatusCode, got)
	}
	targetKey := saasintegration.ActivationKey{Node: target, Principal: principal, Site: site, Request: claim.TargetRequest}
	settled, _, err := store.TargetHandoff(ctx, targetKey, resource)
	must(err)
	if settled.State != "activated" || settled.Receipt != first.Receipt {
		t.Fatalf("activation did not consume original hold: %+v", settled)
	}
	historical := try("GET", "", "", nil, 200)
	if historical.State != "activated" || historical.Receipt != first.Receipt {
		t.Fatalf("target status lost its historical receipt: %+v", historical)
	}
	// Even with the right live version, the activation read must not treat
	// a replaced runtime database as evidence of a valid restore.
	must(os.Rename(name, name+".held"))
	jsonCall("GET", path, nil, &observed, 200)
	must(os.Rename(name+".held", name))
	if observed.State != "reconcile" {
		t.Fatalf("active status accepted a missing installed inode: %+v", observed)
	}
	var state saasintegration.SitePolicyReceipt
	enable := base + "/policy-requests/" + security.ID()
	installedSite, err := store.ResourceContext(ctx, resource)
	must(err)
	if dao.SitePolicyMode(installedSite) != "disabled" {
		t.Fatal("target inventory disagrees with its HTTPS access policy")
	}
	jsonCall("GET", path, nil, &observed, 200)
	disabledVersion := observed.AccessPolicyVersion
	if observed.State != "active" || observed.AccessMode != "disabled" || disabledVersion < 1 ||
		disabledVersion != dao.SitePolicyVersion(installedSite) {
		t.Fatalf("recovered active receipt does not prove the exact disabled policy: %+v", observed)
	}
	jsonCall("PUT", enable, saasintegration.SitePolicySpec{ResourceVersion: installedSite.Revision, PolicyVersion: dao.SitePolicyVersion(installedSite),
		Installed: claim.TargetRequest, Mode: "enabled"}, &state, 202)
	for {
		jsonCall("GET", enable, nil, &state, 200)
		if state.State == "applied" {
			break
		}
		if state.State == "failed" || state.State == "interrupted" || ctx.Err() != nil {
			t.Fatalf("explicit access change did not reopen restored target: %+v", state)
		}
		time.Sleep(100 * time.Millisecond)
	}
	page, err = visitor.Get("https://" + host + "/")
	must(err)
	got, err = io.ReadAll(page.Body)
	must(err)
	must(page.Body.Close())
	if page.StatusCode != http.StatusOK || string(got) != string(pc) {
		t.Fatalf("explicit enable did not serve restored homepage: %d %s", page.StatusCode, got)
	}
	jsonCall("GET", path, nil, &observed, 200)
	if observed.State != "active" || observed.AccessMode != "enabled" || observed.AccessPolicyVersion != disabledVersion+1 {
		t.Fatal("fresh read did not reflect the separately enabled policy", observed)
	}
	t.Log("verified the original SQLite inode, HTTPS remaining disabled at restore, and explicit enable serving the original release")
}

// Exercise the private Unix executor trust check before a target resource
// exists. The ordinary single-domain stage must still reject the same proof.
func checkSaaSSignedTargetDomainAdmission(t *testing.T, ctx context.Context, store *dao.Store, client *Client, inst model.Resource,
	trust string, signer ed25519.PrivateKey, principal string, original saasintegration.HandoffClaim) {
	t.Helper()
	inst.Status = "ready"
	if err := store.Create(&inst); err != nil {
		t.Fatal(err)
	}
	to := &logic.SaaSProvision{Store: store, Executor: client}
	for _, mysql := range []bool{false, true} {
		claim := original
		claim.Site, claim.TargetRequest = security.ID(), security.ID()
		claim.Payload.Site = claim.Site
		key := saasintegration.ActivationKey{Node: claim.TargetNode, Site: claim.Site, Request: claim.TargetRequest, Principal: principal}
		first := "sqlite-handoff"
		if mysql {
			first = "mysql-handoff"
		}
		names := saasintegration.HandoffDomainManifest{Schema: 1, Primary: first + ".opsview.invalid", Generation: 3,
			Domains: []saasintegration.HandoffDomainEntry{{Domain: first + "-alias.opsview.invalid", Version: 3, RedirectHTTP: true}}}
		claim.DomainsSHA, _ = names.Digest()
		in := saasintegration.TargetHandoffDomainAdmission{TargetHandoffDomainInput: saasintegration.TargetHandoffDomainInput{SiteExpiresAt: time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339Nano),
			Source: claim.SourceNode, Archive: claim.Archive, Release: claim.Manifest, Domains: names, DomainsSHA: claim.DomainsSHA, Bytes: 1024}}
		var err error
		if mysql {
			bound := saasintegration.MySQLHandoffClaim{HandoffClaim: claim, Format: saasintegration.MySQLHandoffFormat, Database: saasintegration.MySQLHandoffDatabase{
				Resource: security.ID(), Instance: security.ID(), Version: 2, Identity: saasHash([]byte("identity")),
				ServerUUID: "ae93d779-9c93-47e3-8c63-8dddee94de89", Content: saasHash([]byte("content")), Charset: "utf8mb4",
				Collation: "utf8mb4_unicode_ci", Privilege: "readwrite", DumpSHA256: saasHash([]byte("dump")), DumpBytes: 1024, TargetServer: security.ID()}}
			in.MySQL, err = bound.Sign(signer)
		} else {
			in.Attestation, err = claim.Sign(signer)
		}
		if err != nil {
			t.Fatal(err)
		}
		if (saasintegration.TargetHandoffSpec{ResourceVersion: 1, Attestation: in.Attestation, MySQL: in.MySQL}).Valid(key) {
			t.Fatal("legacy staging accepted the aliased source signature")
		}
		checked := saasintegration.TargetHandoffDomainCheck{Node: key.Node, Site: key.Site, Request: key.Request, Source: in.Source,
			Archive: in.Archive, Release: in.Release, DomainsSHA: in.DomainsSHA, Bytes: in.Bytes, SiteExpiresAt: in.SiteExpiresAt,
			WebServer: inst.Config.String("software"), WebServerID: inst.ID, WebServerRevision: inst.Revision,
			Nginx: inst.ID, NginxRevision: inst.Revision, State: "domain_preflight_verified"}
		allow := func() bool { return true }
		bad := in
		if mysql {
			bad.MySQL.Payload.Bytes++
		} else {
			bad.Attestation.Payload.Bytes++
		}
		if err := to.ReserveHandoffDomains(ctx, key, checked, bad, "fixture", allow); !errors.Is(err, saasintegration.ErrActivationConflict) {
			t.Fatalf("changed payload passed signed admission: %v", err)
		}
		pub := filepath.Join(trust, claim.SourceNode+".pub")
		if err := os.Chmod(pub, 0644); err != nil {
			t.Fatal(err)
		}
		if err := to.ReserveHandoffDomains(ctx, key, checked, in, "fixture", allow); !errors.Is(err, saasintegration.ErrActivationConflict) {
			t.Fatalf("unprotected pinned key authorized admission: %v", err)
		}
		if err := os.Chmod(pub, 0600); err != nil {
			t.Fatal(err)
		}
		if err := to.ReserveHandoffDomains(ctx, key, checked, in, "fixture", allow); err != nil {
			t.Fatalf("authentic source did not reserve all names: %v", err)
		}
		if err := to.ReserveHandoffDomains(ctx, key, checked, in, "fixture", allow); err != nil {
			t.Fatalf("authentic original request did not replay: %v", err)
		}
		want, _ := in.Digest(key)
		var got string
		err = store.DB.QueryRowContext(ctx, `SELECT admission_sha256 FROM saas_target_handoff_domain_claims WHERE site_id=?`, key.Site).Scan(&got)
		if err != nil || got != want {
			t.Fatalf("target did not preserve original proof: %q %v", got, err)
		}
		if got, err := store.SaaSProvisionStatus(ctx, saasintegration.ProvisionKey{Node: key.Node, Site: key.Site, Request: key.Request,
			Principal: key.Principal}); !errors.Is(err, saasintegration.ErrProvisionMissing) {
			t.Fatalf("domain hold improperly authorized target provision: %+v %v", got, err)
		}
	}
	t.Log("protected peer trust and exact signed SQLite/MySQL receipts reserved the complete names via Unix executor; no target site was prepared")
}
