//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"opsview/internal/dao"
	"opsview/internal/logic"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
	"opsview/internal/service"
)

func TestSaaSProvisionNativeNginx(t *testing.T) {
	e, inst, _, _ := saasNginxFixture(t)
	tmp := t.TempDir()
	store, err := dao.Open(filepath.Join(tmp, "panel"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.DB.Close() })
	if err = store.Create(&inst); err != nil {
		t.Fatal(err)
	}
	cert, key, ca, roots, client := saasTLSFixture(t, tmp)
	node, principal := strings.Repeat("a", 32), strings.Repeat("b", 32)
	siteA, siteB, siteC, siteD := strings.Repeat("c", 32), strings.Repeat("d", 32), strings.Repeat("e", 32), strings.Repeat("f", 32)
	policy := filepath.Join(tmp, "policy.json")
	allowAbandon := false
	writePolicyFor := func(identity, sites string, auto bool) {
		scopes := `"node.read","site.provision","site.read"`
		if allowAbandon {
			scopes += `,"site.provision.abandon"`
		}
		if auto {
			scopes += `,"release.read","release.write","release.candidate"`
		}
		p := fmt.Sprintf(`{"node_id":%q,"clients":{%q:{"principal":%q,"scopes":[%s],"provision_sites":[%s],"provision_auto_enroll":%t,"release_owned_sites":%t,"provision_domain_suffixes":["provision.invalid"]}}}`, node, saasHash(client.Certificate[0]), identity, scopes, sites, auto, auto)
		if err := os.WriteFile(policy+".next", []byte(p), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(policy+".next", policy); err != nil {
			t.Fatal(err)
		}
	}
	writePolicy := func(sites string) { writePolicyFor(principal, sites, false) }
	grants := fmt.Sprintf(`%q,%q,%q,%q`, siteA, siteB, siteC, siteD)
	writePolicy(grants)
	backend := &logic.SaaSProvision{Store: store, CheckLocal: func(ctx context.Context, in saasintegration.PreflightInput) (saasintegration.SitePreflight, error) {
		current, err := store.ResourceContext(ctx, inst.ID)
		if err != nil {
			return saasintegration.SitePreflight{}, err
		}
		data, err := e.Execute(ctx, model.Operation{Name: "instance.saas-preflight", Resource: current, Params: model.Config{"domain": in.Domain}}, func(string) {})
		return saasintegration.SitePreflight{Nginx: current.ID, NginxRevision: current.Revision, Blocker: data.String("blocker")}, err
	}}
	srv, err := saasintegration.Open(saasintegration.Config{Address: "127.0.0.1:0", CertFile: cert, KeyFile: key, ClientCA: ca, Allowlist: policy, EnableProvision: true, EnableInbox: true, InboxParent: tmp, Provision: backend,
		EnableCandidate: true, CheckCandidate: func(ctx context.Context, in saasintegration.CandidateInput) (saasintegration.CandidateReceipt, error) {
			replica := &Engine{Root: e.Root, Vault: e.Vault}
			return logic.CheckSaaSCandidate(ctx, store, replica, tmp, in)
		}, ReadManagedSite: func(ctx context.Context, id string) (*saasintegration.ManagedSite, error) {
			r, err := store.ResourceContext(ctx, id)
			if err != nil {
				return nil, err
			}
			return &saasintegration.ManagedSite{Name: r.Name, Revision: r.Revision, State: r.Status, Kind: r.Config.String("type"), Disabled: r.Config.Bool("disabled")}, nil
		}, Describe: func(context.Context, []string) (saasintegration.Node, error) { return saasintegration.Node{}, nil }})
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan error, 1)
	go func() { stopped <- srv.Run() }()
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()); <-stopped })
	newClient := func(cert tls.Certificate, roots *tls.Config) *http.Client {
		roots.Certificates = []tls.Certificate{cert}
		tr := &http.Transport{TLSClientConfig: roots}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr, Timeout: 12 * time.Second}
	}
	httpClient := newClient(client, &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13})
	url := "https://" + srv.Addr().String() + "/api/v1/integrations/saas/"
	send := func(method, route, body string, want int, after ...string) []byte {
		t.Helper()
		req, err := http.NewRequest(method, url+route, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("SaaS-Node-ID", node)
		if len(after) > 0 {
			req.Header.Set("SaaS-Site-After", after[0])
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if method == http.MethodPut && strings.Contains(route, "/blobs/") {
			req.Header.Set("Content-Type", "application/octet-stream")
			req.Header.Set("Upload-Offset", "0")
			req.Header.Set("Upload-SHA256", saasHash([]byte(body)))
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != want {
			t.Fatalf("%s %s got %d %s: %v", method, route, resp.StatusCode, data, err)
		}
		return data
	}
	var discovered saasintegration.Node
	if err := json.Unmarshal(send("GET", "node", "", 200), &discovered); err != nil || !strings.Contains(strings.Join(discovered.Capabilities, ","), "site.provision") {
		t.Fatalf("missing provisioning capability: %v %v", discovered, err)
	}
	makeBody := func(domain, token string) string {
		spec := map[string]any{"domain": domain, "name": "企业迁移测试", "estimated_bytes": 1024}
		if token != "" {
			spec["preflight_token"] = token
		}
		raw, _ := json.Marshal(spec)
		return string(raw)
	}
	preflight := func(site, domain string) string {
		t.Helper()
		var x saasintegration.ProvisionCheck
		raw := send("POST", "sites/"+site+"/provision-preflight", makeBody(domain, ""), 200)
		if err := json.Unmarshal(raw, &x); err != nil || x.Token == "" || x.Node != node || x.Site != site || x.Domain != domain {
			t.Fatalf("bad preflight: %s %v", raw, err)
		}
		return x.Token
	}
	siteRoute := func(site, request string) string { return "sites/" + site + "/provisions/" + request }
	parseReceipt := func(raw []byte) saasintegration.ProvisionReceipt {
		t.Helper()
		var r saasintegration.ProvisionReceipt
		if err := json.Unmarshal(raw, &r); err != nil || r.Task == "" || r.Node != node {
			t.Fatalf("bad receipt: %s (%v)", raw, err)
		}
		return r
	}
	routeA, routeB, routeC, routeD := siteRoute(siteA, strings.Repeat("1", 32)), siteRoute(siteB, strings.Repeat("2", 32)), siteRoute(siteC, strings.Repeat("3", 32)), siteRoute(siteD, strings.Repeat("4", 32))
	abandonedID := strings.Repeat("7", 32)
	abandoned := siteRoute(siteA, abandonedID)
	send("POST", abandoned+"/abandon", "", 403)
	allowAbandon = true
	writePolicy(grants)
	send("GET", abandoned+"/abandon", "", 404)
	delayedToken := preflight(siteA, "a.provision.invalid")
	abandonment := send("POST", abandoned+"/abandon", "", 200)
	var receipt saasintegration.ProvisionAbandonReceipt
	if err := json.Unmarshal(abandonment, &receipt); err != nil || receipt.Node != node || receipt.Site != siteA ||
		receipt.Request != abandonedID || receipt.State != "abandoned_no_resources" || receipt.SealedAt == "" {
		t.Fatalf("invalid no-resources receipt: %s (%v)", abandonment, err)
	}
	for _, method := range []string{"POST", "GET"} {
		if raw := send(method, abandoned+"/abandon", "", 200); !bytes.Equal(raw, abandonment) {
			t.Fatalf("%s changed the closed request receipt: %s", method, raw)
		}
	}
	late := send("PUT", abandoned, makeBody("a.provision.invalid", delayedToken), 409)
	if !bytes.Contains(late, []byte("PROVISION_ABANDONED")) {
		t.Fatalf("late request did not hit the no-resources fence: %s", late)
	}
	writePolicyFor(strings.Repeat("6", 32), grants, false)
	send("GET", abandoned+"/abandon", "", 404)
	otherToken := preflight(siteA, "a.provision.invalid")
	send("PUT", abandoned, makeBody("a.provision.invalid", otherToken), 409)
	writePolicy(grants)
	send("GET", siteRoute(siteB, abandonedID)+"/abandon", "", 404)
	send("POST", siteRoute(siteB, abandonedID)+"/abandon", "", 409)
	send("POST", "sites/"+siteA+"/provision-preflight", makeBody("provision.invalid", ""), 403)
	send("POST", "sites/"+siteA+"/provision-preflight", `{"domain":"a.provision.invalid","name":"test","estimated_bytes":12,"rootDirectory":"/"}`, 400)
	send("POST", "sites/"+siteA+"/provision-preflight", `{"domain":"a.provision.invalid","name":"test","estimated_bytes":12,"mysql_instance_id":"`+strings.Repeat("f", 32)+`"}`, 403)
	send("GET", routeA, "", 404)
	domainA := "a.provision.invalid"
	tokenA := preflight(siteA, domainA)
	send("PUT", routeB, makeBody(domainA, tokenA), 412)
	send("PUT", routeA, makeBody("changed.provision.invalid", tokenA), 412)
	current, err := store.Resource(inst.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Update(&current); err != nil {
		t.Fatal(err)
	}
	send("PUT", routeA, makeBody(domainA, tokenA), 412)
	oldToken := preflight(siteA, domainA)
	if _, err = store.DB.Exec(`UPDATE saas_provision_preflights SET expires_at=0`); err != nil {
		t.Fatal(err)
	}
	send("PUT", routeA, makeBody(domainA, oldToken), 412)

	tokenA = preflight(siteA, domainA)
	var concurrent sync.WaitGroup
	results := make(chan string, 2)
	for i := 0; i < 2; i++ {
		concurrent.Add(1)
		go func() {
			defer concurrent.Done()
			r, err := http.NewRequest("PUT", url+routeA, strings.NewReader(makeBody(domainA, tokenA)))
			if err != nil {
				results <- err.Error()
				return
			}
			r.Header.Set("SaaS-Node-ID", node)
			r.Header.Set("Content-Type", "application/json")
			res, err := httpClient.Do(r)
			if err != nil {
				results <- err.Error()
				return
			}
			defer res.Body.Close()
			var x saasintegration.ProvisionReceipt
			if err := json.NewDecoder(res.Body).Decode(&x); err != nil || res.StatusCode != 202 {
				results <- fmt.Sprintf("%d: %v", res.StatusCode, err)
				return
			}
			results <- x.Task
		}()
	}
	concurrent.Wait()
	close(results)
	resultA := parseReceipt(send("GET", routeA, "", 200))
	send("POST", routeA+"/abandon", "", 409)
	send("POST", siteRoute(siteA, strings.Repeat("8", 32))+"/abandon", "", 409)
	for id := range results {
		if id != resultA.Task {
			t.Fatalf("duplicate did not return original task: %s != %s", id, resultA.Task)
		}
	}
	send("PUT", routeA, makeBody("changed.provision.invalid", tokenA), 409)
	tokenSameRequest := preflight(siteB, "b.provision.invalid")
	send("PUT", siteRoute(siteB, strings.Repeat("1", 32)), makeBody("b.provision.invalid", tokenSameRequest), 409)
	if r := parseReceipt(send("PUT", routeA, makeBody(domainA, tokenA), 202)); r != resultA {
		t.Fatal("repeat mutated a queued request")
	}
	// Use the application's actual restart logic. It must not reinterpret a
	// queued task as permission to create a site after restart.
	app := &logic.App{Store: store, Executor: provisionLostResponse{Executor: e}, Root: e.Root}
	app.SetSaaSProvisionPolicy(policy)
	app.Start()
	appRunning := true
	t.Cleanup(func() {
		if appRunning {
			app.Stop()
		}
	})
	r := parseReceipt(send("GET", routeA, "", 200))
	if r.State != "interrupted" || !r.Reconcile || !r.CanResume || r.Task != resultA.Task {
		t.Fatalf("missing original interrupted receipt: %+v", r)
	}
	send("PUT", routeA, makeBody(domainA, tokenA), 202)
	task, err := store.Task(r.Task)
	if err != nil || task.State != "interrupted" {
		t.Fatalf("duplicate replayed interrupted task: %+v %v", task, err)
	}
	sender := func(route, domain string) saasintegration.ProvisionReceipt {
		token := preflight(strings.Split(route, "/")[1], domain)
		return parseReceipt(send("PUT", route, makeBody(domain, token), 202))
	}
	queued := sender(routeB, "b.provision.invalid")
	deadline := time.Now().Add(12 * time.Second)
	for {
		r = parseReceipt(send("GET", routeB, "", 200))
		if r.State != "queued" && r.State != "running" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("site task did not complete")
		}
		time.Sleep(150 * time.Millisecond)
	}
	if r.State != "succeeded" || r.Reconcile || r.Task != queued.Task || r.Revision <= queued.Revision {
		task, _ := store.Task(r.Task)
		ev, _ := store.Events(r.Task, 0)
		t.Fatalf("prepare failed: %+v, %+v, %+v", r, task, ev)
	}
	var row saasintegration.ManagedSite
	if err = json.Unmarshal(send("GET", "sites/"+siteB, "", 200), &row); err != nil || !row.Disabled || row.State != "stopped" || row.Site != siteB {
		t.Fatalf("prepared site not visible: %+v %v", row, err)
	}
	send("GET", "sites/"+siteC, "", 404)
	result := parseReceipt(send("POST", routeA+"/resume", "", 202))
	if result.Task != resultA.Task || result.CanResume || result.Reconcile {
		t.Fatalf("resumed task changed identity: %+v", result)
	}
	for {
		result = parseReceipt(send("GET", routeA, "", 200))
		if result.State != "queued" && result.State != "running" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("resumed site was not processed")
		}
		time.Sleep(150 * time.Millisecond)
	}
	if result.State != "succeeded" || result.Task != resultA.Task {
		t.Fatalf("resumed task failed: %+v", result)
	}

	state, err := store.Task(r.Task)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := store.Resource(state.ResourceID)
	if err != nil || prepared.Status != "stopped" || !prepared.Config.Bool("disabled") || prepared.Config.String("documentRoot") != filepath.Join(e.Root, "sites", state.ResourceID, "www") {
		t.Fatalf("wrong prepared resource: %+v / %v", prepared, err)
	}
	if err = os.WriteFile(filepath.Join(prepared.Config.String("documentRoot"), "index.html"), []byte("private candidate"), 0644); err != nil {
		t.Fatal(err)
	}
	// The local virtual host itself must deny even if a candidate file exists.
	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	req, _ := http.NewRequest("GET", "http://127.0.0.1:"+strconv.Itoa(inst.Config.Int("port"))+"/", nil)
	req.Host = "b.provision.invalid"
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 403 || bytes.Contains(raw, []byte("private candidate")) {
		t.Fatalf("prepared site served candidate: %d %s", resp.StatusCode, raw)
	}
	// A panel edit is a reconciliation condition; the original success receipt
	// still identifies the exact version the machine prepared.
	if err = store.Update(&prepared); err != nil {
		t.Fatal(err)
	}
	updated := parseReceipt(send("GET", routeB, "", 200))
	if !updated.Reconcile || updated.Revision != r.Revision {
		t.Fatalf("lost immutable provision receipt: %+v", updated)
	}
	pendingD := sender(routeD, "lost.provision.invalid")
	waitD := func() saasintegration.ProvisionReceipt {
		t.Helper()
		limit := time.Now().Add(12 * time.Second)
		for {
			r := parseReceipt(send("GET", routeD, "", 200))
			if r.State != "queued" && r.State != "running" {
				return r
			}
			if time.Now().After(limit) {
				t.Fatal("lost response test timed out")
			}
			time.Sleep(150 * time.Millisecond)
		}
	}
	lost := waitD()
	if !lost.Reconcile || !lost.CanReconcile || lost.CanResume || lost.Task != pendingD.Task {
		t.Fatalf("cannot reconcile lost response: %+v", lost)
	}
	send("POST", routeD+"/resume", "", 409)
	originalTask, err := store.Task(lost.Task)
	if err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(e.Root, "instances", inst.ID, "conf", "sites", originalTask.ResourceID+".conf")
	before, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	// Disk drift must not be overwritten or attested by the verify-only path.
	changed := append(bytes.Clone(before), []byte("\n# external edit\n")...)
	if err = os.WriteFile(conf, changed, 0644); err != nil {
		t.Fatal(err)
	}
	send("POST", routeD+"/reconcile", "", 202)
	blocked := waitD()
	if !blocked.Reconcile || blocked.State == "succeeded" {
		t.Fatalf("operator drift was accepted: %+v", blocked)
	}
	if actual, _ := os.ReadFile(conf); !bytes.Equal(actual, changed) {
		t.Fatal("verify replay modified external edit")
	}
	if err = os.WriteFile(conf, before, 0644); err != nil {
		t.Fatal(err)
	}
	send("POST", routeD+"/reconcile", "", 202)
	recovered := waitD()
	if recovered.Reconcile || recovered.State != "succeeded" || recovered.Task != lost.Task {
		t.Fatalf("didn't recover original task: %+v", recovered)
	}
	if actual, _ := os.ReadFile(conf); !bytes.Equal(actual, before) {
		t.Fatal("verify replay applied a second Nginx config")
	}

	// Enable new-site registration for the approved suffix without granting
	// arbitrary control or asking the administrator to pre-register every ID.
	writePolicyFor(principal, "", true)
	siteAuto := strings.Repeat("9", 32)
	reqAuto := strings.Repeat("5", 32)
	routeAuto := siteRoute(siteAuto, reqAuto)
	auto := sender(routeAuto, "auto.provision.invalid")
	var preparedAuto saasintegration.ProvisionReceipt
	deadline = time.Now().Add(10 * time.Second)
	for {
		got := parseReceipt(send("GET", routeAuto, "", 200))
		if got.State == "succeeded" && !got.Reconcile {
			preparedAuto = got
			break
		}
		if got.State == "failed" || time.Now().After(deadline) {
			t.Fatalf("auto enrollment failed: %+v", got)
		}
		time.Sleep(150 * time.Millisecond)
	}
	var owned struct {
		Sites []saasintegration.ManagedSite `json:"sites"`
	}
	if err := json.Unmarshal(send("GET", "sites", "", 200), &owned); err != nil || len(owned.Sites) != 4 || owned.Sites[0].Site != siteAuto {
		t.Fatalf("unexpected owned site list: %+v (%v)", owned, err)
	}
	if err := json.Unmarshal(send("GET", "sites", "", 200, siteAuto), &owned); err != nil || len(owned.Sites) != 3 {
		t.Fatalf("cursor did not continue by site: %+v (%v)", owned, err)
	}
	release := strings.Repeat("6", 32)
	upload := "sites/" + siteAuto + "/uploads/" + release
	manifest := fmt.Sprintf(`{"schema":1,"release_id":%q,"source_sha256":%q,"files":[{"url":"/assets/test.css","sha256":%q,"size":6},{"url":"/","device":"mobile","sha256":%q,"size":1},{"url":"/detail.html","device":"mobile","sha256":%q,"size":1},{"url":"/","device":"pc","sha256":%q,"size":1},{"url":"/detail.html","device":"pc","sha256":%q,"size":1}]}`, release, strings.Repeat("7", 64), saasHash([]byte("body{}")), saasHash([]byte("m")), saasHash([]byte("m")), saasHash([]byte("p")), saasHash([]byte("p")))
	var uploadReceipt struct {
		Manifest string `json:"manifest_sha256"`
	}
	if err := json.Unmarshal(send("PUT", upload, manifest, 200), &uploadReceipt); err != nil || uploadReceipt.Manifest == "" {
		t.Fatalf("upload receipt: %+v (%v)", uploadReceipt, err)
	}
	send("GET", upload, "", 200)
	send("GET", "sites/"+siteC+"/uploads/"+release, "", 403)
	candidateRoute := "sites/" + siteAuto + "/candidates/" + strings.Repeat("8", 32)
	candidateBody := func(revision int, manifest string) string {
		return fmt.Sprintf(`{"resource_version":%d,"upload_request_id":%q,"manifest_sha256":%q}`, revision, release, manifest)
	}
	body := candidateBody(preparedAuto.Revision, uploadReceipt.Manifest)
	parseCandidate := func(raw []byte, state string) saasintegration.CandidateReceipt {
		t.Helper()
		var receipt saasintegration.CandidateReceipt
		if err := json.Unmarshal(raw, &receipt); err != nil || receipt.State != state || receipt.Site != siteAuto || receipt.Node != node || receipt.Request != strings.Repeat("8", 32) {
			t.Fatalf("want %s: %s (%v)", state, raw, err)
		}
		return receipt
	}
	send("GET", candidateRoute, "", 404)
	send("PUT", candidateRoute, strings.TrimSuffix(body, "}")+`,"directory":"/"}`, 400)
	parseCandidate(send("PUT", candidateRoute, candidateBody(preparedAuto.Revision-1, uploadReceipt.Manifest), 200), "conflict")
	parseCandidate(send("PUT", candidateRoute, body, 200), "package_rejected")
	parseCandidate(send("GET", candidateRoute, "", 200), "pending_verification")
	parseCandidate(send("PUT", candidateRoute, candidateBody(preparedAuto.Revision, strings.Repeat("0", 64)), 200), "conflict")
	for _, blob := range []string{"m", "p", "body{}"} {
		send("PUT", upload+"/blobs/"+saasHash([]byte(blob)), blob, 200)
	}
	send("POST", upload+"/verify", "", 200)
	verified := parseCandidate(send("PUT", candidateRoute, body, 200), "static_verified")
	if verified.ResourceVersion != preparedAuto.Revision || verified.Manifest != uploadReceipt.Manifest {
		t.Fatalf("wrong candidate binding: %+v", verified)
	}
	if reused := parseCandidate(send("GET", candidateRoute, "", 200), "static_verified"); reused != verified {
		t.Fatal("receipt changed after recreating executor")
	}
	if reused := parseCandidate(send("PUT", candidateRoute, body, 200), "static_verified"); reused != verified {
		t.Fatal("receipt changed on repeated request")
	}
	if err := probeSaaSDisabled(context.Background(), inst, "auto.provision.invalid"); err != nil {
		t.Fatalf("private candidate opened the real ingress: %v", err)
	}
	binding, err := store.ResolveSaaSProvision(context.Background(), saasintegration.ProvisionKey{Node: node, Principal: principal, Site: siteAuto})
	if err != nil {
		t.Fatal(err)
	}
	liveConf := filepath.Join(e.Root, "instances", inst.ID, "conf", "sites", binding+".conf")
	original, err := os.ReadFile(liveConf)
	if err != nil {
		t.Fatal(err)
	}
	drift := append(bytes.Clone(original), []byte("\n# external candidate test edit\n")...)
	if err := os.WriteFile(liveConf, drift, 0644); err != nil {
		t.Fatal(err)
	}
	parseCandidate(send("GET", candidateRoute, "", 200), "drift")
	if current, err := os.ReadFile(liveConf); err != nil || !bytes.Equal(current, drift) {
		t.Fatalf("candidate lookup overwrote live ingress: %v", err)
	}
	if err := os.WriteFile(liveConf, original, 0644); err != nil {
		t.Fatal(err)
	}
	runtimeRelease := strings.Repeat("a", 32)
	runtimeUpload := "sites/" + siteAuto + "/uploads/" + runtimeRelease
	view := saasruntime.SearchView{Token: "SAASSEARCH" + strings.Repeat("1", 38), Shell: "<h1>SEARCH</h1><!--saas-search-results--><!--saas-search-pagination-->", Layout: "normal-list", Empty: "<p>Empty</p>",
		Documents: []saasruntime.SearchDocument{{ID: 17, Path: "/detail.html", Title: "Local", HTML: "<article>Local</article>"}}}
	definition := saasruntime.Definition{Schema: 1, Site: siteAuto, Release: runtimeRelease,
		Forms:    map[string]saasruntime.FormDefinition{"0:17": {TypeID: 17, Language: "cn", Name: "留言", Review: true, Fields: []saasruntime.FormField{{ID: 4, Name: "姓名", Required: true}}}},
		Counters: map[string]saasruntime.CounterBinding{"17": {URL: "/detail.html", Baseline: 7}},
		Search:   &saasruntime.SearchDefinition{Default: &saasruntime.SearchCatalog{Options: saasruntime.SearchOptions{Contract: 1, Language: "cn", Mode: "default"}, Devices: map[string]saasruntime.SearchView{"pc": view, "mobile": view}}}}
	runtimeData, err := json.Marshal(definition)
	if err != nil {
		t.Fatal(err)
	}
	runtimeDefinition := string(runtimeData)
	runtimeDigest := saasHash([]byte(runtimeDefinition))
	runtimePackage := strings.Replace(strings.Replace(manifest, `"schema":1`, `"schema":2`, 1), release, runtimeRelease, 1)
	runtimePackage = strings.TrimSuffix(runtimePackage, "}") + fmt.Sprintf(`,"runtime":{"sha256":%q,"size":%d}}`, runtimeDigest, len(runtimeDefinition))
	if err := json.Unmarshal(send("PUT", runtimeUpload, runtimePackage, 200), &uploadReceipt); err != nil {
		t.Fatal(err)
	}
	// Public files are reused, but runtime bytes still require a private upload.
	send("POST", runtimeUpload+"/verify", "", 409)
	send("PUT", runtimeUpload+"/blobs/"+runtimeDigest, runtimeDefinition, 200)
	send("POST", runtimeUpload+"/verify", "", 200)
	bundleRoute := "sites/" + siteAuto + "/candidates/" + strings.Repeat("b", 32)
	bundleBody := fmt.Sprintf(`{"resource_version":%d,"upload_request_id":%q,"manifest_sha256":%q}`, preparedAuto.Revision, runtimeRelease, uploadReceipt.Manifest)
	var bundled saasintegration.CandidateReceipt
	if err := json.Unmarshal(send("PUT", bundleRoute, bundleBody, 200), &bundled); err != nil || bundled.State != "runtime_verified" {
		t.Fatalf("managed runtime bundle rejected: %+v %v", bundled, err)
	}
	var verifiedRuntime saasintegration.CandidateReceipt
	if err := json.Unmarshal(send("GET", bundleRoute, "", 200), &verifiedRuntime); err != nil || verifiedRuntime != bundled {
		t.Fatalf("runtime proof changed after restarting executor: %+v %v", verifiedRuntime, err)
	}
	panelSite, err := store.Resource(binding)
	if err != nil {
		t.Fatal(err)
	}
	candidateOwner := saasCandidateOwner{Node: node, Principal: principal, Site: siteAuto, Resource: binding}
	candidateWorkspace, layout, err := e.saasLoadManagedCandidate(t.Context(), panelSite, candidateOwner, bundled.Request, bundled.Manifest)
	if err != nil || layout.Runtime == nil || layout.Release != runtimeRelease {
		t.Fatalf("verified runtime was not admitted to installer: %v", err)
	}
	candidateWorkspace.Close()
	for _, mismatch := range []struct {
		site              model.Resource
		owner             saasCandidateOwner
		request, manifest string
	}{
		{panelSite, candidateOwner, bundled.Request, strings.Repeat("1", 64)},
		{panelSite, saasCandidateOwner{Node: node, Principal: strings.Repeat("7", 32), Site: siteAuto, Resource: binding}, bundled.Request, bundled.Manifest},
		{model.Resource{ID: binding, Kind: "site", Revision: panelSite.Revision + 1, Config: panelSite.Config}, candidateOwner, bundled.Request, bundled.Manifest},
	} {
		if wrong, _, err := e.saasLoadManagedCandidate(t.Context(), mismatch.site, mismatch.owner, mismatch.request, mismatch.manifest); err == nil {
			wrong.Close()
			t.Fatal("installer accepted runtime for a different snapshot or principal")
		}
	}
	private := filepath.Join(e.Root, "saas-candidates", binding, "versions", uploadReceipt.Manifest, "runtime.json")
	if got, err := os.ReadFile(private); err != nil || string(got) != runtimeDefinition {
		t.Fatalf("candidate runtime file not sealed: %v", err)
	}
	if info, err := os.Lstat(private); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("candidate runtime file was not private: %v", err)
	}
	promote := strings.Repeat("e", 32)
	publicURL := "/assets/dynamic.txt"
	publicPackage := strings.Replace(manifest, release, promote, 1)
	publicPackage = strings.Replace(publicPackage, `"files":[`, fmt.Sprintf(`"files":[{"url":%q,"sha256":%q,"size":%d},`, publicURL, runtimeDigest, len(runtimeDefinition)), 1)
	publicUpload := "sites/" + siteAuto + "/uploads/" + promote
	send("PUT", publicUpload, publicPackage, 200)
	var blobState struct{ Offset int64 }
	if err := json.Unmarshal(send("GET", publicUpload+"/blobs/"+runtimeDigest, "", 200), &blobState); err != nil || blobState.Offset != 0 {
		t.Fatalf("private runtime bytes were promoted to an asset: %+v %v", blobState, err)
	}
	// The exact same TLS connection can be remapped to another principal,
	// but that principal must never acquire the old site's inbox or records.
	writePolicyFor(strings.Repeat("7", 32), "", true)
	send("GET", upload, "", 403)
	send("GET", routeAuto, "", 404)
	send("GET", "sites/"+siteAuto, "", 404)
	send("GET", candidateRoute, "", 404)
	altToken := preflight(siteAuto, "alternate.provision.invalid")
	send("PUT", routeAuto, makeBody("alternate.provision.invalid", altToken), 409)
	writePolicy(grants)
	send("GET", routeAuto, "", 403)
	if auto.Task == "" {
		t.Fatal("auto enrollment lost task identity")
	}

	app.Stop()
	appRunning = false
	claimed := sender(routeC, "c.provision.invalid")
	attempted, _, err := store.Claim()
	if err != nil || attempted.ID != claimed.Task {
		t.Fatalf("claim did not preserve task: %+v %v", attempted, err)
	}
	if err = store.Finish(attempted.ID, "interrupted", "isolated worker interrupted"); err != nil {
		t.Fatal(err)
	}
	if disputed := parseReceipt(send("GET", routeC, "", 200)); disputed.CanResume || !disputed.Reconcile {
		t.Fatalf("unsafe interrupted receipt: %+v", disputed)
	}
	send("POST", routeC+"/resume", "", 409)

	writePolicy(fmt.Sprintf(`%q`, siteB))
	send("GET", routeA, "", 403)
	send("GET", routeC, "", 403)
	send("GET", routeB, "", 200)
}

// Fail only after the real executor has saved the disabled ingress, so the
// machine client sees the exact state after an unacknowledged side effect.
type provisionLostResponse struct{ service.Executor }

func (x provisionLostResponse) Execute(ctx context.Context, op model.Operation, emit func(string)) (model.Config, error) {
	out, err := x.Executor.Execute(ctx, op, emit)
	if err == nil && op.Name == "site.saas-prepare" && op.Resource.Config.String("domains") == "lost.provision.invalid" {
		return nil, errors.New("fixture: lost executor response")
	}
	return out, err
}
