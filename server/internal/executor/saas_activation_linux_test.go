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
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

func TestSaaSActivationExecutorProcess(t *testing.T) {
	root := os.Getenv("OPSVIEW_SAAS_EXECUTOR_TEST_ROOT")
	if root == "" {
		t.Skip("only invoked by the isolated activation test")
	}
	var op model.Operation
	if err := json.NewDecoder(os.Stdin).Decode(&op); err != nil {
		t.Fatal(err)
	}
	engine := &Engine{Root: root}
	if err := engine.Initialize(); err != nil {
		t.Fatal(err)
	}
	_, err := engine.Execute(context.Background(), op, func(line string) {
		if line == saasLiveVerified {
			os.Exit(83)
		}
	})
	t.Fatalf("executor did not reach the receipt boundary: %v", err)
}

func TestSaaSActivationNativeNginx(t *testing.T) {
	e, inst, _, _ := saasNginxFixture(t)
	port := saasFreePort(t)
	for port == inst.Config.Int("port") || port == inst.Config.Int("statusPort") {
		port = saasFreePort(t)
	}
	tmp := t.TempDir()
	cert, key, ca, roots, clientCert := saasTLSFixture(t, tmp)
	node, principal, site, siteB := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32), strings.Repeat("d", 32)
	access := fmt.Sprintf(`{"node_id":%q,"clients":{%q:{"principal":%q,"release_sites":[%q,%q],"scopes":["node.read","release.read","release.write","release.test_activate"]}}}`, node, saasHash(clientCert.Certificate[0]), principal, site, siteB)
	policy := filepath.Join(tmp, "policy.json")
	if err := os.WriteFile(policy, []byte(access), 0600); err != nil {
		t.Fatal(err)
	}
	interrupted := strings.Repeat("4", 32)
	startedProcess := false
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg := saasintegration.Config{
		Address: "127.0.0.1:0", CertFile: cert, KeyFile: key, ClientCA: ca, Allowlist: policy, EnableInbox: true, InboxParent: tmp,
		TestIngress: &saasintegration.LocalTestIngress{Nginx: inst.ID, Port: port},
		Describe: func(context.Context, []string) (saasintegration.Node, error) {
			return saasintegration.Node{OpsViewVersion: "fixture"}, nil
		},
		ChangeLocalRelease: func(ctx context.Context, c saasintegration.LocalChange) (saasintegration.LocalActivation, error) {
			// Make an independent executor object per call: every continuation
			// must derive state from disk, not an in-memory request variable.
			replica := &Engine{Root: e.Root, Vault: e.Vault}
			op := model.Operation{Name: "instance.saas-local-release", Resource: inst, Params: model.Config{
				"node": c.Node, "principal": c.Principal, "site": c.Site, "request": c.Request, "expected": c.Expected,
				"upload": c.Upload, "manifest": c.Manifest, "rollback": c.Rollback, "action": c.Action, "panel_dir": tmp, "port": port,
			}}
			if c.Request == interrupted && c.Action == "activate" && c.Expected == strings.Repeat("3", 32) && !startedProcess && c.Manifest != "" {
				// The client sees an uncertain request while Nginx keeps
				// running. The subprocess exits after live health confirms
				// the new revision but before it can write the receipt.
				startedProcess = true
				request, _ := json.Marshal(op)
				proc := exec.CommandContext(ctx, executable, "-test.run", "^TestSaaSActivationExecutorProcess$")
				proc.Env = append(os.Environ(), "OPSVIEW_SAAS_EXECUTOR_TEST_ROOT="+e.Root)
				proc.Stdin = bytes.NewReader(request)
				out, failure := proc.CombinedOutput()
				var exit *exec.ExitError
				if !errors.As(failure, &exit) || exit.ExitCode() != 83 {
					t.Errorf("unexpected executor exit: %v %s", failure, out)
				}
				return saasintegration.LocalActivation{}, fmt.Errorf("executor stopped before receipt")
			}
			r, err := replica.Execute(ctx, op, func(s string) { t.Log(s) })
			return saasintegration.LocalActivation{State: r.String("state"), Revision: r.String("revision"), Active: r.String("active_revision"), Manifest: r.String("manifest_sha256")}, err
		},
	}
	server, err := saasintegration.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.Run() }()
	t.Cleanup(func() { _ = server.Shutdown(context.Background()); <-done })
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{clientCert}, MinVersion: tls.VersionTLS13}}
	defer transport.CloseIdleConnections()
	machine := &http.Client{Transport: transport, Timeout: 22 * time.Second}
	send := func(method, route, content string, b []byte, chunk bool, want int) []byte {
		t.Helper()
		r, err := http.NewRequest(method, "https://"+server.Addr().String()+"/api/v1/integrations/saas/"+route, bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("SaaS-Node-ID", node)
		if content != "" {
			r.Header.Set("Content-Type", content)
		}
		if chunk {
			r.Header.Set("Upload-Offset", "0")
			r.Header.Set("Upload-SHA256", saasHash(b))
		}
		resp, err := machine.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != want {
			t.Fatalf("%s %s got %d %s (%v)", method, route, resp.StatusCode, raw, err)
		}
		return raw
	}
	upload := func(s, id string, label string, verify bool) string {
		t.Helper()
		assets := []struct{ route, device, body string }{{"/assets/a.css", "", "body{}"}, {"/", "mobile", label + " mobile"}, {"/", "pc", label + " pc"}, {"/nested/", "pc", "nested " + label}}
		files := []map[string]any{}
		for _, asset := range assets {
			f := map[string]any{"url": asset.route, "sha256": saasHash([]byte(asset.body)), "size": len(asset.body)}
			if asset.device != "" {
				f["device"] = asset.device
			}
			files = append(files, f)
		}
		b, err := json.Marshal(map[string]any{"schema": 1, "release_id": id, "source_sha256": strings.Repeat("a", 64), "files": files})
		if err != nil {
			t.Fatal(err)
		}
		route := "sites/" + s + "/uploads/" + id
		raw := send("PUT", route, "application/json", b, false, 200)
		var receipt struct {
			Manifest string `json:"manifest_sha256"`
		}
		if json.Unmarshal(raw, &receipt) != nil {
			t.Fatalf("upload receipt: %s", raw)
		}
		if verify {
			for _, asset := range assets {
				raw := []byte(asset.body)
				digest := saasHash(raw)
				var blob struct {
					Offset int64 `json:"offset"`
				}
				if json.Unmarshal(send("GET", route+"/blobs/"+digest, "", nil, false, 200), &blob) != nil {
					t.Fatal("blob status")
				}
				if blob.Offset == 0 {
					send("PUT", route+"/blobs/"+digest, "application/octet-stream", raw, true, 200)
				}
			}
			send("POST", route+"/verify", "", nil, false, 200)
		}
		return receipt.Manifest
	}
	change := func(s, id string, fields map[string]string, want string) saasintegration.LocalActivation {
		t.Helper()
		path := "sites/" + s + "/test-activations/" + id
		var raw []byte
		if fields == nil {
			raw = send("GET", path, "", nil, false, 200)
		} else {
			b, _ := json.Marshal(fields)
			raw = send("PUT", path, "application/json", b, false, 200)
		}
		var result saasintegration.LocalActivation
		if json.Unmarshal(raw, &result) != nil || result.State != want {
			t.Fatalf("want %s: %s", want, raw)
		}
		return result
	}
	front := &http.Client{Timeout: time.Second}
	check := func(host, path, ua string, status int, body, revision string) {
		t.Helper()
		req, err := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d%s", port, path), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		// Reloads preserve in-flight connections. Check the entry a new visitor gets.
		req.Close = true
		req.Header.Set("User-Agent", ua)
		res, err := front.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		if res.StatusCode != status || (body != "" && string(b) != body) || res.Header.Get("X-OpsView-Revision") != revision {
			t.Fatalf("front %s %s: %d %q revision %q", host, path, res.StatusCode, b, res.Header.Get("X-OpsView-Revision"))
		}
	}
	id := func(s string) string { return strings.Repeat(s, 32) }
	v1 := id("1")
	v2 := id("2")
	r1 := id("3")
	r2 := id("4")
	r3 := id("5")
	back := map[string]string{"expected_revision": r2, "rollback_revision": r1}
	m1 := upload(site, v1, "v1", true)
	p1 := map[string]string{"expected_revision": "", "upload_request_id": v1, "manifest_sha256": m1}
	change(site, r1, p1, "active")
	host := saasTestHost(site, r1, false)
	check(host, "/", "desktop", 200, "v1 pc", r1)
	check(host, "/", "Android", 200, "v1 mobile", r1)
	check(host, "/assets/a.css", "desktop", 200, "body{}", r1)
	check(host, "/nested/", "mobile", 404, "", "")
	check(host, "/routes.json", "desktop", 404, "", "")
	check(host, "/nested/%2e%2e/", "desktop", 404, "", "")
	check("unregistered.invalid", "/", "desktop", 404, "", "")
	check(host+":1", "/", "desktop", 404, "", "")
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	_, err = io.WriteString(conn, "GET / HTTP/1.0\r\n\r\n")
	if err != nil {
		conn.Close()
		t.Fatal(err)
	}
	deniedResponse, err := io.ReadAll(conn)
	conn.Close()
	if err != nil || !bytes.HasPrefix(deniedResponse, []byte("HTTP/1.1 404 ")) || bytes.Contains(deniedResponse, []byte("v1 pc")) {
		t.Fatalf("missing Host reached the test site: %s (%v)", deniedResponse, err)
	}
	change(site, r1, p1, "active")
	change(siteB, r1, p1, "package_rejected")
	if state := change(siteB, r1, nil, "missing"); state.Active != "" {
		t.Fatal(state)
	}
	m2 := upload(site, v2, "v2", false)
	p2 := map[string]string{"expected_revision": r1, "upload_request_id": v2, "manifest_sha256": m2}
	change(site, id("9"), p2, "package_rejected")
	check(host, "/", "desktop", 200, "v1 pc", r1)
	upload(site, v2, "v2", true)
	p2["expected_revision"] = ""
	change(site, r2, p2, "conflict")
	p2["expected_revision"] = r1
	rawRequest, _ := json.Marshal(p2)
	send("PUT", "sites/"+site+"/test-activations/"+r2, "application/json", rawRequest, false, 503)
	check(host, "/", "desktop", 200, "v2 pc", r2)
	change(site, r2, nil, "reconcile")
	change(site, r3, back, "reconcile")
	change(site, r2, p2, "active")
	siteRoot, err := os.OpenRoot(filepath.Join(e.Root, "saas-sites", site))
	if err != nil {
		t.Fatal(err)
	}
	defer siteRoot.Close()
	if os.Geteuid() == 0 {
		// The digest is valid but the Nginx worker cannot open the file.
		// A failed candidate probe must keep desktop and mobile on v2.
		blob := filepath.Join(siteRoot.Name(), "versions", m1, saasHash([]byte("v1 mobile")))
		if err := os.Chmod(blob, 0400); err != nil {
			t.Fatal(err)
		}
		change(site, r3, back, "candidate_failed")
		check(host, "/", "desktop", 200, "v2 pc", r2)
		check(host, "/", "Android", 200, "v2 mobile", r2)
		if err := os.Chmod(blob, 0444); err != nil {
			t.Fatal(err)
		}
	}
	change(site, r3, back, "active")
	check(host, "/", "desktop", 200, "v1 pc", r3)
	change(site, r1, nil, "completed")
	change(site, r3, nil, "active")
	change(site, r1, p2, "conflict")
	otherUpload, otherRevision := id("7"), id("8")
	otherManifest := upload(siteB, otherUpload, "independent", true)
	change(siteB, otherRevision, map[string]string{"expected_revision": "", "upload_request_id": otherUpload, "manifest_sha256": otherManifest}, "active")
	check(saasTestHost(siteB, otherRevision, false), "/", "Android", 200, "independent mobile", otherRevision)
	check(host, "/", "desktop", 200, "v1 pc", r3)
	conf := filepath.Join(e.Root, "instances", inst.ID, "conf", "sites", "saas-test-"+site+".conf")
	raw, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conf, append(raw, []byte("# operator modification\n")...), 0644); err != nil {
		t.Fatal(err)
	}
	change(site, id("6"), map[string]string{"expected_revision": r3, "rollback_revision": r2}, "drift")
	change(site, r3, nil, "drift")
	check(host, "/", "desktop", 200, "v1 pc", r3)
}
