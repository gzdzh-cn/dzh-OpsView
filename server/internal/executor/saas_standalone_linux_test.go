//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
)

func TestSaaSStandaloneRuntimeNativeNginx(t *testing.T) {
	testSaaSStandaloneRuntimeNativeNginx(t, false)
}

func TestSaaSAliasRuntimeNativeNginx(t *testing.T) {
	if os.Getenv("OPSVIEW_SAAS_CDN_FIXTURE") != "isolated-container" {
		t.Skip("fixed ports are only used in the isolated container")
	}
	testSaaSStandaloneRuntimeNativeNginx(t, true)
}

func testSaaSStandaloneRuntimeNativeNginx(t *testing.T, withAlias bool) {
	t.Helper()
	binary := os.Getenv("OPSVIEW_SAAS_SITE_TEST_BINARY")
	if binary == "" {
		t.Skip("build stand-alone site executable for the isolated Linux suite")
	}
	httpPort := 80
	if !withAlias {
		httpPort = saasFreePort(t)
	}
	e, nginx, _, _ := saasNginxFixtureAt(t, "/tmp", httpPort)
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	dir, err := os.MkdirTemp("/tmp", "opsview-runtime-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	site := strings.Repeat("d", 32)
	host := "standalone.s.invalid"
	port := nginx.Config.Int("port")
	tlsPort := 443
	if !withAlias {
		tlsPort = saasFreePort(t)
	}
	_, authority := saasIngressAuthority(host, tlsPort, 443)
	_, httpAuthority := saasIngressAuthority(host, port, 80)
	resource := strings.Repeat("e", 32)
	assetRoute := "/uploads/img/20261203/" + strings.Repeat("b", 32) + ".png"
	assetSHA := saasHash([]byte("first published picture"))
	const cdnKey = "FixtureKey20261203"
	const cdnHost = "edge.s.invalid"
	edgeRoute := "/uploads/img/20261203/" + strings.Repeat("c", 32) + ".png"
	edgeBytes := []byte("CDN-only image")
	edgeSHA := saasHash(edgeBytes)
	var edgeMode atomic.Int32
	cdnFixture := !withAlias && os.Getenv("OPSVIEW_SAAS_CDN_FIXTURE") == "isolated-container"
	if cdnFixture {
		// The fixture runs only in the disposable, network-disabled container.
		hosts, err := os.OpenFile("/etc/hosts", os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, err = fmt.Fprintln(hosts, "127.0.0.13 "+cdnHost)
		if closeErr := hosts.Close(); err != nil || closeErr != nil {
			t.Fatal(err, closeErr)
		}
		edgeRoot := filepath.Join(dir, "test-edge")
		saasIngressTestCertificate(t, edgeRoot, cdnHost)
		edgeCert := filepath.Join(edgeRoot, "cert", "fullchain.pem")
		t.Setenv("SSL_CERT_FILE", edgeCert)
		listener, err := net.Listen("tcp", "127.0.0.13:443")
		if err != nil {
			t.Fatal(err)
		}
		sum := saasHash([]byte(edgeRoute))
		expectedPath := "/saas-delivery/v1/" + site + "/" + sum + "/" + edgeSHA + "/" + filepath.Base(edgeRoute)
		edge := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			q := req.URL.Query()
			stamp := q.Get("t")
			end, err := strconv.ParseInt(stamp, 16, 64)
			sign := md5.Sum([]byte(cdnKey + req.URL.EscapedPath() + stamp))
			if err != nil || end <= time.Now().Unix() || q.Get("sign") != fmt.Sprintf("%x", sign) || req.Host != cdnHost || req.URL.Path != expectedPath {
				http.Error(w, "invalid fixture signature", 403)
				return
			}
			switch edgeMode.Load() {
			case 1:
				_, _ = w.Write(bytes.Repeat([]byte{'x'}, len(edgeBytes)))
			case 2:
				http.NotFound(w, req)
			case 3:
				http.Redirect(w, req, req.URL.String(), 302)
			default:
				_, _ = w.Write(edgeBytes)
			}
		}), ReadHeaderTimeout: time.Second}
		go func() { _ = edge.ServeTLS(listener, edgeCert, filepath.Join(edgeRoot, "cert", "key.pem")) }()
		t.Cleanup(func() { _ = edge.Close() })
		const credentialRoot = "/etc/opsview-saas-cdn"
		if err := os.Mkdir(credentialRoot, 0755); err != nil {
			t.Fatal("isolated credential directory must not exist:", err)
		}
		t.Cleanup(func() { _ = os.Remove(credentialRoot) })
		name := filepath.Join(credentialRoot, site+".json")
		data, _ := json.Marshal(map[string]any{
			"site_id": site, "provider": "qiniu", "host": cdnHost, "signing_key": cdnKey, "allow_release_references": true,
			"assets": map[string][]string{
				assetRoute: {assetSHA},
				"/uploads/img/20261203/" + strings.Repeat("a", 32) + ".png": {assetSHA},
			},
		})
		if err := os.WriteFile(name, data, 0640); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Remove(name) })
		if err := os.Chown(name, 0, 65534); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0711); err != nil {
		t.Fatal(err)
	}
	certDir := filepath.Join(e.Root, "sites", resource)
	roots := saasIngressTestCertificate(t, certDir, host)
	const alias = "secondary.s.invalid"
	aliasCertDir := filepath.Join(e.Root, "sites", "secondary-fixture")
	var aliasClient *http.Client
	var aliasFingerprint string
	var aliasRoots *x509.CertPool
	aliasRedirect := false
	if withAlias {
		aliasRoots = saasIngressTestCertificate(t, aliasCertDir, alias)
		cr, err := os.OpenRoot(aliasCertDir)
		if err != nil {
			t.Fatal(err)
		}
		sum, err := saasVerifyInstalledCertificate(cr, alias, aliasRoots, time.Now())
		_ = cr.Close()
		if err != nil {
			t.Fatal(err)
		}
		var closeFn func()
		aliasFingerprint = sum
		aliasClient, closeFn, err = saasPinnedTLSProbe(alias, netip.MustParseAddr("127.0.0.1"), tlsPort, sum, aliasRoots)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(closeFn)
	}
	siteDir := filepath.Join(dir, "saas-managed", resource)
	candidatePath := filepath.Join(dir, "candidate")
	if err := os.MkdirAll(filepath.Join(candidatePath, "versions"), 0700); err != nil {
		t.Fatal(err)
	}
	candidate, err := os.OpenRoot(candidatePath)
	if err != nil {
		t.Fatal(err)
	}
	defer candidate.Close()
	base := saasruntime.LocalPolicy{Version: 1, Policy: saasruntime.AccessPolicy{Site: site, Name: "独立站点", Authorities: []string{authority}, Expires: time.Now().Add(time.Hour), Enabled: true, ContentEnabled: true, FormsEnabled: true}}
	writePolicy := func(policy saasruntime.LocalPolicy) {
		t.Helper()
		raw, _ := json.Marshal(policy)
		file := filepath.Join(siteDir, "policy.json")
		if err := os.WriteFile(file+".next", raw, 0640); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(file+".next", 0, 65534); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(file+".next", file); err != nil {
			t.Fatal(err)
		}
	}
	makeVersion := func(id, label string) (saasService, string, saasLayout, saasruntime.Definition) {
		t.Helper()
		manifest := saasHash([]byte(id))
		folder := filepath.Join(candidatePath, "versions", manifest)
		if err := os.MkdirAll(folder, 0700); err != nil {
			t.Fatal(err)
		}
		withDefinition := saasruntime.Definition{Schema: 1, Site: site, Release: id,
			Forms:    map[string]saasruntime.FormDefinition{"0:17": {TypeID: 17, Name: "留言", Language: "cn", Fields: []saasruntime.FormField{{ID: 4, Name: "姓名", Required: true}}}},
			Counters: map[string]saasruntime.CounterBinding{"17": {URL: "/detail.html", Baseline: 7}},
		}
		dynamic, _ := json.Marshal(withDefinition)
		layout := saasLayout{Release: id, Runtime: &saasintegration.RuntimeFile{SHA256: saasHash(dynamic), Size: int64(len(dynamic))}}
		for _, device := range []string{"pc", "mobile"} {
			raw := []byte(label + " " + device)
			digest := saasHash(raw)
			if err := os.WriteFile(filepath.Join(folder, digest), raw, 0444); err != nil {
				t.Fatal(err)
			}
			for _, url := range []string{"/", "/detail.html"} {
				layout.Files = append(layout.Files, saasintegration.StaticFile{URL: url, Device: device, SHA256: digest, Size: int64(len(raw))})
			}
		}
		asset := []byte("body { color: navy; }")
		digest := saasHash(asset)
		if err := os.WriteFile(filepath.Join(folder, digest), asset, 0444); err != nil {
			t.Fatal(err)
		}
		layout.Files = append(layout.Files, saasintegration.StaticFile{URL: "/style.css", SHA256: digest, Size: int64(len(asset))})
		picture := []byte(label + " published picture")
		pictureSHA := saasHash(picture)
		if err := os.WriteFile(filepath.Join(folder, pictureSHA), picture, 0444); err != nil {
			t.Fatal(err)
		}
		layout.Files = append(layout.Files, saasintegration.StaticFile{URL: assetRoute, SHA256: pictureSHA, Size: int64(len(picture))})
		if cdnFixture && label == "first" {
			layout.Files = append(layout.Files, saasintegration.StaticFile{URL: edgeRoute, SHA256: edgeSHA, Size: int64(len(edgeBytes)), CDN: true})
		}
		if err := os.WriteFile(filepath.Join(folder, "runtime.json"), dynamic, 0600); err != nil {
			t.Fatal(err)
		}
		service := saasService{Resource: resource, Manifest: manifest, Directory: siteDir, SockDir: filepath.Join(dir, "sr", saasHash([]byte(resource + ":" + manifest))[:32]), UID: 65534, GID: 65534, NginxGID: 33}
		def, err := service.install(ctx, candidate, layout, site, "https", base)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := service.install(ctx, candidate, layout, site, "https", base); err != nil {
			t.Fatal("verified release installation is not repeatable:", err)
		}
		return service, filepath.Join(siteDir, "versions", manifest), layout, def
	}
	first, firstFiles, firstLayout, firstDef := makeVersion(strings.Repeat("1", 32), "first")
	second, secondFiles, secondLayout, secondDef := makeVersion(strings.Repeat("2", 32), "second")
	if withAlias {
		raw, err := json.Marshal(saasruntime.LocalAliases{Schema: 1, Site: site, Primary: host, Domains: []string{alias}})
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(siteDir, saasruntime.LocalAliasFile)
		if err := os.WriteFile(file, raw, 0640); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(file, 0, 65534); err != nil {
			t.Fatal(err)
		}
	}
	start := func(service saasService, def saasruntime.Definition) (*exec.Cmd, string, func()) {
		t.Helper()
		socket := service.socket()
		proc := exec.CommandContext(ctx, binary, "--site-directory", siteDir, "--manifest", service.Manifest, "--socket-directory", service.SockDir, "--socket-group", "33")
		proc.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534, NoSetGroups: false}}
		proc.Stdout, proc.Stderr = os.Stdout, os.Stderr
		if err := proc.Start(); err != nil {
			t.Fatal(err)
		}
		stopped := make(chan struct{})
		var processErr error
		go func() { defer close(stopped); processErr = proc.Wait() }()
		cleanup := func() { _ = proc.Process.Kill(); <-stopped }
		t.Cleanup(cleanup)
		for i := 0; i < 100; i++ {
			if st, err := os.Lstat(socket); err == nil && st.Mode().Perm() == 0660 {
				if err := service.probe(ctx, def, authority); err != nil {
					t.Fatal(err)
				}
				return proc, socket, cleanup
			}
			select {
			case <-stopped:
				t.Fatalf("independent site exited: %v", processErr)
			case <-time.After(25 * time.Millisecond):
			}
		}
		t.Fatal("standalone runtime socket never opened")
		return nil, "", nil
	}
	proc, socket1, stop1 := start(first, firstDef)
	start(second, secondDef)
	ingress, err := os.OpenRoot(filepath.Join(e.Root, "instances", nginx.ID, "conf", "sites"))
	if err != nil {
		t.Fatal(err)
	}
	defer ingress.Close()
	workspace, err := os.OpenRoot(siteDir)
	if err != nil {
		t.Fatal(err)
	}
	defer workspace.Close()
	stopped := fmt.Appendf(nil, "server { listen %d; server_name %s; return 403; }\n", port, host)
	if err := saasAtomic(ingress, resource+".conf", 0644, stopped); err != nil {
		t.Fatal(err)
	}
	if err := e.nginx(ctx, nginx, func(line string) { t.Log(line) }, "-s", "reload"); err != nil {
		t.Fatal(err)
	}
	certRoot, err := os.OpenRoot(certDir)
	if err != nil {
		t.Fatal(err)
	}
	defer certRoot.Close()
	fingerprint, err := saasVerifyInstalledCertificate(certRoot, host, roots, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := saasVerifyInstalledCertificate(certRoot, "different.s.invalid", roots, time.Now()); err == nil {
		t.Fatal("certificate was accepted for an unregistered name")
	}
	frontend, closeFrontend, err := saasPinnedTLSProbe(host, netip.MustParseAddr("127.0.0.1"), tlsPort, fingerprint, roots)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFrontend()
	send := func(method, route string, device ...string) (int, string, error) {
		request, err := http.NewRequestWithContext(ctx, method, "https://"+authority+route, bytes.NewBufferString("{}"))
		if err != nil {
			return 0, "", err
		}
		request.Host = authority
		if len(device) > 0 {
			request.Header.Set("User-Agent", device[0])
		}
		if method == "POST" {
			request.Header.Set("Origin", "https://"+authority)
			request.Header.Set("Content-Type", "application/json")
		}
		response, err := frontend.Do(request)
		if err != nil {
			return 0, "", err
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		return response.StatusCode, string(body), err
	}
	check := func(method, route string, code int, part string, device ...string) {
		t.Helper()
		deadline := time.Now().Add(4 * time.Second)
		for {
			status, body, err := send(method, route, device...)
			if err == nil && status == code && strings.Contains(body, part) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s %s expected %d %q, got %d %q (%v)", method, route, code, part, status, body, err)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	oldReady, stopProbe := context.WithTimeout(ctx, 4*time.Second)
	defer stopProbe()
	for {
		if err := probeSaaSDisabled(oldReady, nginx, httpAuthority); err == nil {
			break
		}
		select {
		case <-oldReady.Done():
			t.Fatal("initial HTTP listener was not stopped")
		case <-time.After(50 * time.Millisecond):
		}
	}
	current := saasActivated{}
	old := stopped
	layouts := map[string]saasLayout{first.Manifest: firstLayout, second.Manifest: secondLayout}
	probe := func(ctx context.Context, version saasActivated) error {
		if version == (saasActivated{}) {
			return probeSaaSDisabled(ctx, nginx, httpAuthority)
		}
		return saasProbeManagedHTTPS(ctx, site, host, tlsPort, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, fingerprint, roots, version, layouts[version.Manifest])
	}
	use := func(service saasService, folder, request string, layout saasLayout, definition saasruntime.Definition, outcome string) {
		t.Helper()
		conf, err := layout.managedHTTPSConfig(folder, host, port, tlsPort, request, service.socket(), definition, certDir, true, false, false)
		if err != nil {
			t.Fatal(err)
		}
		if withAlias {
			other, err := layout.managedSecondaryHTTPSConfig(folder, host, alias, request, service.socket(), definition, aliasCertDir, aliasRedirect, false)
			if err != nil {
				t.Fatal(err)
			}
			conf = append(conf, other...)
		}
		if outcome == "rolled_back" {
			// A bad candidate must never be loaded by its real listener.
			conf = append(conf, "invalid_fixture_directive;\n"...)
		}
		next := saasActivated{Revision: request, Manifest: service.Manifest}
		change := saasManagedChange{Resource: resource, Instance: nginx.ID, Request: request, Old: current, New: next, Before: saasHash(old), After: saasHash(conf)}
		invoke := func(ctx context.Context, log func(string)) (string, error) {
			return e.saasSwitchManagedIngress(ctx, workspace, ingress, nginx, change, old, conf, probe, log)
		}
		emit := func(line string) { t.Log(line) }
		if outcome == "cancelled" {
			interrupted, cancel := context.WithCancel(ctx)
			state, err := invoke(interrupted, func(line string) {
				emit(line)
				if line == saasManagedProbeComplete {
					cancel()
				}
			})
			cancel()
			if state != "rolled_back" || err != nil {
				t.Fatalf("cancelled cutover did not restore the previous revision: %s (%v)", state, err)
			}
			outcome = "rolled_back"
			emit = func(line string) {
				t.Log(line)
				if strings.Contains(line, "signal process started") {
					t.Error("reconciliation reloaded the already restored ingress")
				}
			}
		}
		for range 2 {
			if got, err := invoke(ctx, emit); err != nil || got != outcome {
				t.Fatalf("switch result %s, want %s (%v)", got, outcome, err)
			}
		}
		if outcome == "active" {
			current, old = next, conf
		}
	}
	use(first, firstFiles, strings.Repeat("1", 32), firstLayout, firstDef, "active")
	check("GET", "/", 200, "first pc")
	aliasCheck := func(method, path, origin, agent, bodyIncludes string, status int) {
		t.Helper()
		if !withAlias {
			return
		}
		r, err := http.NewRequestWithContext(ctx, method, "https://"+alias+path, strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.Header.Set("User-Agent", agent)
		res, err := aliasClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if err != nil || res.StatusCode != status || !strings.Contains(string(body), bodyIncludes) {
			t.Fatalf("secondary %s %s: status %d, wanted %d (%v)", method, path, res.StatusCode, status, err)
		}
	}
	checkAliasHTTP := func(want int, location string) {
		t.Helper()
		if !withAlias {
			return
		}
		c := &http.Client{Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1/?secondary=1", nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Host = alias
		res, err := c.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != want || res.Header.Get("Location") != location {
			t.Fatalf("secondary redirect: %d %q", res.StatusCode, res.Header.Get("Location"))
		}
	}
	aliasCheck("GET", "/", "", "", "first pc", 200)
	aliasCheck("GET", "/", "", "iPhone", "first mobile", 200)
	aliasCheck("GET", "/style.css", "", "", "color: navy", 200)
	aliasCheck("GET", "/__opsview/diagnostics", "", "", "", 404)
	aliasCheck("POST", "/__site/forms/0/17/challenge", "https://"+alias, "", "data:image/png;base64,", 200)
	aliasCheck("POST", "/__site/forms/0/17/challenge", "https://"+host, "", "", 403)
	checkAliasHTTP(404, "")
	verifyAlias := func(expectRedirect bool) error {
		t.Helper()
		if !withAlias {
			return nil
		}
		short, stop := context.WithTimeout(ctx, 1500*time.Millisecond)
		defer stop()
		return saasProbeSecondaryIngress(short, site, host, alias, []netip.Addr{netip.MustParseAddr("127.0.0.1")},
			aliasFingerprint, aliasRoots, current, layouts[current.Manifest], expectRedirect)
	}
	if err := verifyAlias(false); err != nil {
		t.Fatal(err)
	}
	if withAlias {
		if err := verifyAlias(true); err == nil || !strings.Contains(err.Error(), "secondary HTTP entry does not match its policy") {
			t.Fatalf("secondary ingress passed with incorrect redirect policy: %v", err)
		}
	}
	check("GET", "/?context=browser", 200, "first pc")
	wrongPin, closeWrong, err := saasPinnedTLSProbe(host, netip.MustParseAddr("127.0.0.1"), tlsPort, strings.Repeat("0", 64), roots)
	if err != nil {
		t.Fatal(err)
	}
	defer closeWrong()
	if res, err := wrongPin.Get("https://" + authority + "/"); err == nil {
		res.Body.Close()
		t.Fatal("live listener did not reject a changed certificate digest")
	}
	plain := &http.Client{Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, tc := range []struct {
		route          string
		code           int
		location, body string
	}{
		{"/?x=1", 308, "https://" + authority + "/?x=1", ""},
		{"/.well-known/acme-challenge/opaque_test_token", 200, "", "expected HTTP-01 challenge"},
	} {
		r, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(port)+tc.route, nil)
		r.Host = httpAuthority
		response, err := plain.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || response.StatusCode != tc.code || response.Header.Get("Location") != tc.location || !strings.Contains(string(raw), tc.body) {
			t.Fatalf("HTTP entry %s returned %d with location %q", tc.route, response.StatusCode, response.Header.Get("Location"))
		}
	}
	check("GET", "/", 200, "first mobile", "iPhone")
	check("HEAD", "/", 200, "")
	check("POST", "/", 405, "")
	check("GET", "/style.css", 200, "color: navy")
	var signedAsset func() *url.URL
	if cdnFixture {
		signedAsset = func() *url.URL {
			t.Helper()
			request, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+authority+assetRoute+"?ordinary=1", nil)
			request.Header.Set("X-OpsView-CDN-Route", "untrusted-visitor-value")
			response, err := frontend.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			response.Body.Close()
			if !saasruntime.VerifiedCDNRedirect(response, site, assetRoute, assetSHA) ||
				saasruntime.VerifiedCDNRedirect(response, resource, assetRoute, assetSHA) || response.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("live proxy did not sign the expected public asset: %d", response.StatusCode)
			}
			link, err := response.Location()
			if err != nil || link.Host != cdnHost || link.Query().Has("ordinary") {
				t.Fatal("redirect is not pinned to the site CDN host and asset")
			}
			return link
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+authority+edgeRoute, nil)
		res, err := frontend.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if !saasruntime.VerifiedCDNRedirect(res, site, edgeRoute, edgeSHA) {
			t.Fatal("no signed redirect for CDN-only route:", res.StatusCode)
		}
		if _, err := os.Stat(filepath.Join(firstFiles, edgeSHA)); !os.IsNotExist(err) {
			t.Fatal("CDN-only resource unexpectedly installed on disk:", err)
		}
		for _, mode := range []int32{1, 2, 3} {
			edgeMode.Store(mode)
			if _, err := first.install(ctx, candidate, firstLayout, site, "https", base); err == nil {
				t.Fatalf("invalid edge response %d passed install", mode)
			}
			check("GET", "/", 200, "first pc")
		}
		edgeMode.Store(0)
		if err := saasCheckCDN(ctx, site, firstLayout); err != nil {
			t.Fatal(err)
		}
		t.Log("CDN-only reference: signed live route without a local blob; changed, missing and redirected edge bytes rejected")
		link := signedAsset()
		deadline, err := strconv.ParseInt(link.Query().Get("t"), 16, 64)
		if err != nil || deadline <= time.Now().Unix() || deadline > time.Now().Add(60*time.Second).Unix() {
			t.Fatal("live CDN link exceeded its TTL")
		}
		check("GET", "/uploads/img/20261203/"+strings.Repeat("a", 32)+".png", 404, "")
		check("GET", "/uploads/avatar/"+strings.Repeat("a", 32)+".png", 404, "")
		check("GET", "/__opsview/cdn-origin/"+assetSHA, 404, "")
		check("POST", assetRoute, 405, "")
	} else {
		check("GET", assetRoute, 200, "first published picture")
	}
	check("GET", "/__opsview/health", 404, "")
	check("GET", "/__opsview/permit", 404, "")
	check("POST", "/__site/forms/0/17/challenge", 200, "data:image/png;base64,")
	counter := "/index.php?m=api&c=Ajax&a=arcclick&aid=17&_ajax=1"
	if status, body, err := send("GET", counter+"&type=view"); err != nil || status != 200 || body != "8" {
		t.Fatalf("counter increment failed: %d %q (%v)", status, body, err)
	}
	use(second, secondFiles, strings.Repeat("2", 32), secondLayout, secondDef, "rolled_back")
	check("GET", "/", 200, "first pc")
	use(second, secondFiles, strings.Repeat("3", 32), secondLayout, secondDef, "cancelled")
	check("GET", "/", 200, "first pc")
	aliasRedirect = true
	use(second, secondFiles, strings.Repeat("5", 32), secondLayout, secondDef, "active")
	check("GET", "/", 200, "second pc")
	aliasCheck("GET", "/", "", "", "second pc", 200)
	checkAliasHTTP(308, "https://"+alias+"/?secondary=1")
	if err := verifyAlias(true); err != nil {
		t.Fatal(err)
	}
	check("GET", assetRoute, 200, "second published picture") // the node credential attests only the first digest
	check("GET", counter+"&type=lists", 200, "8")
	use(first, firstFiles, strings.Repeat("4", 32), firstLayout, firstDef, "active")
	check("GET", "/", 200, "first pc")
	aliasCheck("GET", "/", "", "", "first pc", 200)
	check("GET", counter+"&type=lists", 200, "8")
	applyPolicy := func(policy saasruntime.LocalPolicy) {
		t.Helper()
		writePolicy(policy)
		if err := proc.Process.Signal(syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
	}
	closed := base
	closed.Version, closed.Policy.Closed, closed.Policy.ClosedText = 2, true, "维护通知"
	applyPolicy(closed)
	check("GET", "/", 200, "维护通知")
	expired := base
	expired.Version, expired.Policy.Expires = 3, time.Now().Add(-time.Minute)
	applyPolicy(expired)
	check("GET", "/", 301, "")
	check("GET", "/__site/expired", 200, "网站访问期限")
	disabled := base
	disabled.Version, disabled.Policy.Enabled = 4, false
	applyPolicy(disabled)
	check("GET", "/", 403, "")
	aliasCheck("GET", "/", "", "", "", 403)
	aliasCheck("POST", "/__site/forms/0/17/challenge", "https://"+alias, "", "", 403)
	check("GET", "/style.css", 403, "")
	check("GET", assetRoute, 403, "")
	stop1() // kill without unlinking the socket; the lock holder may recover it
	if info, err := os.Lstat(socket1); err != nil || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("interrupted service did not leave its stale socket: %v", err)
	}
	renewed := base
	renewed.Version = 5
	writePolicy(renewed)
	_, restarted, _ := start(first, firstDef)
	if restarted != socket1 {
		t.Fatal("restarted runtime changed socket identity")
	}
	check("GET", "/", 200, "first pc")
	check("GET", counter+"&type=lists", 200, "8")
	if withAlias {
		aliasCheck("GET", "/", "", "", "first pc", 200)
		if err := os.Remove(filepath.Join(siteDir, saasruntime.LocalAliasFile)); err != nil {
			t.Fatal(err)
		}
		aliasCheck("POST", "/__site/forms/0/17/challenge", "https://"+alias, "", "", 421)
		check("GET", "/", 200, "first pc")
	}
	if cdnFixture {
		renewed.Version++
		renewed.Policy.Expires = time.Now().Add(7 * time.Second)
		writePolicy(renewed)
		link := signedAsset()
		deadline, err := strconv.ParseInt(link.Query().Get("t"), 16, 64)
		if err != nil || deadline >= renewed.Policy.Expires.Unix() {
			t.Fatal("CDN link outlived the site's remaining access")
		}
		var cached atomic.Bool
		// Emulate an edge that authenticates every request, including cache
		// hits. This fixture is not evidence of actual cloud configuration.
		edge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			mark := req.URL.Query().Get("t")
			expiry, err := strconv.ParseInt(mark, 16, 64)
			want := md5.Sum([]byte(cdnKey + req.URL.EscapedPath() + mark))
			if err != nil || time.Now().Unix() >= expiry || req.Host != cdnHost ||
				req.URL.Path != link.Path || req.URL.Query().Get("sign") != fmt.Sprintf("%x", want) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if cached.Swap(true) {
				w.Header().Set("X-Cache", "HIT")
			}
			_, _ = io.WriteString(w, "first published picture")
		}))
		defer edge.Close()
		readEdge := func(query string, status int, hit bool) {
			t.Helper()
			r, _ := http.NewRequestWithContext(ctx, http.MethodGet, edge.URL+link.EscapedPath()+query, nil)
			r.Host = link.Host
			res, err := edge.Client().Do(r)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := io.ReadAll(res.Body)
			res.Body.Close()
			if err != nil || res.StatusCode != status || (res.Header.Get("X-Cache") == "HIT") != hit || status == 200 && saasHash(raw) != assetSHA {
				t.Fatalf("edge proof: status %d, want %d", res.StatusCode, status)
			}
		}
		readEdge("?"+link.RawQuery, 200, false)
		readEdge("?"+link.RawQuery, 200, true)
		readEdge("", 403, false)
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(time.Until(time.Unix(deadline, 0).Add(100 * time.Millisecond))):
		}
		readEdge("?"+link.RawQuery, 403, false)
		t.Log("node-only CDN key: real Nginx route bound to published digest, mismatch served sealed bytes, private and unlisted routes denied, cached signature expired under test edge")
	}
}

func saasIngressTestCertificate(t *testing.T, siteDir, host string) *x509.CertPool {
	t.Helper()
	challengeDir := filepath.Join(siteDir, "acme", ".well-known", "acme-challenge")
	for _, folder := range []string{challengeDir, filepath.Join(siteDir, "cert")} {
		if err := os.MkdirAll(folder, 0755); err != nil {
			t.Fatal(err)
		}
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{host}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	certDER, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	for filename, payload := range map[string][]byte{
		filepath.Join(siteDir, "cert", "fullchain.pem"):  certPEM,
		filepath.Join(siteDir, "cert", "key.pem"):        pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		filepath.Join(challengeDir, "opaque_test_token"): []byte("expected HTTP-01 challenge"),
	} {
		mode := os.FileMode(0644)
		if filepath.Base(filename) == "key.pem" {
			mode = 0600
		}
		if err := os.WriteFile(filename, payload, mode); err != nil {
			t.Fatal(err)
		}
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("fixture TLS root is invalid")
	}
	return roots
}
