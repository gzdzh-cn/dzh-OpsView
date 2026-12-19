package saasruntime

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSiteEngineRendersAuthenticatedProjection(t *testing.T) {
	engine, theme, snapshot := os.Getenv("OPSVIEW_TEST_SITE_ENGINE"), os.Getenv("OPSVIEW_TEST_SITE_THEME"), os.Getenv("OPSVIEW_TEST_SITE_PROJECTION")
	if runtime.GOOS != "linux" || engine == "" || theme == "" || snapshot == "" {
		t.Skip("requires Linux site engine, original theme and public SQLite fixture")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	manifest := strings.Repeat("a", 64)
	release := filepath.Join(dir, "versions", manifest, "site-engine")
	themeKey := "webman-default"
	for _, subdir := range []string{"state", filepath.Join(release, "theme", themeKey), filepath.Join(release, "public")} {
		if !filepath.IsAbs(subdir) {
			subdir = filepath.Join(dir, subdir)
		}
		must(os.MkdirAll(subdir, 0700))
	}
	must(os.CopyFS(filepath.Join(release, "theme", themeKey), os.DirFS(theme)))
	executable, err := os.ReadFile(engine)
	must(err)
	binary := filepath.Join(release, "cms-site")
	must(os.WriteFile(binary, executable, 0750))
	img := make([]byte, 22)
	img[2], img[4] = 1, 1
	must(os.WriteFile(filepath.Join(release, "public", "favicon.ico"), img, 0640))
	must(exec.CommandContext(t.Context(), binary, "install-engine", filepath.Join(release, "engine")).Run())
	scope := SiteEngineArchive{Tenant: strings.Repeat("1", 32), Compiler: "test-compiler", ThemeSHA256: strings.Repeat("c", 64),
		ArchiveSHA256: strings.Repeat("d", 64), ArchiveBytes: 1, PageMode: "pseudostatic", Theme: themeKey, TemplateMode: "webman"}
	proof, err := json.Marshal(map[string]string{"archive_sha256": scope.ArchiveSHA256, "favicon_sha256": hash(img)})
	must(err)
	must(os.WriteFile(filepath.Join(dir, "versions", manifest, "site-engine.json"), proof, 0640))
	root, err := os.OpenRoot(dir)
	must(err)
	defer root.Close()
	site := strings.Repeat("2", 32)
	registration := LocalRegistration{Site: site, Release: fixtureRevision, Manifest: manifest}
	child, err := startSiteEngine(t.Context(), root, registration, scope, "public.test")
	must(err)
	defer child.close()
	child.renderer.socket.Transport = siteEngineTestTransport{base: child.renderer.socket.Transport, t: t}
	var stale atomic.Bool
	var preparing atomic.Bool
	var rejectedWarmups atomic.Int32
	var projections atomic.Int32
	cert, clientRoots := testRelayClient(t)
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		visitor := "203.0.113.15"
		if preparing.Load() {
			visitor = "127.0.0.1"
		}
		if len(r.TLS.VerifiedChains) != 1 || r.URL.Path != messageSyncPath+site+"/public/"+fixtureRevision+"/" ||
			r.Header.Get("X-OpsView-Site-Host") != "public.test" || r.Header.Get("X-OpsView-Visitor-IP") != visitor ||
			r.Header.Get("X-OpsView-Render-Projection") != "1" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected private projection request")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Method == http.MethodHead {
			if r.Header.Get("Accept-Encoding") != "" {
				t.Error("version fence should not request compression")
			}
			if stale.Load() || r.Header.Get("X-SaaS-Content-Version") != "7" {
				w.WriteHeader(http.StatusConflict)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if preparing.Load() && r.UserAgent() == "desktop" {
			switch rejectedWarmups.Load() {
			case 0:
				rejectedWarmups.Add(1)
				w.WriteHeader(http.StatusMisdirectedRequest)
				return
			case 1:
				rejectedWarmups.Add(1)
				w.WriteHeader(http.StatusForbidden)
				return
			}
		}
		projections.Add(1)
		file, err := os.Open(snapshot)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		defer file.Close()
		if r.Header.Get("Accept-Encoding") != "gzip" {
			t.Error("private projection did not negotiate gzip")
		}
		var body io.Writer = w
		if r.UserAgent() == "desktop" {
			compressed := gzip.NewWriter(w)
			defer func() {
				if err := compressed.Close(); err != nil {
					t.Error("compressed projection response failed", err)
				}
			}()
			w.Header().Set("Content-Encoding", "gzip")
			body = compressed
		}
		parts := multipart.NewWriter(body)
		w.Header().Set("Content-Type", parts.FormDataContentType())
		w.Header().Set("X-SaaS-Content-Version", "7")
		w.Header().Set("X-SaaS-Page-Number", "1")
		w.Header().Set("X-SaaS-Projection-Max-Age", "30")
		device := "pc"
		if r.UserAgent() == "mobile" {
			device = "mobile"
		}
		if err := parts.WriteField("request", `{"origin":"https://public.test","language":"cn","device":"`+device+`","data_version":7,"entry":"index.htm","variables":{},"page":{"kind":"index","path":"/","number":1},"languages":{"main":"cn","default":"cn","homes":{"cn":"/"}}}`); err != nil {
			t.Error(err)
			return
		}
		part, err := parts.CreateFormFile("content", "content.sqlite")
		if err == nil {
			_, err = io.Copy(part, file)
		}
		if err != nil || parts.Close() != nil {
			t.Error("projection response failed", err)
		}
	}))
	upstream.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientRoots, MinVersion: tls.VersionTLS13}
	upstream.StartTLS()
	defer upstream.Close()
	roots := x509.NewCertPool()
	roots.AddCert(upstream.Certificate())
	pin := sha256.Sum256(upstream.Certificate().RawSubjectPublicKeyInfo)
	relay, err := newPlatformPublic(MessageRelayConfig{Origin: upstream.URL, Node: strings.Repeat("a", 32), Site: site,
		Roots: roots, ClientCertificate: cert, ServerPins: []string{hex.EncodeToString(pin[:])}}, site, fixtureRevision)
	must(err)
	defer relay.client.CloseIdleConnections()
	defer relay.projection.CloseIdleConnections()

	policy := AccessPolicy{Site: site, Enabled: true, ContentEnabled: true,
		Expires: time.Now().Add(time.Hour), Authorities: []string{"public.test"}}
	policyData, err := json.Marshal(LocalPolicy{Version: 1, Policy: policy})
	must(err)
	must(root.WriteFile("policy.json", policyData, 0600))
	app := &LocalRelease{root: root, engine: child, platform: relay, pageMode: "static",
		definition: Definition{Site: site}, policyVersion: 1, policyDigest: hash(policyData), primaryPolicy: policy}
	app.active.Store(&Runtime{policy: policy, now: time.Now, hosts: map[string]bool{"public.test": true}})
	app.PrepareHome(t.Context())
	if projections.Load() != 0 {
		t.Fatal("static release requested a projection")
	}
	app.pageMode = "pseudostatic"
	preparing.Store(true)
	app.PrepareHome(t.Context())
	preparing.Store(false)
	if rejectedWarmups.Load() != 2 || projections.Load() != 2 {
		t.Fatal("preparation did not warm both device projections")
	}
	if _, err := os.Stat(filepath.Join(dir, "state", "runtime", "templates")); err != nil {
		t.Fatal("preparation did not compile the live templates", err)
	}
	visit := func(device string, expected int) {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "https://public.test/", nil)
		request.Header.Set("Authorization", "visitor-token")
		request.Header.Set("User-Agent", device)
		recorder := httptest.NewRecorder()
		child.renderer.serve(recorder, request, "203.0.113.15", relay, func() bool { return true })
		if recorder.Code != expected {
			t.Fatalf("got %d want %d: %.150s", recorder.Code, expected, recorder.Body.String())
		}
		if expected == http.StatusOK && (!strings.Contains(recorder.Body.String(), "Portable public theme fixture") ||
			strings.Contains(recorder.Body.String(), upstream.URL) || strings.Contains(recorder.Body.String(), "PRIVATE-")) {
			t.Fatal("unexpected public page")
		}
	}
	visit("Desktop browser one", http.StatusOK)
	must(os.RemoveAll(filepath.Join(dir, "state", "runtime")))
	visit("Desktop browser two", http.StatusOK)
	if projections.Load() != 2 {
		t.Fatal("verified desktop projection was sent again")
	}
	if _, err := os.Stat(filepath.Join(dir, "state", "runtime", "templates")); err != nil {
		t.Fatal("cached projection did not reconstruct deleted templates", err)
	}
	visit("iPhone browser", http.StatusOK)
	visit("Android browser", http.StatusOK)
	if projections.Load() != 2 {
		t.Fatal("mobile request did not receive a separate projection")
	}
	child.renderer.homeMu.Lock()
	for i := range child.renderer.home {
		if child.renderer.home[i].userAgent == "desktop" {
			child.renderer.home[i].expires = time.Now().Add(-time.Second)
		}
	}
	child.renderer.homeMu.Unlock()
	visit("desktop", http.StatusOK)
	if projections.Load() != 3 {
		t.Fatal("expired desktop projection was reused")
	}
	stale.Store(true)
	visit("desktop", http.StatusServiceUnavailable)
	if projections.Load() != 4 {
		t.Fatal("stale version did not fetch the projection again")
	}
}

type siteEngineTestTransport struct {
	base http.RoundTripper
	t    *testing.T
}

func (s siteEngineTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	res, err := s.base.RoundTrip(req)
	if err != nil {
		s.t.Log("renderer request failed", err)
		return nil, err
	}
	if req.URL.Path == "/render" {
		buf, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil {
			return nil, err
		}
		var response struct {
			OK       bool
			Error    string
			Location string
		}
		if res.StatusCode != http.StatusOK {
			s.t.Log("renderer HTTP error", res.StatusCode, string(buf))
		} else if json.Unmarshal(buf, &response) == nil && !response.OK {
			s.t.Log("renderer returned failure", response.Error, response.Location)
		}
		res.Body = io.NopCloser(bytes.NewReader(buf))
	}
	return res, nil
}
