//go:build linux

package executor

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
)

func TestSiteStaticBuildStream(t *testing.T) {
	engine := os.Getenv("OPSVIEW_TEST_SITE_ENGINE")
	theme := os.Getenv("OPSVIEW_TEST_SITE_THEME")
	projection := os.Getenv("OPSVIEW_TEST_SITE_PROJECTION")
	if os.Getenv("OPSVIEW_SAAS_SITE_SYSTEMD_FIXTURE") != "isolated-container" || engine == "" || theme == "" || projection == "" {
		t.Skip("requires a disposable systemd container and the signed-runtime build inputs")
	}
	previousMask := syscall.Umask(0027)
	defer syscall.Umask(previousMask)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.Command("systemctl", "show", "--property=Version").CombinedOutput(); err != nil {
		t.Fatalf("fixture needs systemd: %s: %v", out, err)
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	must(os.MkdirAll(filepath.Dir(saasruntime.SiteEngineKeyPath), 0755))
	f, err := os.OpenFile(saasruntime.SiteEngineKeyPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	must(err)
	t.Cleanup(func() { _ = os.Remove(saasruntime.SiteEngineKeyPath) })
	_, err = io.WriteString(f, base64.StdEncoding.EncodeToString(public))
	must(err)
	must(f.Close())

	site, task, tenant := strings.Repeat("2", 32), strings.Repeat("3", 32), strings.Repeat("1", 32)
	binaryBytes, err := os.ReadFile(engine)
	must(err)
	icon := make([]byte, 22)
	icon[2], icon[4] = 1, 1
	scope := saasruntime.SiteEngineArchive{Tenant: tenant, Compiler: "embed-" + saasHash(binaryBytes), ThemeSHA256: strings.Repeat("a", 64),
		PageMode: "static", Theme: "webman-default", TemplateMode: "webman"}
	pkg := siteEngineManifest{Schema: 1, Site: site, Release: task, ThemeDigest: scope.ThemeSHA256, FaviconDigest: saasHash(icon),
		Engine: siteEngineDescriptor{Version: "fixture", Architecture: runtime.GOARCH, Size: int64(len(binaryBytes)), SHA256: saasHash(binaryBytes)}}
	meta, err := json.Marshal(pkg.Engine)
	must(err)
	pkg.Signature = ed25519.Sign(key, append([]byte("saas-webanm-cms.site-engine.v1\n"), meta...))
	meta, err = json.Marshal(pkg)
	must(err)

	var archive bytes.Buffer
	writer := tar.NewWriter(&archive)
	writeTar := func(name string, body []byte) error {
		if err := writer.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: int64(len(body))}); err != nil {
			return err
		}
		_, err := writer.Write(body)
		return err
	}
	must(writeTar("site-package.json", meta))
	must(writeTar("cms-site", binaryBytes))
	must(writeTar("public/favicon.ico", icon))
	must(fs.WalkDir(os.DirFS(theme), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := os.ReadFile(filepath.Join(theme, name))
		if err != nil {
			return err
		}
		return writeTar("theme/"+scope.Theme+"/"+name, data)
	}))
	must(writer.Close())
	scope.ArchiveSHA256, scope.ArchiveBytes = saasHash(archive.Bytes()), int64(archive.Len())
	snapshot, err := os.ReadFile(projection)
	must(err)
	setup, err := json.Marshal(siteBuildSetup{Archive: scope, SnapshotBytes: int64(len(snapshot)), SnapshotSHA256: saasHash(snapshot)})
	must(err)
	frame := func(out io.Writer, body []byte) error {
		var header [4]byte
		binary.BigEndian.PutUint32(header[:], uint32(len(body)))
		_, err := io.Copy(out, io.MultiReader(bytes.NewReader(header[:]), bytes.NewReader(body)))
		return err
	}

	e := &Engine{}
	server := httptest.NewServer(http.HandlerFunc(e.handle))
	defer server.Close()
	executor := &Client{HTTP: &http.Client{Timeout: 90 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
		},
	}}}
	pki := t.TempDir()
	cert, certKey, ca, roots, identity := saasTLSFixture(t, pki, "public.test")
	node := strings.Repeat("a", 32)
	allow := filepath.Join(pki, "build-policy.json")
	policy, err := json.Marshal(map[string]any{"node_id": node, "clients": map[string]any{
		saasHash(identity.Certificate[0]): map[string]any{"principal": strings.Repeat("b", 32), "scopes": []string{"site.read", "release.write"},
			"release_sites": []string{site}, "managed_sites": map[string]string{site: strings.Repeat("c", 32)}},
	}})
	must(err)
	must(os.WriteFile(allow, policy, 0600))
	machine, err := saasintegration.Open(saasintegration.Config{Address: "127.0.0.1:0", CertFile: cert, KeyFile: certKey, ClientCA: ca,
		Allowlist: allow, SiteBuild: executor, Describe: func(context.Context, []string) (saasintegration.Node, error) {
			return saasintegration.Node{OpsViewVersion: "fixture"}, nil
		}})
	must(err)
	defer machine.Close()
	go func() { _ = machine.Run() }()
	client := &http.Client{Timeout: 90 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{identity}, MinVersion: tls.VersionTLS13},
	}}
	sendBuild := func(site string, reader io.Reader) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
			"https://"+machine.Addr().String()+"/api/v1/integrations/saas/sites/"+site+"/static-builds/"+task, reader)
		must(err)
		req.Header.Set("SaaS-Node-ID", node)
		req.Header.Set("SaaS-Site-Domain", "public.test")
		req.Header.Set("Content-Type", saasintegration.SiteBuildMedia)
		out, err := client.Do(req)
		must(err)
		return out
	}
	bad := sendBuild(strings.Repeat("f", 32), bytes.NewReader(setup))
	bad.Body.Close()
	if bad.StatusCode != http.StatusForbidden {
		t.Fatalf("unexpected unauthorized site response %d", bad.StatusCode)
	}
	invalid, invalidSend := io.Pipe()
	defer invalidSend.Close()
	invalidResponse := sendBuild(site, invalid)
	defer invalidResponse.Body.Close()
	// The sender waits for readiness without closing its stream.
	_, err = invalidSend.Write([]byte{0, 0, 0, 0})
	must(err)
	invalidResult := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(invalidResponse.Body, make([]byte, 1))
		invalidResult <- err
	}()
	select {
	case err := <-invalidResult:
		if err != io.EOF {
			t.Fatalf("invalid setup stream: %v, want EOF", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("invalid setup kept the client waiting for readiness")
	}
	must(invalidSend.Close())
	read, send := io.Pipe()
	defer send.Close()
	response := sendBuild(site, read)
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		t.Fatalf("unexpected machine stream status %d", response.StatusCode)
	}
	result := response.Body
	defer result.Close()
	must(frame(send, setup))
	_, err = io.Copy(send, &archive)
	must(err)
	_, err = send.Write(snapshot)
	must(err)
	var ready [1]byte
	_, err = io.ReadFull(result, ready[:])
	must(err)
	if ready[0] != 1 {
		t.Fatal("OpsView did not start the isolated site process")
	}
	for _, device := range []string{"pc", "mobile"} {
		job, err := json.Marshal(map[string]any{
			"tenant_id": tenant, "site_id": site, "task_id": task, "data_version": 7, "language": "cn", "device": device,
			"deadline": time.Now().Add(30 * time.Second), "origin": "https://public.test", "theme_version": "fixture",
			"compiler_version": scope.Compiler, "workspace": "/work", "template_root": "/work/theme/" + scope.Theme + "/" + device,
			"mode": "webman", "entry": "index.htm", "portable_path": "/work/content.sqlite", "variables": map[string]any{},
			"page": map[string]any{"kind": "index", "path": "/", "number": 1, "static": true},
		})
		must(err)
		must(frame(send, job))
		var size [4]byte
		_, err = io.ReadFull(result, size[:])
		must(err)
		if n := binary.BigEndian.Uint32(size[:]); n == 0 || n > 16<<20 {
			t.Fatal("invalid node render frame")
		}
		data := make([]byte, binary.BigEndian.Uint32(size[:]))
		_, err = io.ReadFull(result, data)
		must(err)
		var reply struct {
			OK    bool
			HTML  string
			Error string
		}
		must(json.Unmarshal(data, &reply))
		if !reply.OK || !strings.Contains(reply.HTML, "Portable public theme fixture") || strings.Contains(reply.HTML, "PRIVATE-") {
			t.Fatalf("%s static render failed: %s", device, reply.Error)
		}
	}
	must(send.Close())
	if _, err := io.Copy(io.Discard, result); err != nil {
		t.Fatal(err)
	}
}
