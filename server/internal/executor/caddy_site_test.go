package executor

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"opsview/internal/model"
)

func TestCaddyTrafficLimits(t *testing.T) {
	binary := os.Getenv("OPSVIEW_TEST_CADDY")
	if binary == "" {
		t.Skip("set OPSVIEW_TEST_CADDY to a Caddy binary built with the OpsView recipe")
	}
	verifyCaddyTrafficLimits(t, binary)
}

func verifyCaddyTrafficLimits(t *testing.T, binary string) {
	t.Helper()
	entered, release := make(chan struct{}), make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold" {
			close(entered)
			select {
			case <-r.Context().Done():
				return
			case <-release:
			}
		}
		_, _ = w.Write(bytes.Repeat([]byte("x"), 32<<10))
	}))
	defer upstream.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	scratch, err := os.MkdirTemp("/tmp", "ov-caddy-limit-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(scratch)
	socket := filepath.Join(scratch, "http.sock")
	config := fmt.Sprintf("{\n admin off\n auto_https off\n}\nhttp://limit.example.test {\n bind unix/%s\n route {\n opsview_site_limits fixture 2 1 32\n reverse_proxy %s\n }\n}\n", socket, upstream.URL)
	name := filepath.Join(scratch, "Caddyfile")
	if err := os.WriteFile(name, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(ctx, binary, "run", "--config", name, "--adapter", "caddyfile")
	child.Env = append(os.Environ(), caddyEnvironment(scratch)...)
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 4 * time.Second}
	for {
		if _, err := os.Lstat(socket); err == nil {
			break
		}
		if ctx.Err() != nil {
			t.Fatal(ctx.Err())
		}
		time.Sleep(20 * time.Millisecond)
	}
	done := make(chan error, 1)
	go func() {
		response, err := client.Get("http://limit.example.test/hold")
		if err != nil {
			done <- err
			return
		}
		defer response.Body.Close()
		n, err := io.Copy(io.Discard, response.Body)
		if err == nil && (response.StatusCode != http.StatusOK || n != 32<<10) {
			err = fmt.Errorf("unexpected status %d or size %d", response.StatusCode, n)
		}
		done <- err
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("first request did not reach upstream: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	response, err := client.Get("http://limit.example.test/independent")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("per-IP concurrency was not enforced: %d", response.StatusCode)
	}
	start := time.Now()
	close(release)
	if err := <-done; err != nil || time.Since(start) < 400*time.Millisecond {
		t.Fatal("response failed or bypassed per-response bandwidth limit", err)
	}
}

func TestCaddySiteWithPinnedBinary(t *testing.T) {
	binary := os.Getenv("OPSVIEW_TEST_CADDY")
	if binary == "" {
		t.Skip("set OPSVIEW_TEST_CADDY to a Caddy binary built with the OpsView recipe")
	}
	base, err := os.MkdirTemp("/tmp", "ov-caddy-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(base)
	for _, dir := range []string{"www", "web-logs", "acme/.well-known/acme-challenge"} {
		if err := os.MkdirAll(filepath.Join(base, dir), 0755); err != nil {
			t.Fatal(err)
		}
	}
	for path, contents := range map[string]string{
		"www/index.html":                        "site body",
		"www/index.php":                         "<?php echo 'fixture';",
		"acme/.well-known/acme-challenge/token": "challenge body",
	} {
		if err := os.WriteFile(filepath.Join(base, path), []byte(contents), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(base, "www", "outside.txt")); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	instance := model.Resource{Config: model.Config{"software": "caddy", "port": port}}
	site := model.Resource{ID: "fixture", Config: model.Config{
		"domains": "site.example.test", "type": "static", "probeToken": "abcdef", "securityHeaders": true,
		"denyPaths": "/blocked", "cacheEnabled": true, "cacheExtensions": "css js", "cacheSeconds": 120,
		"gzipEnabled": true, "hotlinkEnabled": true, "hotlinkAllowEmpty": true, "hotlinkDomains": "site.example.test",
		"hotlinkExtensions": "jpg png", "responseHeaders": map[string]string{"X-Test": "test header"},
		"accessRules": map[string]model.Config{"test": {"path": "/private", "username": "test", "password": "$2a$10$I3NFUSF8xxfLY0aBcDWBdOFT0vm1pr3sD7NFIrRnAp2VYZH3FS9kO"}},
	}}
	caddyfile := filepath.Join(base, "Caddyfile")
	global := "{\n admin unix/" + filepath.Join(base, "admin.sock") + "\n auto_https disable_redirects\n filesystem opsview opsview_root\n}\n"
	config := global + writeCaddySite(site, instance, base)
	if err := os.WriteFile(caddyfile, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	validate := exec.CommandContext(ctx, binary, "validate", "--config", caddyfile)
	validate.Env = append(os.Environ(), caddyEnvironment(base)...)
	if out, err := validate.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s\n%s", err, out, config)
	}
	child := exec.CommandContext(ctx, binary, "run", "--config", caddyfile)
	child.Env = validate.Env
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	for {
		if err := probeCaddySite(ctx, site, instance); err == nil {
			break
		}
		if ctx.Err() != nil {
			t.Fatal(ctx.Err())
		}
		time.Sleep(50 * time.Millisecond)
	}
	client := &http.Client{Timeout: 3 * time.Second}
	for _, test := range []struct {
		path     string
		status   int
		contents string
	}{
		{"/", 200, "site body"},
		{"/.well-known/acme-challenge/token", 200, "challenge body"},
		{"/index.php", 403, ""},
		{"/blocked/x", 403, ""},
		{"/private/x", 401, ""},
		{"/outside.txt", 0, ""},
	} {
		request, err := http.NewRequestWithContext(ctx, "GET", "http://127.0.0.1:"+strconv.Itoa(port)+test.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Host = "site.example.test"
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if test.status == 0 {
			if response.StatusCode < 400 || strings.Contains(string(body), "root:") {
				t.Fatalf("%s escaped the document root: %d", test.path, response.StatusCode)
			}
			continue
		}
		if response.StatusCode != test.status || !strings.Contains(string(body), test.contents) {
			t.Fatalf("%s returned %d, expected %d", test.path, response.StatusCode, test.status)
		}
	}

	tlsListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsAddress := tlsListener.Addr().String()
	tlsPort := tlsListener.Addr().(*net.TCPAddr).Port
	tlsListener.Close()
	certPath, keyPath, _, roots, _ := saasTLSFixture(t, base, "site.example.test")
	if err := os.Mkdir(filepath.Join(base, "cert"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, original := range map[string]string{"fullchain.pem": certPath, "key.pem": keyPath} {
		if err := os.Rename(original, filepath.Join(base, "cert", name)); err != nil {
			t.Fatal(err)
		}
	}
	site.Config["tls"] = true
	site.Config["probeToken"] = "newrevision"
	config = global + strings.ReplaceAll(writeCaddySite(site, instance, base), "site.example.test:443", fmt.Sprintf("site.example.test:%d", tlsPort))
	if err := os.WriteFile(caddyfile, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	reloadCaddy := func() {
		t.Helper()
		reload := exec.CommandContext(ctx, binary, "reload", "--config", caddyfile, "--force")
		reload.Env = validate.Env
		if out, err := reload.CombinedOutput(); err != nil {
			t.Fatalf("Caddy reload failed: %v\n%s", err, out)
		}
	}
	reloadCaddy()
	secure := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "site.example.test", MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, tlsAddress)
		},
	}}
	res, err := secure.Get("https://site.example.test:" + strconv.Itoa(tlsPort) + "/.opsview-health-newrevision")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNoContent || res.Header.Get("X-OpsView-Revision") != "newrevision" {
		t.Fatalf("unexpected TLS response after reload: %d %v", res.StatusCode, res.Header)
	}

	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "upstream "+r.URL.Path)
	}))
	defer proxy.Close()
	proxySite := model.Resource{ID: "proxy-fixture", Config: model.Config{
		"domains": "proxy.example.test", "type": "proxy", "upstream": proxy.URL, "accessLogDisabled": true,
	}}
	config += writeCaddySite(proxySite, instance, base)
	fpmBinary := os.Getenv("OPSVIEW_TEST_PHP_FPM")
	if fpmBinary != "" {
		fpmDir := filepath.Join(base, "run")
		if err := os.Mkdir(fpmDir, 0755); err != nil {
			t.Fatal(err)
		}
		fpmSocket := filepath.Join(fpmDir, "php.sock")
		fpmConfig := "[global]\nerror_log = " + base + "/fpm.log\n[site]\nlisten = " + fpmSocket + "\npm = static\npm.max_children = 1\n"
		if os.Geteuid() == 0 {
			fpmConfig += "user = www-data\ngroup = www-data\n"
		}
		fpmPath := filepath.Join(base, "php-fpm.conf")
		if err := os.WriteFile(fpmPath, []byte(fpmConfig), 0600); err != nil {
			t.Fatal(err)
		}
		fpm := exec.CommandContext(ctx, fpmBinary, "-F", "-y", fpmPath)
		var fpmOutput strings.Builder
		fpm.Stderr = &fpmOutput
		if err := fpm.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = fpm.Process.Kill(); _ = fpm.Wait() }()
		for deadline := time.Now().Add(4 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if stat, err := os.Stat(fpmSocket); err == nil && stat.Mode()&os.ModeSocket != 0 {
				break
			}
			if !time.Now().Before(deadline) {
				_ = fpm.Process.Kill()
				_ = fpm.Wait()
				fpmLog, _ := os.ReadFile(filepath.Join(base, "fpm.log"))
				t.Fatalf("PHP-FPM did not start: %s\n%s", fpmOutput.String(), fpmLog)
			}
		}
		php := model.Resource{ID: "php-fixture", Config: model.Config{
			"domains": "php.example.test", "type": "php", "accessLogDisabled": true,
		}}
		config += writeCaddySite(php, instance, base)
	}
	if err := os.WriteFile(caddyfile, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	reloadCaddy()
	assertBody := func(host, path string, wantStatus int, want string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, "GET", "http://127.0.0.1:"+strconv.Itoa(port)+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		response, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		content, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != wantStatus || !strings.Contains(string(content), want) {
			t.Fatalf("%s%s returned %d %q: %v", host, path, response.StatusCode, content, err)
		}
	}
	assertBody("proxy.example.test", "/probe", 200, "upstream /probe")
	if fpmBinary != "" {
		assertBody("php.example.test", "/index.php", 200, "fixture")
		assertBody("php.example.test", "/outside.txt", 200, "fixture")
	}

}
