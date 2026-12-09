package executor

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
	"opsview/internal/security"
)

func TestSaaSManagedCaddyIngress(t *testing.T) {
	binary := os.Getenv("OPSVIEW_TEST_CADDY")
	if binary == "" {
		t.Skip("set OPSVIEW_TEST_CADDY to the Caddy binary built with the OpsView recipe")
	}
	verifySaaSManagedCaddyIngress(t, binary)
}

func verifySaaSManagedCaddyIngress(t *testing.T, binary string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "ov-caddy-ingress-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	const domain = "published.example.test"
	certPath, keyPath, _, roots, _ := saasTLSFixture(t, dir, domain)
	if err := os.Mkdir(filepath.Join(dir, "cert"), 0700); err != nil {
		t.Fatal(err)
	}
	for from, to := range map[string]string{certPath: "fullchain.pem", keyPath: "key.pem"} {
		if err := os.Rename(from, filepath.Join(dir, "cert", to)); err != nil {
			t.Fatal(err)
		}
	}
	challenge := "/.well-known/acme-challenge/probe-token"
	if err := os.MkdirAll(filepath.Dir(dir+"/acme"+challenge), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/acme"+challenge, []byte("challenge proof"), 0644); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "runtime.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	runtime := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Forwarded-For") != "127.0.0.1" || r.Header.Get("X-OpsView-Visitor-IP") != "127.0.0.1" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, r.Header.Get("X-OpsView-CDN-Route")+"home")
		case "/uploads/test":
			fmt.Fprint(w, r.Header.Get("X-OpsView-CDN-Route"))
		default:
			w.WriteHeader(http.StatusTeapot)
		}
	})}
	go func() { _ = runtime.Serve(listener) }()
	defer runtime.Close()

	reserve := func() *net.TCPListener {
		listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		return listener
	}
	plain, secure := reserve(), reserve()
	httpPort, tlsPort := plain.Addr().(*net.TCPAddr).Port, secure.Addr().(*net.TCPAddr).Port
	plain.Close()
	secure.Close()
	revision := security.ID()
	def := saasruntime.Definition{Site: security.ID(), Release: security.ID()}
	layout := saasLayout{Release: def.Release, Runtime: &saasintegration.RuntimeFile{SHA256: saasHash([]byte("runtime")), Size: 7}}
	for _, device := range []string{"pc", "mobile"} {
		layout.Files = append(layout.Files, saasintegration.StaticFile{URL: "/", Device: device, SHA256: saasHash([]byte("home")), Size: 4})
	}
	config, err := layout.managedCaddyHTTPSConfig(domain, httpPort, tlsPort, revision, socket, def, dir, true)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "Caddyfile")
	header := "{\n admin off\n auto_https off\n persist_config off\n default_bind 127.0.0.1\n filesystem opsview opsview_root\n}\n"
	if err := os.WriteFile(file, append([]byte(header), config...), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, "run", "--adapter", "caddyfile", "--config", file)
	command.Env = append(os.Environ(), caddyEnvironment(dir)...)
	var logs strings.Builder
	command.Stdout, command.Stderr = &logs, &logs
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = command.Process.Kill()
		_ = command.Wait()
		if t.Failed() {
			t.Log(logs.String())
		}
	}()

	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	httpURL, httpsURL := fmt.Sprintf("http://%s:%d", domain, httpPort), fmt.Sprintf("https://%s:%d", domain, tlsPort)
	for {
		resp, err := client.Get(httpURL + challenge)
		if err == nil {
			resp.Body.Close()
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal(err)
		case <-time.After(30 * time.Millisecond):
		}
	}
	check := func(url string, status int, body, header, value string) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("X-OpsView-Visitor-IP", "192.0.2.11")
		request.Header.Set("X-OpsView-CDN-Route", "1")
		request.Header.Set("X-Forwarded-For", "192.0.2.11")
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		data, err := io.ReadAll(io.LimitReader(response.Body, 4096))
		if err != nil || response.StatusCode != status || body != "" && string(data) != body || response.Header.Get(header) != value {
			t.Fatalf("%s: status=%d body=%q %s=%q error=%v", url, response.StatusCode, data, header, response.Header.Get(header), err)
		}
	}
	check(httpURL+challenge, http.StatusOK, "challenge proof", "Content-Type", "text/plain")
	check(httpURL+"/?x=1", http.StatusPermanentRedirect, "", "Location", httpsURL+"/?x=1")
	check(httpsURL+"/", http.StatusOK, "home", "X-OpsView-Revision", revision)
	check(httpsURL+"/uploads/test", http.StatusOK, "inline", "Cache-Control", "no-store")
	check(httpsURL+"/__opsview/diagnostics", http.StatusNotFound, "", "X-OpsView-Revision", "")
	check(httpsURL+"/%5f_opsview/diagnostics", http.StatusNotFound, "", "X-OpsView-Revision", "")
}
