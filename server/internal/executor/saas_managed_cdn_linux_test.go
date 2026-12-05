//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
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

const managedCDNEdge = "workflow-edge.opsview.invalid"
const managedCDNKey = "IsolatedWorkflowFixtureKey"

type managedCDNFixture struct {
	file                            saasintegration.StaticFile
	body, ca                        []byte
	host, provider, key, credential string
	broken                          atomic.Bool
}

func startManagedCDNFixture(t *testing.T, site, ingressDir, provider string) *managedCDNFixture {
	t.Helper()
	body := []byte("external " + provider + " image for the managed release")
	route := "/uploads/img/20261203/" + saasHash([]byte(provider))[:32] + ".png"
	host, key := managedCDNEdge, managedCDNKey
	if provider == "oss" {
		host, key = "workflow-oss-edge.opsview.invalid", "IsolatedOSSWorkflowKey12"
	}
	f := &managedCDNFixture{file: saasintegration.StaticFile{URL: route, SHA256: saasHash(body), Size: int64(len(body)), CDN: true, CDNBinding: saasHash([]byte(provider + "-fixture"))},
		body: body, host: host, key: key, provider: provider}
	root := t.TempDir()
	saasIngressTestCertificate(t, root, host)
	crt := filepath.Join(root, "cert", "fullchain.pem")
	var err error
	f.ca, err = os.ReadFile(crt)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	want := "/saas-delivery/v1/" + site + "/" + saasHash([]byte(route)) + "/" + f.file.SHA256 + "/" + filepath.Base(route)
	edge := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		valid := false
		if f.provider == "oss" {
			fields := strings.Split(q.Get("auth_key"), "-")
			if len(fields) == 4 {
				start, err := strconv.ParseInt(fields[0], 10, 64)
				sig := md5.Sum([]byte(r.URL.EscapedPath() + "-" + strings.Join(fields[:3], "-") + "-" + f.key))
				valid = err == nil && start+60 > time.Now().Unix() && fields[3] == fmt.Sprintf("%x", sig)
			}
		} else {
			end, err := strconv.ParseInt(q.Get("t"), 16, 64)
			sig := md5.Sum([]byte(f.key + r.URL.EscapedPath() + q.Get("t")))
			valid = err == nil && end > time.Now().Unix() && q.Get("sign") == fmt.Sprintf("%x", sig)
		}
		if r.Host != f.host || r.URL.Path != want || !valid {
			http.Error(w, "fixture rejected signature", http.StatusForbidden)
			return
		}
		if f.broken.Load() {
			_, _ = w.Write(bytes.Repeat([]byte{'x'}, len(body)))
			return
		}
		_, _ = w.Write(body)
	})}
	go func() { _ = edge.Serve(l) }()
	t.Cleanup(func() { _ = edge.Close() })
	// The isolated Nginx owns port 443. Serve the test edge on a separate
	// authority through the same TLS listener, with no shared site routes.
	conf := fmt.Sprintf("server { listen 443 ssl; server_name %s; ssl_certificate %s; ssl_certificate_key %s; location / { proxy_set_header Host $host; proxy_pass http://%s; } }\n",
		host, crt, filepath.Join(root, "cert", "key.pem"), l.Addr())
	if err := os.WriteFile(filepath.Join(ingressDir, "fixture-cdn-"+provider+".conf"), []byte(conf), 0644); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *managedCDNFixture) configure(t *testing.T, site, privateRuntime string) {
	t.Helper()
	st, err := os.Stat(privateRuntime)
	if err != nil {
		t.Fatal(err)
	}
	const root = "/etc/opsview-saas-cdn"
	if err := os.MkdirAll(root, 0755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(root) })
	path := filepath.Join(root, site+"-"+f.file.CDNBinding+".json")
	f.credential = path
	raw, err := json.Marshal(map[string]any{"site_id": site, "binding": f.file.CDNBinding, "provider": f.provider, "host": f.host, "signing_key": f.key,
		"assets": map[string][]string{f.file.URL: {f.file.SHA256}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0640); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(path) })
	if err := os.Chown(path, 0, int(st.Sys().(*syscall.Stat_t).Gid)); err != nil {
		t.Fatal(err)
	}
}

func (f *managedCDNFixture) visit(t *testing.T, ctx context.Context, ingress *http.Client, domain, site string) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+domain+f.file.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := ingress.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if !saasruntime.VerifiedCDNRedirect(r, site, f.file.URL, f.file.SHA256) || r.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("invalid managed public redirect: %d", r.StatusCode)
	}
	l, err := r.Location()
	if err != nil || l.Host != f.host {
		t.Fatal("live resource did not use its configured edge")
	}
	req, err = http.NewRequestWithContext(ctx, http.MethodGet, l.String(), nil)
	if err != nil {
		t.Fatal("invalid edge request")
	}
	client := &http.Client{Timeout: 3 * time.Second}
	r, err = client.Do(req)
	if err != nil {
		t.Fatal("signed edge request failed")
	}
	defer r.Body.Close()
	got, err := io.ReadAll(io.LimitReader(r.Body, 8192))
	if r.StatusCode != http.StatusOK || err != nil || !bytes.Equal(got, f.body) {
		t.Fatalf("edge did not serve the sealed image: HTTP %d", r.StatusCode)
	}
}
