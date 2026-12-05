//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSaaSManagedCertificateSwitchNativeNginx(t *testing.T) {
	e, nginx, _, _ := saasNginxFixture(t)
	const host = "rotation.s.invalid"
	const page = "unchanged published page"
	port := saasFreePort(t)
	base := t.TempDir()
	mkdir := func(dir string) {
		t.Helper()
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	mkdir(filepath.Join(base, "old"))
	mkdir(filepath.Join(base, "new"))
	type bundle struct {
		crt, key    []byte
		fingerprint string
		roots       *x509.CertPool
	}
	read := func(file string) []byte {
		t.Helper()
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	fixture := func(dir string) bundle {
		t.Helper()
		cert, key, _, roots, _ := saasTLSFixture(t, filepath.Join(base, dir), host)
		certificate := read(cert)
		block, _ := pem.Decode(certificate)
		if block == nil {
			t.Fatal("could not read fixture certificate")
		}
		return bundle{certificate, read(key), saasHash(block.Bytes), roots}
	}
	old, next := fixture("old"), fixture("new")
	write := func(dir, name string, value bundle) *os.Root {
		t.Helper()
		mkdir(dir)
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = root.Close() })
		if err := saasMkdir(root, name, 0700); err != nil {
			t.Fatal(err)
		}
		if err := saasAtomic(root, name+"/fullchain.pem", 0644, value.crt); err != nil {
			t.Fatal(err)
		}
		if err := saasAtomic(root, name+"/key.pem", 0600, value.key); err != nil {
			t.Fatal(err)
		}
		return root
	}
	siteDir := filepath.Join(base, "site")
	site := write(siteDir, "cert", old)
	resource := strings.Repeat("a", 32)
	vhost := filepath.Join(e.Root, "instances", nginx.ID, "conf", "sites", resource+".conf")
	config := fmt.Appendf(nil, "server { listen 127.0.0.1:%d ssl; server_name %s; ssl_certificate %s/cert/fullchain.pem; ssl_certificate_key %s/cert/key.pem; location = / { return 200 %q; } }\n", port, host, siteDir, siteDir, page)
	if err := os.WriteFile(vhost, config, 0600); err != nil {
		t.Fatal(err)
	}
	var reloads int
	reload := func(ctx context.Context) error {
		reloads++
		if err := e.nginx(ctx, nginx, func(s string) { t.Log(s) }, "-t"); err != nil {
			return err
		}
		return e.nginx(ctx, nginx, func(s string) { t.Log(s) }, "-s", "reload")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if err := reload(ctx); err != nil {
		t.Fatal(err)
	}
	digests := func(b bundle) saasCertificateBundle {
		return saasCertificateBundle{Chain: saasHash(b.crt), Key: saasHash(b.key)}
	}
	verify := func(ctx context.Context, expected saasCertificateBundle) error {
		b := old
		if expected == digests(next) {
			b = next
		} else if expected != digests(old) {
			return errors.New("unexpected bundle")
		}
		if actual, err := saasReadCertificateBundle(site, "cert"); err != nil || actual != expected {
			return errors.New("installed certificate pair does not match")
		}
		client, closeProbe, err := saasPinnedTLSProbe(host, netip.MustParseAddr("127.0.0.1"), port, b.fingerprint, b.roots)
		if err != nil {
			return err
		}
		defer closeProbe()
		for {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("https://%s:%d/", host, port), nil)
			if err != nil {
				return err
			}
			res, err := client.Do(req)
			if err == nil {
				body, err := io.ReadAll(io.LimitReader(res.Body, 1024))
				_ = res.Body.Close()
				if err == nil && res.StatusCode == http.StatusOK && string(body) == page {
					return nil
				}
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
	owner := saasCandidateOwner{Node: strings.Repeat("b", 32), Principal: strings.Repeat("c", 32), Site: strings.Repeat("d", 32), Resource: resource}
	makeChange := func(prefix string, before, after bundle) saasManagedCertificateChange {
		return saasManagedCertificateChange{Owner: owner, Request: strings.Repeat(prefix, 32), Domain: host,
			Release: saasActivated{Revision: strings.Repeat("e", 32), Manifest: strings.Repeat("f", 64)}, Before: digests(before), After: digests(after)}
	}

	// Exit at the boundary between the live verification and its journal
	// update. Resume with the same request and the already loaded pair.
	crash := errors.New("fixture interrupted after ingress verification")
	work := write(filepath.Join(base, "work"), "bundle", next)
	forward := makeChange("1", old, next)
	func() {
		defer func() {
			if value := recover(); value != crash {
				t.Fatalf("rotation did not reach the interrupted boundary: %v", value)
			}
		}()
		state, err := saasSwitchManagedCertificate(ctx, site, work, forward, verify, reload, func(string) { panic(crash) })
		t.Fatalf("rotation returned before the fixture boundary: %s %v", state, err)
	}()
	reloadCount := reloads
	state, err := saasSwitchManagedCertificate(ctx, site, work, forward, verify, reload, func(string) {})
	if err != nil || state != "verified" || reloads != reloadCount {
		t.Fatalf("interrupted switch was reapplied: state=%s reloads=%d error=%v", state, reloads-reloadCount, err)
	}

	// A failed post-reload check restores the exact previously live pair.
	undo := makeChange("2", next, old)
	bad := write(filepath.Join(base, "bad"), "bundle", old)
	failingProbe := func(ctx context.Context, b saasCertificateBundle) error {
		if b == undo.After {
			return errors.New("fixture rejected candidate")
		}
		return verify(ctx, b)
	}
	reloadCount = reloads
	state, err = saasSwitchManagedCertificate(ctx, site, bad, undo, failingProbe, reload, func(string) {})
	if err != nil || state != "rolled_back" || reloads != reloadCount+2 || verify(ctx, forward.After) != nil {
		t.Fatalf("bad candidate did not restore the original HTTPS entry: %s %v", state, err)
	}
	state, err = saasSwitchManagedCertificate(ctx, site, bad, undo, verify, reload, func(string) {})
	if err != nil || state != "rolled_back" {
		t.Fatalf("terminal request applied after a retry: %s %v", state, err)
	}
	drifted := write(filepath.Join(base, "drifted"), "bundle", old)
	if err := saasAtomic(drifted, "bundle/key.pem", 0600, next.key); err != nil {
		t.Fatal(err)
	}
	reloadCount = reloads
	state, err = saasSwitchManagedCertificate(ctx, site, drifted, makeChange("3", next, old), verify, reload, func(string) {})
	if err == nil || state != "reconcile" || reloads != reloadCount || !bytes.Equal(read(vhost), config) {
		t.Fatalf("drift was overwritten or changed the published config: %s %v", state, err)
	}
}
