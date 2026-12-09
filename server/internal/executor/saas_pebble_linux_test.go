//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// Runs the official Pebble test CA in the same network-less Linux fixture as
// Nginx. HTTP-01 validation is enabled and must retrieve Nginx's real token.
func startSaaSTestACME(t *testing.T, ctx context.Context, dir, cert, key, ca string, roots *x509.CertPool, extraArgs ...string) (string, string, func()) {
	t.Helper()
	return startTestACMEWithRenewalProfile(t, ctx, dir, cert, key, ca, roots, 0, extraArgs...)
}

func startTestACMEWithRenewalProfile(t *testing.T, ctx context.Context, dir, cert, key, ca string, roots *x509.CertPool, renewalLifetime int, extraArgs ...string) (string, string, func()) {
	t.Helper()
	const bin = "/fixture/pebble"
	if _, err := os.Stat(bin); os.IsNotExist(err) {
		return "", ca, func() {}
	} else if err != nil {
		t.Fatal(err)
	}
	configValues := map[string]any{
		"listenAddress": "127.0.0.1:14000", "managementListenAddress": "127.0.0.1:15000",
		"certificate": cert, "privateKey": key, "httpPort": 80, "tlsPort": 443,
	}
	if renewalLifetime > 0 {
		configValues["profiles"] = map[string]any{
			"default":         map[string]any{"description": "Default test certificate", "validityPeriod": 90 * 86400},
			"opsview-renewal": map[string]any{"description": "Caddy renewal fixture", "validityPeriod": renewalLifetime},
		}
	}
	data, err := json.Marshal(map[string]any{"pebble": configValues})
	if err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, "pebble.json")
	if err := os.WriteFile(config, data, 0600); err != nil {
		t.Fatal(err)
	}
	proc := exec.CommandContext(ctx, bin, append([]string{"-config", config}, extraArgs...)...)
	proc.Env = []string{"PEBBLE_VA_NOSLEEP=1", "PEBBLE_WFE_NONCEREJECT=0", "PEBBLE_AUTHZREUSE=0"}
	var output bytes.Buffer
	proc.Stdout, proc.Stderr = &output, &output
	if err := proc.Start(); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = proc.Process.Kill()
			_ = proc.Wait()
		})
	}
	t.Cleanup(func() {
		stop()
		if t.Failed() {
			t.Log(output.String())
		}
	})
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}
	defer tr.CloseIdleConnections()
	httpClient := &http.Client{Transport: tr, Timeout: time.Second}
	deadline := time.Now().Add(8 * time.Second)
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://127.0.0.1:15000/roots/0", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := httpClient.Do(req)
		if err == nil {
			pem, readErr := io.ReadAll(io.LimitReader(resp.Body, 65536))
			resp.Body.Close()
			if readErr == nil && resp.StatusCode == 200 && roots.AppendCertsFromPEM(pem) {
				original, err := os.ReadFile(ca)
				if err != nil {
					t.Fatal(err)
				}
				bundle := filepath.Join(dir, "test-ca-bundle.pem")
				if err := os.WriteFile(bundle, append(original, pem...), 0600); err != nil {
					t.Fatal(err)
				}
				return "https://127.0.0.1:14000/dir", bundle, stop
			}
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			stop()
			t.Fatalf("isolated Pebble did not provide a trusted root: %v\n%s", err, output.String())
		}
		time.Sleep(80 * time.Millisecond)
	}
}
