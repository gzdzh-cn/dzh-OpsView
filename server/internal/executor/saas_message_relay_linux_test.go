//go:build linux

package executor

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"opsview/internal/saasruntime"
)

func verifySaaSMessageRelayService(t *testing.T, ctx context.Context, e *Engine, resource, node, site string) {
	t.Helper()
	received := startSaaSRelayFixture(t, ctx, e, resource, node, site, `{"fixture":"recycle checkpoint"}`, true)
	const message = managedWorkflowSiteRecycle
	state := filepath.Join(e.Root, "saas-managed", resource)
	service := managedSaaSRelayUnit(resource)

	db, err := sql.Open("sqlite", "file:"+state+"/state/messages.sqlite?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for deadline := time.Now().Add(9 * time.Second); time.Now().Before(deadline); {
		var n int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM outbox`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n == 0 && received.Load() == 1 {
			if err := db.QueryRowContext(ctx, `SELECT count(*) FROM messages WHERE id=?`, message).Scan(&n); err != nil || n != 1 {
				t.Fatalf("relay removed the original message: %d %v", n, err)
			}
			return
		}
		time.Sleep(80 * time.Millisecond)
	}
	logs, _ := output(ctx, "journalctl", "--no-pager", "-n", "12", "-u", service)
	t.Fatalf("relay service did not acknowledge the restored message: %d\n%s", received.Load(), logs)
}

func startSaaSRelayFixture(t *testing.T, ctx context.Context, e *Engine, resource, node, site, payload string, acknowledge bool) *atomic.Int32 {
	t.Helper()
	directory := t.TempDir()
	cert, key, ca, roots, machine := saasTLSFixture(t, directory)
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	const message = managedWorkflowSiteRecycle
	var received atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var packet saasruntime.MessagePush
		if r.Method != http.MethodPut || r.URL.Path != "/api/v1/integrations/opsview/sites/"+site+"/messages/"+message ||
			r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || saasHash(r.TLS.PeerCertificates[0].Raw) != saasHash(machine.Certificate[0]) ||
			json.NewDecoder(r.Body).Decode(&packet) != nil || packet.Node != node || packet.Site != site || packet.ID != message ||
			string(packet.Payload) != payload || packet.SHA256 != saasHash(packet.Payload) {
			t.Error("relay service did not send the restored message with the expected TLS identity")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		received.Add(1)
		if !acknowledge {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(saasruntime.MessagePushReceipt{Node: node, Site: site, ID: message, SHA256: packet.SHA256})
	})
	server := &http.Server{Handler: handler, TLSConfig: &tls.Config{
		Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, MinVersion: tls.VersionTLS13,
	}, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = server.ServeTLS(listener, "", "") }()
	t.Cleanup(func() { _ = server.Close() })
	if pair.Leaf == nil {
		t.Fatal("missing relay certificate leaf")
	}
	body, err := json.Marshal(map[string]any{"node_id": node, "site_id": site, "origin": "https://" + listener.Addr().String(),
		"server_spki_sha256": []string{saasHash(pair.Leaf.RawSubjectPublicKeyInfo)}})
	if err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(directory, "relay.json")
	if err := os.WriteFile(config, body, 0600); err != nil {
		t.Fatal(err)
	}
	account, err := user.Lookup("ovs_" + resource[:12])
	if err != nil {
		t.Fatal(err)
	}
	// The isolated Docker kernel does not expose systemd's credential mount
	// in the unit namespace. Exercise the explicit root-owned local mode.
	credentials := filepath.Join("/etc/opsview/saas-relays", resource)
	if err := os.MkdirAll(filepath.Dir(credentials), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(credentials, 0750); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = e.SetSaaSMessageRelay(context.Background(), resource, false)
		_ = os.RemoveAll(credentials)
	})
	gid, err := strconv.Atoi(account.Gid)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(credentials, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(credentials, 0, gid); err != nil {
		t.Fatal(err)
	}
	for name, source := range map[string]string{"relay.json": config, "relay-ca.pem": ca, "relay-client.pem": filepath.Join(directory, "machine.crt"), "relay-client.key": filepath.Join(directory, "machine.key")} {
		data, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(credentials, name)
		if err := os.WriteFile(target, data, 0440); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(target, 0440); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(target, 0, gid); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.SetSaaSMessageRelay(ctx, resource, true); err != nil {
		t.Fatal(err)
	}
	if err := e.SetSaaSMessageRelay(ctx, resource, true); err != nil {
		t.Fatal("enrolling the same relay twice did not preserve the unit", err)
	}
	return &received
}
