package saasruntime

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testRelayClient(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "relay test authority"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	clientPub, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "relay fixture client"}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	clientDER, err := x509.CreateCertificate(rand.Reader, leaf, issuer, clientPub, priv)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(issuer)
	return tls.Certificate{Certificate: [][]byte{clientDER}, PrivateKey: clientPriv}, roots
}

func TestMessageRelayReplaysExactScopedReceiptAfterDisconnect(t *testing.T) {
	store, _ := messageStoreFixture(t)
	ctx := t.Context()
	from := "192.0.2.10"
	ch, err := store.Challenge(ctx, fixtureRevision, fixtureForm, fixtureVisitor, from)
	if err != nil {
		t.Fatal(err)
	}
	in := FormSubmission{Token: ch.Token, Captcha: "41329", Values: map[string][]string{"attr_4": {"<原消息 & 字段>"}, "attr_8": {"网站"}}}
	if committed, err := store.Submit(ctx, fixtureRevision, fixtureForm, fixtureVisitor, from, in); err != nil || !committed.Accepted {
		t.Fatalf("visitor could not commit while offline: %+v %v", committed, err)
	}
	items, err := store.Pending(ctx, 1)
	if err != nil || len(items) != 1 {
		t.Fatalf("missing outbox item: %+v %v", items, err)
	}
	item := items[0]
	node := strings.Repeat("e", 32)
	client, clientCA := testRelayClient(t)
	var received, stored, redirected atomic.Int32
	sink := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected.Add(1) }))
	defer sink.Close()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var packet MessagePush
		if r.Method != http.MethodPut || r.URL.Path != messageSyncPath+fixtureSite+"/messages/"+item.ID ||
			r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.TLS.PeerCertificates[0].Subject.CommonName != "relay fixture client" ||
			json.NewDecoder(r.Body).Decode(&packet) != nil || packet.Node != node || packet.Site != fixtureSite ||
			packet.ID != item.ID || packet.SHA256 != item.SHA256 || string(packet.Payload) != string(item.Payload) {
			t.Errorf("incorrect relay request: %+v", packet)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if stored.CompareAndSwap(0, 1) {
			// Record committed, but a response was lost between peers.
			w.WriteHeader(http.StatusServiceUnavailable)
			received.Add(1)
			return
		}
		attempt := received.Add(1)
		if attempt == 2 {
			http.Redirect(w, r, sink.URL, http.StatusTemporaryRedirect)
			return
		}
		receipt := MessagePushReceipt{Node: packet.Node, Site: packet.Site, ID: packet.ID, SHA256: packet.SHA256}
		if attempt == 3 {
			receipt.Site = strings.Repeat("d", 32)
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(receipt)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCA}
	srv.StartTLS()
	defer srv.Close()
	serverCA := x509.NewCertPool()
	serverCA.AddCert(srv.Certificate())
	cfg := MessageRelayConfig{Node: node, Site: fixtureSite, Origin: srv.URL, Roots: serverCA, ClientCertificate: client,
		ServerPins: []string{strings.Repeat("b", 64)}}
	wrong, err := NewMessageRelay(store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := wrong.Flush(ctx, 1); n != 0 || err == nil || received.Load() != 0 {
		t.Fatalf("wrong server pin: %d %v", n, err)
	}
	wrong.Close()

	cfg.ServerPins = []string{hash(srv.Certificate().RawSubjectPublicKeyInfo)}
	relay, err := NewMessageRelay(store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	for range 3 {
		if n, err := relay.Flush(ctx, 1); n != 0 || err == nil {
			t.Fatalf("uncertain result cleared outbox: %d %v", n, err)
		}
		if n, err := store.PendingCount(ctx); err != nil || n != 1 {
			t.Fatalf("invalid receipt changed local queue: %d %v", n, err)
		}
	}
	if received.Load() != 3 || redirected.Load() != 0 {
		t.Fatal("relay followed an unexpected redirect")
	}
	if n, err := relay.Flush(ctx, 1); n != 1 || err != nil {
		t.Fatalf("matching stored receipt was not acknowledged: %d %v", n, err)
	}
	if n, err := relay.Flush(ctx, 1); n != 0 || err != nil || stored.Load() != 1 || received.Load() != 4 {
		t.Fatalf("message repeated after acknowledgement: %d %v", n, err)
	}
	if accepted, err := store.Receipt(ctx, fixtureForm.Key(), fixtureVisitor, from, ch.Token); err != nil || !accepted.Accepted {
		t.Fatal("sync lost the original visitor receipt")
	}
}

func TestLocalRelayNeverInitializesRuntimeState(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	policy := LocalPolicy{Version: 1, Policy: AccessPolicy{Site: fixtureSite, Expires: time.Now().Add(time.Hour)}}
	writePolicy := func() {
		t.Helper()
		raw, err := json.Marshal(policy)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "policy.json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writePolicy()
	cfg := MessageRelayConfig{Site: fixtureSite}
	if n, err := FlushLocalMessages(t.Context(), dir, cfg, 1); n != 0 || err != nil {
		t.Fatalf("disabled site started a relay: %d %v", n, err)
	}
	policy.Version++
	policy.Policy.Enabled = true
	writePolicy()
	if n, err := FlushLocalMessages(t.Context(), dir, cfg, 1); n != 0 || err == nil {
		t.Fatalf("missing state unexpectedly accepted: %d %v", n, err)
	}
	if _, err := os.Lstat(filepath.Join(state, runtimeDBName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("relay created a replacement state file: %v", err)
	}
}
