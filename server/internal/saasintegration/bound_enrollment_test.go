package saasintegration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fixtureEnvironment struct{ owner string }

func (f fixtureEnvironment) EnvironmentStatus(_ context.Context, id EnvironmentIdentity) (EnvironmentStatus, error) {
	return EnvironmentStatus{Allowed: id.Binding == f.owner && id.Principal != "" && id.Fingerprint != "", Checks: []EnvironmentCheck{}}, nil
}

func (f fixtureEnvironment) EnvironmentRequest(_ context.Context, id EnvironmentIdentity, request string, _ *EnvironmentInput) (EnvironmentReceipt, error) {
	if id.Principal == "" || id.Fingerprint == "" {
		return EnvironmentReceipt{}, ErrEnvironmentDenied
	}
	if id.Binding != f.owner {
		return EnvironmentReceipt{}, ErrEnvironmentMissing
	}
	return EnvironmentReceipt{Request: request, State: "running", Phase: "mysql"}, nil
}

func TestBoundEnrollmentRequiresSelectedKeyAndListener(t *testing.T) {
	newAddress := func() string {
		socket, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close()
		return socket.Addr().String()
	}
	legacyAddress := newAddress()
	e, err := NewEnrollment(filepath.Join(t.TempDir(), "integration"), "", EnrollmentSettings{
		Enabled: true, Listen: legacyAddress, Endpoint: "https://" + legacyAddress, Sources: []string{"127.0.0.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.EnableBoundPairing()
	legacyCert, legacyKey, err := e.EnsureServerIdentity("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.SetServerIdentity(legacyCert); err != nil {
		t.Fatal(err)
	}
	type connection struct {
		id, address, cert, key string
		code                   EnrollmentCode
	}
	makeConnection := func(adopt string) connection {
		c := connection{id: randomHex(16), address: newAddress()}
		settings := BoundConnectionInput{Listen: c.address, Endpoint: "https://" + c.address, Sources: []string{"127.0.0.1"}, AdoptPrincipal: adopt}
		var err error
		c.cert, c.key, err = e.BoundServerIdentity(c.id, settings.Endpoint)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := e.IssueBound(c.id, &settings)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(raw, "ovsaas1."))
		if err != nil || json.Unmarshal(decoded, &c.code) != nil || c.id != c.code.Binding {
			t.Fatal("invalid bound code", err)
		}
		return c
	}
	a, b := makeConnection(""), makeConnection("")
	server, err := Open(Config{Address: legacyAddress, CertFile: legacyCert, KeyFile: legacyKey, ClientCA: e.ClientCAPath(), Allowlist: e.PolicyPath(), Enrollment: e, Environment: fixtureEnvironment{owner: a.id},
		Describe: func(context.Context, []string) (Node, error) { return Node{OpsViewVersion: "fixture"}, nil }})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Run() }()
	t.Cleanup(func() { _ = server.Close() })
	for _, c := range []connection{a, b} {
		if _, err := server.ListenAlongside(c.address); err != nil {
			t.Fatal(err)
		}
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(e.serverTrust) {
		t.Fatal("missing legacy server trust")
	}
	for _, c := range []connection{a, b} {
		certificate, err := os.ReadFile(c.cert)
		if err != nil || !roots.AppendCertsFromPEM(certificate) {
			t.Fatal("loading transport trust", err)
		}
	}
	key := func() (string, ed25519.PrivateKey) {
		_, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, private)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(der), private
	}
	redeem := func(c connection, token, request, csr string, key ed25519.PrivateKey, old ...tls.Certificate) boundPairResponse {
		t.Helper()
		tcp, err := tls.Dial("tcp", c.address, &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13, NextProtos: []string{BoundEnrollmentALPN}, Certificates: old})
		if err != nil {
			t.Fatal(err)
		}
		defer tcp.Close()
		_ = tcp.SetDeadline(time.Now().Add(3 * time.Second))
		state := tcp.ConnectionState()
		hash := sha256.Sum256([]byte(request + token + csr))
		challenge, err := state.ExportKeyingMaterial(boundProofLabel, hash[:], 32)
		if err != nil {
			t.Fatal(err)
		}
		in := boundPairRequest{enrollmentRequest: enrollmentRequest{Token: token, Request: request, CSR: csr}, Proof: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, challenge))}
		if err := json.NewEncoder(tcp).Encode(in); err != nil {
			t.Fatal(err)
		}
		var out boundPairResponse
		if err := json.NewDecoder(tcp).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	forward, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = forward.Close() })
	go func() {
		for {
			incoming, err := forward.Accept()
			if err != nil {
				return
			}
			go func() {
				defer incoming.Close()
				outgoing, err := net.DialTimeout("tcp4", a.address, time.Second)
				if err != nil {
					return
				}
				defer outgoing.Close()
				go func() {
					_, _ = io.Copy(outgoing, incoming)
					_ = outgoing.(*net.TCPConn).CloseWrite()
				}()
				_, _ = io.Copy(incoming, outgoing)
			}()
		}
	}()
	forwarded := a
	forwarded.address, forwarded.code.Endpoint = forward.Addr().String(), "https://"+forward.Addr().String()
	csr, private := key()
	stolenCSR, stolenKey := key()
	request, stolenRequest := randomHex(16), randomHex(16)
	stolen := redeem(a, a.code.Token, stolenRequest, stolenCSR, stolenKey)
	pending := redeem(forwarded, a.code.Token, request, csr, private)
	if pending.Confirmation == "" || pending.Certificate != "" || stolen.Confirmation == "" || stolen.Confirmation == pending.Confirmation {
		t.Fatal("claims were not independently pending")
	}
	if err := e.ConfirmBound(a.id, stolenRequest, pending.Confirmation); err == nil {
		t.Fatal("approved wrong candidate")
	}
	if reply := redeem(b, a.code.Token, request, csr, private); reply.Error != "PAIRING_DENIED" {
		t.Fatal("accepted token on wrong listener")
	}
	if err := e.ConfirmBoundEnvironment(a.id, request, pending.Confirmation, EnvironmentAuthorization{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	winner := redeem(forwarded, a.code.Token, request, csr, private)
	if winner.Certificate == "" || winner.Error != "" {
		t.Fatalf("selected proof rejected: %q", winner.Error)
	}
	if got := redeem(a, a.code.Token, request, csr, private); got.Certificate != winner.Certificate {
		t.Fatal("receipt was not idempotent")
	}
	if got := redeem(a, a.code.Token, stolenRequest, stolenCSR, stolenKey); got.Error != "PAIRING_DENIED" {
		t.Fatal("consumed token remained usable")
	}
	pk, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := tls.X509KeyPair([]byte(winner.Certificate), pemKey(pk))
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{certificate}}}
	t.Cleanup(tr.CloseIdleConnections)
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	inspect := func(c connection, status int) {
		t.Helper()
		resp, err := client.Get(c.code.Endpoint + prefix + "node")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != status {
			t.Fatalf("inspect status %d, expected %d", resp.StatusCode, status)
		}
		if status == 200 {
			var node Node
			if err := json.NewDecoder(resp.Body).Decode(&node); err != nil || node.PairingBinding != c.id {
				t.Fatal("missing authenticated binding", err)
			}
		}
	}
	inspect(a, 200)
	inspect(b, 403)
	node, err := e.policy()
	if err != nil {
		t.Fatal(err)
	}
	checkEnvironment := func(c connection, path string, status int, result any) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, c.code.Endpoint+prefix+"environment"+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("SaaS-Node-ID", node.NodeID)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != status {
			t.Fatalf("environment request got %d, expected %d", res.StatusCode, status)
		}
		if result != nil {
			if err := json.NewDecoder(res.Body).Decode(result); err != nil {
				t.Fatal(err)
			}
		}
	}
	var inspected EnvironmentStatus
	checkEnvironment(a, "", 200, &inspected)
	if inspected.Binding != a.id || inspected.Node != node.NodeID || !inspected.Allowed {
		t.Fatal("environment lookup did not use the authenticated binding")
	}
	var job EnvironmentReceipt
	checkEnvironment(forwarded, "/"+request, 200, &job)
	if job.Request != request || job.Phase != "mysql" {
		t.Fatal("environment request did not return its original job")
	}
	checkEnvironment(b, "/"+request, 403, nil)
	otherID := randomHex(16)
	otherPending := redeem(b, b.code.Token, otherID, stolenCSR, stolenKey)
	if err := e.ConfirmBound(b.id, otherID, otherPending.Confirmation); err != nil {
		t.Fatal(err)
	}
	other := redeem(b, b.code.Token, otherID, stolenCSR, stolenKey)
	otherDER, err := x509.MarshalPKCS8PrivateKey(stolenKey)
	if err != nil {
		t.Fatal(err)
	}
	otherCert, err := tls.X509KeyPair([]byte(other.Certificate), pemKey(otherDER))
	if err != nil {
		t.Fatal(err)
	}
	mainClient := client
	otherTransport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{otherCert}}}
	t.Cleanup(otherTransport.CloseIdleConnections)
	client = &http.Client{Transport: otherTransport, Timeout: 3 * time.Second}
	checkEnvironment(b, "", 200, &inspected)
	if inspected.Allowed || inspected.Binding != b.id {
		t.Fatal("authorization leaked to a second SaaS connection")
	}
	checkEnvironment(b, "/"+request, 404, nil)
	checkEnvironment(a, "/"+request, 403, nil)
	client = mainClient
	rotatedReq, _ := json.Marshal(enrollmentRequest{Request: randomHex(16), CSR: csr})
	res, err := client.Post(a.code.Endpoint+prefix+"credentials/rotate", "application/json", bytes.NewReader(rotatedReq))
	if err != nil {
		t.Fatal(err)
	}
	var renewed enrollmentResponse
	if res.StatusCode != 200 || json.NewDecoder(res.Body).Decode(&renewed) != nil || renewed.ServerTrust != winner.ServerTrust || renewed.Principal != winner.Principal {
		t.Fatal("bound rotation did not preserve the key and listener trust")
	}
	res.Body.Close()
	if err := e.RevokeBound(a.id); err != nil {
		t.Fatal(err)
	}
	inspect(a, 403)
	checkEnvironment(a, "/"+request, 403, nil)

	legacyCode, err := e.Generate("read", "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(legacyCode, "ovsaas1."))
	var original EnrollmentCode
	if err != nil || json.Unmarshal(raw, &original) != nil {
		t.Fatal("legacy credential invalid")
	}
	originalCSR, originalKey := key()
	legacy := e.exchange(textAddr("127.0.0.1:42122"), enrollmentRequest{Token: original.Token, Request: randomHex(16), CSR: originalCSR}, "")
	if legacy.Error != "" || legacy.Certificate == "" {
		t.Fatal("legacy enrollment failed")
	}
	originalDER, err := x509.MarshalPKCS8PrivateKey(originalKey)
	if err != nil {
		t.Fatal(err)
	}
	old, err := tls.X509KeyPair([]byte(legacy.Certificate), pemKey(originalDER))
	if err != nil {
		t.Fatal(err)
	}
	adopted := makeConnection(legacy.Principal)
	migrationTrust, err := os.ReadFile(adopted.cert)
	if err != nil || !roots.AppendCertsFromPEM(migrationTrust) {
		t.Fatal("migration listener trust unavailable", err)
	}
	if _, err := server.ListenAlongside(adopted.address); err != nil {
		t.Fatal(err)
	}
	migration := randomHex(16)
	if wrong := redeem(adopted, adopted.code.Token, migration, csr, private, certificate); wrong.Error != "PAIRING_DENIED" {
		t.Fatal("migration accepted a different principal")
	}
	pendingAdoption := redeem(adopted, adopted.code.Token, migration, csr, private, old)
	if pendingAdoption.Confirmation == "" {
		t.Fatal("original machine certificate did not prove ownership")
	}
	if err := e.ConfirmBoundEnvironment(adopted.id, migration, pendingAdoption.Confirmation, EnvironmentAuthorization{Enabled: true, MySQL: randomHex(16)}); err == nil {
		t.Fatal("read-only legacy identity must not acquire MySQL authorization")
	}
	if err := e.ConfirmBound(adopted.id, migration, pendingAdoption.Confirmation); err != nil {
		t.Fatal(err)
	}
	receipt := redeem(adopted, adopted.code.Token, migration, csr, private, old)
	if receipt.Principal != legacy.Principal || receipt.Certificate == "" {
		t.Fatal("original machine identity was not retained")
	}
	policy, err := e.policy()
	if err != nil {
		t.Fatal(err)
	}
	granted := false
	for _, grant := range policy.Clients {
		if grant.Binding == adopted.id {
			granted = true
			if len(grant.Scopes) != 1 || grant.Scopes[0] != "node.read" || grant.AutomaticDomains {
				t.Fatal("migration changed the legacy permissions")
			}
		}
	}
	if !granted {
		t.Fatal("no bound grant for original identity")
	}
}
