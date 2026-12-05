package saasintegration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestEnrollmentMachineTransport(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "integration")
	addr := func() string {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().String()
	}
	initial := addr()
	settings := EnrollmentSettings{Enabled: true, Listen: initial, Endpoint: "https://" + initial, Sources: []string{"127.0.0.1/32"}}
	enroll, err := NewEnrollment(dir, "", settings)
	if err != nil {
		t.Fatal(err)
	}
	cert, key, err := enroll.EnsureServerIdentity("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if err := enroll.SetServerIdentity(cert); err != nil {
		t.Fatal(err)
	}
	server, err := Open(Config{Address: initial, CertFile: cert, KeyFile: key, ClientCA: enroll.ClientCAPath(), Allowlist: enroll.PolicyPath(), Enrollment: enroll,
		Describe: func(context.Context, []string) (Node, error) {
			return Node{OpsViewVersion: "fixture", MySQL: []Instance{}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Run() }()
	defer server.Server.Close()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(enroll.serverTrust) {
		t.Fatal("fixture server trust invalid")
	}
	token := func() EnrollmentCode {
		raw, err := enroll.Generate("read", "")
		if err != nil {
			t.Fatal(err)
		}
		b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(raw, "ovsaas1."))
		var out EnrollmentCode
		if err != nil || json.Unmarshal(b, &out) != nil {
			t.Fatal("invalid credential")
		}
		return out
	}
	csr := func() (string, ed25519.PrivateKey) {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(der), k
	}
	redeem := func(req enrollmentRequest) (enrollmentResponse, error) {
		d := &net.Dialer{Timeout: 3 * time.Second}
		c, err := tls.DialWithDialer(d, "tcp", initial, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, NextProtos: []string{EnrollmentALPN}})
		if err != nil {
			return enrollmentResponse{}, err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if err := json.NewEncoder(c).Encode(req); err != nil {
			return enrollmentResponse{}, err
		}
		var out enrollmentResponse
		err = json.NewDecoder(c).Decode(&out)
		return out, err
	}
	code := token()
	payload, clientKey := csr()
	other, _ := csr()
	req := enrollmentRequest{Token: code.Token, Request: randomHex(16), CSR: payload}
	var wg sync.WaitGroup
	replies := make([]enrollmentResponse, 2)
	errs := make([]error, 2)
	for i := range replies {
		wg.Add(1)
		go func() { defer wg.Done(); replies[i], errs[i] = redeem(req) }()
	}
	wg.Wait()
	joined := replies[0]
	if errs[0] != nil || errs[1] != nil || joined.Error != "" || joined.Certificate == "" || replies[1] != joined {
		t.Fatalf("original request did not return the same certificate, errors: %v", errs)
	}
	if denied, e := redeem(enrollmentRequest{Token: code.Token, Request: randomHex(16), CSR: other}); e != nil || denied.Error != "PAIRING_DENIED" {
		t.Fatal("redeemed again with a different key or request", e)
	}
	stale := token()
	policy, err := enroll.policy()
	if err != nil {
		t.Fatal(err)
	}
	h := digest([]byte(stale.Token))
	entry := policy.Enrollment.Tickets[h]
	entry.Expires = time.Now().Add(-time.Minute).Unix()
	policy.Enrollment.Tickets[h] = entry
	if err := enroll.save(policy); err != nil {
		t.Fatal(err)
	}
	if expired, e := redeem(enrollmentRequest{Token: stale.Token, Request: randomHex(16), CSR: other}); e != nil || expired.Error != "PAIRING_EXPIRED" {
		t.Fatal("expired credential not rejected", e)
	}
	client := func(reply enrollmentResponse, private ed25519.PrivateKey) *http.Client {
		config := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}
		if private != nil {
			der, e := x509.MarshalPKCS8PrivateKey(private)
			if e != nil {
				t.Fatal(e)
			}
			pair, e := tls.X509KeyPair([]byte(reply.Certificate), pemKey(der))
			if e != nil {
				t.Fatal(e)
			}
			config.Certificates = []tls.Certificate{pair}
		}
		tr := &http.Transport{TLSClientConfig: config}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr, Timeout: 3 * time.Second}
	}
	do := func(c *http.Client, method, endpoint, route string, payload any, status int, out any) {
		t.Helper()
		body, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(method, endpoint+prefix+route, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != status {
			t.Fatalf("%s got %d, expected %d", route, res.StatusCode, status)
		}
		if out != nil {
			if err := json.NewDecoder(res.Body).Decode(out); err != nil {
				t.Fatal(err)
			}
		}
	}
	if res, e := client(enrollmentResponse{}, nil).Get(settings.Endpoint + prefix + "node"); e == nil {
		res.Body.Close()
		t.Fatal("machine HTTPS accepted a client without mTLS")
	}
	connected := client(joined, clientKey)
	var node Node
	do(connected, "GET", settings.Endpoint, "node", nil, 200, &node)
	if node.ID != code.Node || len(node.Capabilities) != 1 || node.Capabilities[0] != "node.read" {
		t.Fatal("read-only enrollment changed the node or permission")
	}
	nextCSR, nextKey := csr()
	var rotated enrollmentResponse
	do(connected, "POST", settings.Endpoint, "credentials/rotate", enrollmentRequest{Request: randomHex(16), CSR: nextCSR}, 200, &rotated)
	if rotated.Principal != joined.Principal || rotated.Certificate == joined.Certificate {
		t.Fatal("rotation changed principal or reused certificate")
	}
	active := client(rotated, nextKey)
	do(active, "GET", settings.Endpoint, "node", nil, 200, nil)
	oldEndpoint := settings.Endpoint
	settings.Version = 1
	settings.Listen = addr()
	settings.Endpoint = "https://" + settings.Listen
	candidate, e := server.ListenAlongside(settings.Listen)
	if e != nil {
		t.Fatal(e)
	}
	defer candidate.Close()
	view, e := enroll.UpdateEndpoint(settings)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := enroll.RetirePrevious(view.Version); e == nil {
		t.Fatal("retired without SaaS confirmation")
	}
	var proof map[string]string
	do(active, "GET", oldEndpoint, "endpoint-check", nil, 409, nil)
	do(active, "GET", settings.Endpoint, "endpoint-check", nil, 200, &proof)
	if proof["node"] != code.Node || proof["principal"] != joined.Principal || proof["endpoint"] != settings.Endpoint || proof["change"] == "" {
		t.Fatal("invalid candidate proof")
	}
	do(active, "POST", oldEndpoint, "endpoint-check", map[string]string{"change": proof["change"]}, 409, nil)
	do(active, "POST", settings.Endpoint, "endpoint-check", map[string]string{"change": proof["change"]}, 200, nil)
	reopened, e := NewEnrollment(dir, "", EnrollmentSettings{})
	if e != nil {
		t.Fatal(e)
	}
	if _, e := reopened.RetirePrevious(view.Version); e != nil {
		t.Fatal("lost durable candidate acknowledgment on reopen", e)
	}
	if e := reopened.Revoke(joined.Principal); e != nil {
		t.Fatal(e)
	}
	do(connected, "GET", settings.Endpoint, "node", nil, 403, nil)
	do(active, "GET", settings.Endpoint, "node", nil, 403, nil)
}

func pemKey(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}
