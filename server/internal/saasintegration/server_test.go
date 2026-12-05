package saasintegration

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestDiscoveryRequiresMachineCertificateAndChecksRevocation(t *testing.T) {
	dir := t.TempDir()
	key := func() *ecdsa.PrivateKey {
		k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		return k
	}
	now := time.Now()
	caKey := key()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "isolated test"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caBytes, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(caBytes)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	caFile := write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caBytes}))
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	issue := func(n int64, usage x509.ExtKeyUsage) (tls.Certificate, string, string) {
		k := key()
		template := &x509.Certificate{SerialNumber: big.NewInt(n), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
		der, e := x509.CreateCertificate(rand.Reader, template, ca, &k.PublicKey, caKey)
		if e != nil {
			t.Fatal(e)
		}
		keyDER, e := x509.MarshalPKCS8PrivateKey(k)
		if e != nil {
			t.Fatal(e)
		}
		certFile := write(big.NewInt(n).String()+".crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		keyFile := write(big.NewInt(n).String()+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
		pair, e := tls.LoadX509KeyPair(certFile, keyFile)
		if e != nil {
			t.Fatal(e)
		}
		return pair, certFile, keyFile
	}
	_, certFile, keyFile := issue(2, x509.ExtKeyUsageServerAuth)
	approved, _, _ := issue(3, x509.ExtKeyUsageClientAuth)
	other, _, _ := issue(4, x509.ExtKeyUsageClientAuth)
	fingerprint := sha256.Sum256(approved.Certificate[0])
	node := strings.Repeat("1", 32)
	dbID := strings.Repeat("2", 32)
	managedSite, localResource := strings.Repeat("4", 32), strings.Repeat("5", 32)
	foreignSite, foreignResource := strings.Repeat("6", 32), strings.Repeat("7", 32)
	principal := strings.Repeat("3", 32)
	clientKey := hex.EncodeToString(fingerprint[:])
	policy := allowlist{NodeID: node, Clients: map[string]access{
		clientKey: {Principal: principal, Scopes: []string{"node.read"}, MySQL: []string{dbID}},
	}}
	replacePolicy := func(p allowlist) string {
		b, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		tmp := write("allowlist.next", b)
		path := filepath.Join(dir, "allowlist.json")
		if err := os.Rename(tmp, path); err != nil {
			t.Fatal(err)
		}
		return path
	}
	policyPath := replacePolicy(policy)
	l, err := Open(Config{Address: "127.0.0.1:0", CertFile: certFile, KeyFile: keyFile, ClientCA: caFile, Allowlist: policyPath, Describe: func(_ context.Context, ids []string) (Node, error) {
		return Node{OpsViewVersion: "test", Nginx: &Instance{ID: strings.Repeat("9", 32), Status: "ready", Revision: 2}, MySQL: []Instance{{ID: strings.Join(ids, ","), Status: "ready"}}}, nil
	}, CheckNginxRuntime: func(_ context.Context, inst Instance) string {
		if inst.ID != strings.Repeat("9", 32) || inst.Revision != 2 {
			return "unavailable"
		}
		return "configuration_invalid"
	}, ReadManagedSite: func(_ context.Context, id string) (*ManagedSite, error) {
		if id != localResource && id != foreignResource {
			return nil, nil
		}
		expiry := now.Add(5 * 24 * time.Hour)
		if id == foreignResource {
			expiry = now.Add(-time.Hour)
		}
		return &ManagedSite{Name: id[:1], Revision: 12, State: "ready", Kind: "static", Domains: []string{"fixture.example"},
			TLS: true, TLSNotAfter: expiry.UTC().Format(time.RFC3339)}, nil
	}, CheckManagedSite: func(_ context.Context, id string) (*ManagedSiteHealth, error) {
		if id != localResource {
			return nil, nil
		}
		return &ManagedSiteHealth{Revision: 12, Ingress: "observed"}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- l.Run() }()
	t.Cleanup(func() { _ = l.Server.Close(); <-done })
	client := func(certs ...tls.Certificate) *http.Client {
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13, Certificates: certs}}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr, Timeout: 3 * time.Second}
	}
	url := "https://" + l.Addr().String() + prefix
	if r, err := client().Get(url + "node"); err == nil {
		r.Body.Close()
		t.Fatal("TLS accepted handshake with no machine certificate")
	}
	check := func(c *http.Client, path string, status int, verify func(*http.Response)) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, url+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(path, "sites") {
			req.Header.Set("SaaS-Node-ID", node)
		}
		r, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		if r.StatusCode != status {
			t.Fatalf("got %d for %s; want %d", r.StatusCode, path, status)
		}
		if verify != nil {
			verify(r)
		}
	}
	check(client(other), "node", 403, nil)
	c := client(approved)
	check(c, "node", 200, func(r *http.Response) {
		var inventory Node
		if err := json.NewDecoder(r.Body).Decode(&inventory); err != nil || inventory.ID != node || inventory.APIVersion != 1 || inventory.NginxRuntime != "" ||
			!reflect.DeepEqual(inventory.Capabilities, []string{"node.read"}) || !reflect.DeepEqual(inventory.MySQL, []Instance{{ID: dbID, Status: "ready"}}) {
			t.Fatalf("unexpected inventory: %+v: %v", inventory, err)
		}
	})
	probe, err := http.NewRequest(http.MethodGet, url+"node", nil)
	if err != nil {
		t.Fatal(err)
	}
	probe.Header.Set("SaaS-Include-Node-Health", "1")
	inspectHealth := func(cl *http.Client) Node {
		t.Helper()
		res, err := cl.Do(probe)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var observed Node
		if err := json.NewDecoder(res.Body).Decode(&observed); err != nil || res.StatusCode != 200 || observed.NginxRuntime != "configuration_invalid" ||
			observed.Nginx == nil || observed.Nginx.Status != "ready" {
			t.Fatalf("local observation did not stay separate from inventory: %+v: %v", observed, err)
		}
		return observed
	}
	if got := inspectHealth(c).Certificates; got != nil {
		t.Fatalf("node.read granted site certificate data: %+v", got)
	}
	check(c, "openapi.json", 200, func(r *http.Response) {
		var data struct{ Paths map[string]any }
		if err := json.NewDecoder(r.Body).Decode(&data); err != nil || data.Paths["/node"] == nil || data.Paths["/sites/{site}/release-preflight"] == nil ||
			data.Paths["/sites/{site}/uploads/{request}/verify"] == nil || data.Paths["/sites/{site}/activations/{request}"] == nil {
			t.Fatalf("invalid capability contract: %v", err)
		}
	})
	check(c, "node?path=/", 400, nil)
	check(c, "tasks", 404, nil)
	check(c, "sites/"+strings.Repeat("a", 32)+"/uploads/"+strings.Repeat("b", 32), 404, nil)
	check(c, "sites", 403, nil)
	otherKey := sha256.Sum256(other.Certificate[0])
	policy.Clients[clientKey] = access{Principal: principal, Scopes: []string{"node.read", "site.read"}, ManagedSites: map[string]string{managedSite: localResource}}
	policy.Clients[hex.EncodeToString(otherKey[:])] = access{Principal: strings.Repeat("8", 32), Scopes: []string{"node.read", "site.read"}, ManagedSites: map[string]string{foreignSite: foreignResource}}
	replacePolicy(policy)
	for _, tc := range []struct {
		client *http.Client
		want   NodeCertificateSummary
	}{
		{c, NodeCertificateSummary{State: "complete", DueSoon: 1}},
		{client(other), NodeCertificateSummary{State: "complete", Expired: 1}},
	} {
		if got := inspectHealth(tc.client).Certificates; got == nil || *got != tc.want {
			t.Fatalf("certificate summary did not match site.read scope: %+v; want %+v", got, tc.want)
		}
	}
	check(c, "sites", 200, func(r *http.Response) {
		var result struct{ Sites []ManagedSite }
		if err := json.NewDecoder(r.Body).Decode(&result); err != nil || len(result.Sites) != 1 || result.Sites[0].Site != managedSite || result.Sites[0].Name != "5" {
			t.Fatalf("unexpected managed site list: %+v (%v)", result, err)
		}
	})
	check(c, "sites/"+managedSite, 200, func(r *http.Response) {
		var row ManagedSite
		if err := json.NewDecoder(r.Body).Decode(&row); err != nil || row.Site != managedSite || row.Revision != 12 {
			t.Fatalf("unexpected managed site: %+v (%v)", row, err)
		}
	})
	check(c, "sites/"+foreignSite, 404, nil)
	check(client(other), "sites/"+managedSite, 404, nil)
	check(c, "sites/"+localResource, 404, nil)
	check(c, "sites?resource_id="+foreignResource, 400, nil)
	check(c, "sites/"+managedSite+"/health", 403, nil)
	policy.Clients[clientKey] = access{Principal: principal, Scopes: []string{"node.read", "site.read", "site.health"}, ManagedSites: map[string]string{managedSite: localResource}}
	replacePolicy(policy)
	check(c, "sites/"+managedSite+"/health", 200, func(r *http.Response) {
		var row ManagedSiteHealth
		if err := json.NewDecoder(r.Body).Decode(&row); err != nil || row.Site != managedSite || row.Revision != 12 || row.Ingress != "observed" {
			t.Fatalf("unexpected managed site health: %+v (%v)", row, err)
		}
	})
	check(c, "sites/"+foreignSite+"/health", 404, nil)
	entry := policy.Clients[clientKey]
	entry.Scopes = append(entry.Scopes, activationScope)
	policy.Clients[clientKey] = entry
	replacePolicy(policy)
	check(c, "sites/"+managedSite+"/activations/"+strings.Repeat("a", 32), 404, nil)
	check(c, "node", 200, func(r *http.Response) {
		var inventory Node
		if err := json.NewDecoder(r.Body).Decode(&inventory); err != nil || strings.Contains(strings.Join(inventory.Capabilities, ","), activationScope) {
			t.Fatalf("unconfigured activation capability was advertised: %+v %v", inventory, err)
		}
	})
	policy.Clients[hex.EncodeToString(otherKey[:])].ManagedSites[foreignSite] = localResource
	replacePolicy(policy)
	if _, err := readAllowlist(policyPath); err == nil {
		t.Fatal("policy accepted two owners for one OpsView resource")
	}
	replacePolicy(allowlist{NodeID: node})
	check(c, "node", 403, nil)
	check(c, "sites/"+managedSite, 403, nil)
}
