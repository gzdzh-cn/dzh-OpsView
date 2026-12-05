package executor

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func saasTLSFixture(t *testing.T, where string, domains ...string) (cert, key, ca string, roots *x509.CertPool, client tls.Certificate) {
	t.Helper()
	return saasTLSFixtureAt(t, where, time.Now(), domains...)
}

func saasTLSFixtureAt(t *testing.T, where string, now time.Time, domains ...string) (cert, key, ca string, roots *x509.CertPool, client tls.Certificate) {
	t.Helper()
	write := func(name string, data []byte) string {
		p := filepath.Join(where, name)
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	nextKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	caKey := nextKey()
	c := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, c, c, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	ca = write("ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	roots = x509.NewCertPool()
	roots.AddCert(root)
	issue := func(id int64, name string, purpose x509.ExtKeyUsage) (string, string) {
		k := nextKey()
		leaf := &x509.Certificate{SerialNumber: big.NewInt(id), NotBefore: c.NotBefore, NotAfter: c.NotAfter, ExtKeyUsage: []x509.ExtKeyUsage{purpose}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
		if purpose == x509.ExtKeyUsageServerAuth {
			leaf.DNSNames = domains
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, root, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		b, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return write(name+".crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), write(name+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b}))
	}
	cert, key = issue(2, "server", x509.ExtKeyUsageServerAuth)
	certPath, keyPath := issue(3, "machine", x509.ExtKeyUsageClientAuth)
	client, err = tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	return
}
