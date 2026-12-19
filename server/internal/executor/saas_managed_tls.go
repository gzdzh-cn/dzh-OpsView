package executor

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"opsview/internal/saasintegration"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"opsview/internal/logic"
)

// Use only certificate paths obtained from the executor's site root. Never
// accept certificate paths, a custom trust store, or expected IPs in a
// publishing request. An isolated fixture may supply a local CA to the probe.
func saasVerifyInstalledCertificate(site *os.Root, host string, roots *x509.CertPool, now time.Time) (string, error) {
	return saasVerifyInstalledCertificateAtLeast(site, host, roots, now, 5*time.Minute)
}

func saasVerifyInstalledCertificateAtLeast(site *os.Root, host string, roots *x509.CertPool, now time.Time, remaining time.Duration) (string, error) {

	return saasVerifyCertificateDirectory(site, "cert", host, roots, now, remaining)
}

func saasVerifyCertificateDirectory(site *os.Root, dir, host string, roots *x509.CertPool, now time.Time, remaining time.Duration) (string, error) {
	if !logic.Domain.MatchString(host) || net.ParseIP(host) != nil {
		return "", errors.New("invalid managed certificate authority")
	}
	st, err := site.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 {
		return "", errors.New("site certificate directory is unavailable")
	}
	for _, name := range []string{dir + "/fullchain.pem", dir + "/key.pem"} {
		st, err := site.Lstat(name)
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || name == dir+"/key.pem" && st.Mode().Perm()&0077 != 0 {
			return "", errors.New("invalid site certificate file permissions")
		}
	}
	crt, err := saasRead(site, dir+"/fullchain.pem", 256<<10)
	if err != nil {
		return "", errors.New("site certificate is unavailable")
	}
	key, err := saasRead(site, dir+"/key.pem", 32<<10)
	if err != nil {
		return "", errors.New("site certificate key is unavailable")
	}
	return saasVerifyCertificatePEM(crt, key, host, roots, now, remaining)
}

// A recovery task may identify a formerly valid certificate by its exact
// recorded SHA256. It verifies the same chain and hostname at the end of
// that certificate's validity window. This clock is only for proving the
// old binding; it never applies to deployments or newly installed bundles.
func saasPreviousCertificateTime(site *os.Root, expected string, now time.Time) (time.Time, error) {
	if !saasDigest.MatchString(expected) {
		return time.Time{}, errors.New("missing previous certificate identity")
	}
	raw, err := saasRead(site, "cert/fullchain.pem", 256<<10)
	if err != nil {
		return time.Time{}, err
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || saasHash(block.Bytes) != expected {
		return time.Time{}, errors.New("previous certificate does not match its registration")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !leaf.NotAfter.After(leaf.NotBefore) || now.Before(leaf.NotBefore) {
		return time.Time{}, errors.New("invalid previous certificate validity period")
	}
	if now.Before(leaf.NotAfter) {
		return time.Time{}, nil
	}
	at := leaf.NotAfter.Add(-time.Nanosecond)
	if at.Before(leaf.NotBefore) {
		return time.Time{}, errors.New("invalid previous certificate validity period")
	}
	return at, nil
}

func saasCertificateClock(at time.Time) func() time.Time {
	if at.IsZero() {
		return nil
	}
	return func() time.Time { return at }
}

// Re-encode only the recognized PEM blocks for installation. In particular,
// an ignored suffix in the certificate chain must not put private key bytes
// into the chain file, which has different permissions.
func saasCanonicalImportPEM(chain, key []byte) ([]byte, []byte, error) {
	var certs []byte
	for count := 0; len(bytes.TrimSpace(chain)) != 0; count++ {
		chain = bytes.TrimSpace(chain)
		b, rest := pem.Decode(chain)
		if count >= 12 || b == nil || b.Type != "CERTIFICATE" || len(b.Headers) != 0 ||
			!bytes.HasPrefix(chain, []byte("-----BEGIN CERTIFICATE-----")) ||
			bytes.Count(chain[:len(chain)-len(rest)], []byte("-----BEGIN ")) != 1 {
			return nil, nil, errSaaSConflict
		}
		certs = append(certs, pem.EncodeToMemory(b)...)
		chain = rest
	}
	key = bytes.TrimSpace(key)
	b, rest := pem.Decode(key)
	if len(certs) == 0 || b == nil || len(b.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 ||
		(b.Type != "PRIVATE KEY" && b.Type != "RSA PRIVATE KEY" && b.Type != "EC PRIVATE KEY") ||
		!bytes.HasPrefix(key, []byte("-----BEGIN "+b.Type+"-----")) || bytes.Count(key, []byte("-----BEGIN ")) != 1 {
		return nil, nil, errSaaSConflict
	}
	return certs, pem.EncodeToMemory(b), nil
}

func saasVerifyCertificatePEM(crt, key []byte, host string, roots *x509.CertPool, now time.Time, remaining time.Duration) (string, error) {
	pair, err := tls.X509KeyPair(crt, key)
	if err != nil || len(pair.Certificate) == 0 || len(pair.Certificate) > 12 {
		return "", errors.New("site certificate does not match its key")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return "", errors.New("site certificate chain is invalid")
	}
	intermediates := x509.NewCertPool()
	for _, raw := range pair.Certificate[1:] {
		issuer, err := x509.ParseCertificate(raw)
		if err != nil {
			return "", errors.New("site certificate chain is invalid")
		}
		intermediates.AddCert(issuer)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: host, CurrentTime: now, Roots: roots, Intermediates: intermediates}); err != nil || leaf.NotAfter.Sub(now) <= remaining {
		return "", errors.New("site certificate is not trusted, does not cover the domain, or will expire before deployment")
	}
	return saasHash(pair.Certificate[0]), nil
}

// Pin one independently approved address while using the registered host for
// SNI and verification. Callers must check every approved DNS answer. A probe
// cannot follow redirects or inherit proxy settings and cannot accept a valid
// certificate from a different effective deployment.
func saasPinnedTLSProbe(host string, ip netip.Addr, port int, certificate string, roots *x509.CertPool) (*http.Client, func(), error) {
	return saasPinnedTLSProbeAt(host, ip, port, certificate, roots, time.Time{})
}

func saasPinnedTLSProbeAt(host string, ip netip.Addr, port int, certificate string, roots *x509.CertPool, at time.Time) (*http.Client, func(), error) {
	if !logic.Domain.MatchString(host) || net.ParseIP(host) != nil || !ip.IsValid() || ip.Zone() != "" || port < 1 || port > 65535 || !saasDigest.MatchString(certificate) {
		return nil, nil, errors.New("invalid managed HTTPS probe registration")
	}
	registered := net.JoinHostPort(host, strconv.Itoa(port))
	pinned := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	transport := &http.Transport{
		DisableCompression: true, DisableKeepAlives: true, TLSHandshakeTimeout: time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != registered {
				return nil, errors.New("probe target changed")
			}
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, pinned)
		},
		TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12, Time: saasCertificateClock(at), VerifyConnection: saasVerifyPeerFingerprint(certificate)},
	}
	return &http.Client{Transport: transport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, transport.CloseIdleConnections, nil
}

func saasVerifyPeerFingerprint(certificate string) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 || saasHash(cs.PeerCertificates[0].Raw) != certificate {
			return errors.New("live certificate differs from registered file")
		}
		return nil
	}
}

// The empty baseline of a first release must be closed on HTTPS as well as
// HTTP. Verify every registered address with the same certificate pin used
// for live releases; a stale HTTPS worker serving content is not a rollback.
func saasProbeManagedDisabledHTTPS(ctx context.Context, host string, addresses []netip.Addr, certificate string) error {
	for _, ip := range addresses {
		client, closeProbe, err := saasPinnedTLSProbe(host, ip, 443, certificate, nil)
		if err != nil {
			return err
		}
		if err := func() error {
			defer closeProbe()
			for {
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/", nil)
				if err != nil {
					return err
				}
				if resp, err := client.Do(req); err == nil {
					resp.Body.Close()
					if resp.StatusCode == http.StatusForbidden {
						return nil
					}
				}
				select {
				case <-ctx.Done():
					return errors.New("prepared site HTTPS ingress is not closed")
				case <-time.After(80 * time.Millisecond):
				}
			}
		}(); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// A live ingress proof checks the same immutable page data through each of
// the addresses advertised to visitors. The caller must separately have
// verified DNS ownership, the local runtime identity and the release policy.
func saasProbeManagedHTTPS(ctx context.Context, site, host string, port int, addresses []netip.Addr, certificate string, roots *x509.CertPool, release saasActivated, layout saasLayout) error {
	return saasProbeManagedHTTPSAt(ctx, site, host, port, addresses, certificate, roots, release, layout, time.Time{})
}

func saasProbeManagedHTTPSAt(ctx context.Context, site, host string, port int, addresses []netip.Addr, certificate string, roots *x509.CertPool, release saasActivated, layout saasLayout, at time.Time) error {
	if !saasID.MatchString(site) || len(addresses) == 0 || len(addresses) > 16 || !saasID.MatchString(release.Revision) || !saasDigest.MatchString(release.Manifest) || !validateSaaSLayout(layout) {
		return errors.New("invalid managed ingress proof")
	}
	_, authority := saasIngressAuthority(host, port, 443)
	if layout.livePages() {
		// Live HTML requires SaaS to acknowledge the activated release. The
		// private service already proved its identity and child health.
		layout.Files = slices.DeleteFunc(slices.Clone(layout.Files), func(f saasintegration.StaticFile) bool {
			return f.Device != "" || strings.HasPrefix(f.URL, "/uploads/")
		})
		if !slices.ContainsFunc(layout.Files, func(f saasintegration.StaticFile) bool { return f.URL == "/favicon.ico" }) {
			return errors.New("managed site icon unavailable for HTTPS proof")
		}
	}
	targetCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan error, len(addresses))
	for _, address := range addresses {
		go func(ip netip.Addr) {
			client, closeTransport, err := saasPinnedTLSProbeAt(host, ip, port, certificate, roots, at)
			if err == nil {
				defer closeTransport()
				err = saasProbeStatic(targetCtx, client, "https://"+authority, authority, site, release, layout)
			}
			results <- err
		}(address)
	}
	var failure error
	for range addresses {
		if err := <-results; err != nil && failure == nil {
			failure = err
			cancel()
		}
	}
	return failure
}
