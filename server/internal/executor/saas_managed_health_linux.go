//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"opsview/internal/dao"
	"opsview/internal/model"
	"opsview/internal/saasruntime"
)

// saasManagedHealth runs under the caller's site lock. Unlike the generic
// Nginx marker probe, this reads the installed site and checks its runtime.
// It probes loopback only, so it cannot certify public DNS/activation.
func (e *Engine) saasManagedHealth(ctx context.Context, actual, ref model.Resource, raw []byte) (model.Config, error) {
	out := model.Config{"local_ingress": "reconcile"}
	current := actual.Config.String("saasManagedRevision")
	if !saasID.MatchString(current) || current != ref.Config.String("saasManagedRevision") {
		return out, nil
	}
	directory, err := safePath(e.Root, filepath.Join("saas-managed", actual.ID))
	if err != nil {
		return out, nil
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return out, nil
	}
	defer root.Close()
	var active saasManagedActive
	if err := saasLoad(root, "active.json", &active); err != nil || active.Version.Revision != current || !saasDigest.MatchString(active.Version.Manifest) ||
		active.Owner.Resource != actual.ID || !saasID.MatchString(active.Owner.Site) || active.ConfigHash != actual.Config.String("configHash") {
		return out, nil
	}
	layout, err := saasLoadLayout(root, active.Version.Manifest)
	if err != nil || layout.Runtime == nil {
		return out, nil
	}
	domain := actual.Config.String("domains")
	// Leave room within the machine API's five-second deadline to return
	// the report after checking the stored release and both authorities.
	bound, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	registry, err := saasActivationSecondaryRegistry(root, active.Owner, domain)
	if err != nil {
		return out, nil
	}
	canonical, aliases, err := saasSplitIngress(raw)
	if err != nil || saasHash(canonical) != active.ConfigHash {
		return model.Config{"local_ingress": "drift"}, nil
	}
	addresses := []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	renderAddresses := addresses
	if bytes.Contains(canonical, []byte("listen [::]:443 ssl;\n")) {
		renderAddresses = append(slices.Clone(addresses), netip.IPv6Loopback())
	}
	secondary, err := e.saasSecondaryForRelease(bound, root, registry, active.Version, renderAddresses)
	if bound.Err() != nil {
		return model.Config{"installed_revision": current, "local_ingress": "unavailable"}, nil
	}
	info, statErr := root.Lstat("policy.json")
	if err != nil || statErr != nil || !bytes.Equal(aliases, secondary.Conf) ||
		saasCheckSecondaryGrant(root, secondary.Grant, int(info.Sys().(*syscall.Stat_t).Gid)) != nil {
		return model.Config{"local_ingress": "drift"}, nil
	}
	out["installed_revision"] = current
	out["local_ingress"] = "unavailable"
	diagnostic, err := e.saasManagedDiagnostic(bound, actual.ID, domain, active, layout)
	if err != nil {
		return out, nil
	}
	if diagnostic.PolicyVersion != uint64(dao.SitePolicyVersion(ref)) ||
		(ref.Config.String("saasPolicyDigest") != "" && diagnostic.PolicyDigest != ref.Config.String("saasPolicyDigest")) {
		out["local_ingress"] = "reconcile"
		return out, nil
	}
	if diagnostic.PendingMessages != nil {
		out["pending_messages"] = *diagnostic.PendingMessages
	}
	// Choose the verification clock before probing. A normal HTTPS probe
	// retries until its context expires when the installed leaf is expired.
	proof, historical, provider := saasManagedHealthCertificate(e.Root, domain, active.Certificate, actual, ref)
	aliasesVerified := make(chan error, 1)
	go func() {
		aliasesVerified <- e.saasProbeSecondaryPolicy(bound, root, registry, active.Version, addresses, diagnostic.Policy)
	}()
	var observed string
	switch diagnostic.Policy {
	case "disabled", "expired", "maintenance":
		target := saasManagedTarget{Domain: domain, Certificate: active.Certificate, Addresses: addresses, HistoricalTLS: historical}
		err = saasProbeRestrictedPolicy(bound, target, active.Version, diagnostic.Policy)
		observed = diagnostic.Policy
	case "enabled":
		err = saasProbeManagedHTTPSAt(bound, active.Owner.Site, domain, 443, addresses, active.Certificate, nil, active.Version, layout, historical)
		observed = "observed"
	default:
		err = errSaaSConflict
	}
	if err != nil {
		cancel()
	}
	if aliasErr := <-aliasesVerified; err != nil || aliasErr != nil {
		return out, nil
	}
	if historical.IsZero() {
		out["local_ingress"] = observed
	} else {
		// Historical authentication is recovery evidence only.
		out["certificate_expired"] = true
	}
	if proof.Fingerprint != "" {
		out["certificate_sha256"] = proof.Fingerprint
		out["certificate_not_before"] = proof.NotBefore
		out["certificate_not_after"] = proof.NotAfter
		out["certificate_provider"] = provider
	}
	return out, nil
}

func saasManagedHealthCertificate(root, domain, expected string, actual, ref model.Resource) (saasCertificateIssued, time.Time, string) {
	provider := actual.Config.String("certificateProvider")
	if !slices.Contains([]string{"acme", "uploaded"}, provider) {
		return saasCertificateIssued{}, time.Time{}, ""
	}
	if actual.Config.String("saasDomainCertificateRequest") != ref.Config.String("saasDomainCertificateRequest") {
		return saasCertificateIssued{}, time.Time{}, ""
	}
	certDir, err := saasManagedCertificateDirectory(root, actual)
	if err != nil {
		return saasCertificateIssued{}, time.Time{}, ""
	}
	certRoot, err := os.OpenRoot(certDir)
	if err != nil {
		return saasCertificateIssued{}, time.Time{}, ""
	}
	defer certRoot.Close()
	proof, historical, err := saasReadPreviousCertificateProof(certRoot, domain, expected)
	if err != nil || !saasCertificateMetadataMatches(actual, ref, proof) {
		return saasCertificateIssued{}, time.Time{}, ""
	}
	return proof, historical, provider
}

func saasCertificateMetadataMatches(local, registered model.Resource, proof saasCertificateIssued) bool {
	for _, r := range []model.Resource{local, registered} {
		expiry, err := time.Parse(time.RFC3339, r.Config.String("certificateExpires"))
		if err != nil || expiry.UTC().Format(time.RFC3339) != proof.NotAfter {
			return false
		}
		if start := r.Config.String("certificateNotBefore"); start != "" {
			parsed, err := time.Parse(time.RFC3339, start)
			if err != nil || parsed.UTC().Format(time.RFC3339) != proof.NotBefore {
				return false
			}
		}
	}
	return registered.Config.String("certificateProvider") == local.Config.String("certificateProvider")
}

func (e *Engine) saasManagedDiagnostic(ctx context.Context, resource, domain string, active saasManagedActive, layout saasLayout) (saasruntime.LocalDiagnostic, error) {
	var diagnostic saasruntime.LocalDiagnostic
	socket := filepath.Join(saasManagedSocketDir(e.Root, resource, active.Version.Manifest), "site.sock")
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", socket)
	}}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/__opsview/diagnostics", nil)
	if err != nil {
		return diagnostic, errors.New("installed site diagnostic unavailable")
	}
	req.Host = domain
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return diagnostic, errors.New("installed site diagnostic unavailable")
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&diagnostic)
	resp.Body.Close()
	if diagnostic.PolicyVersion < 1 || !saasDigest.MatchString(diagnostic.PolicyDigest) || resp.StatusCode != http.StatusOK || err != nil || diagnostic.Site != active.Owner.Site || diagnostic.Release != layout.Release ||
		diagnostic.Manifest != active.Version.Manifest || diagnostic.PendingMessages != nil && *diagnostic.PendingMessages < 0 {
		return diagnostic, errors.New("installed site diagnostic unavailable")
	}

	return diagnostic, nil
}
