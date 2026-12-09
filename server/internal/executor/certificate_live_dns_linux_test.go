//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"opsview/internal/model"
	"opsview/internal/security"
)

// Run one provider at a time in a disposable node with outbound DNS and HTTPS.
// Mount Pebble at /fixture/pebble and supply a private JSON profile containing
// provider, zones (one delegated test zone), accessKey and secretKey.
// Set OPSVIEW_TEST_LIVE_DNS_AUTHORITY to a public authoritative DNS endpoint
// for the test zone when the test network's recursive resolver caches old TXT
// answers between issuance and renewal.
func TestLiveCloudDNSCertificateWithPebble(t *testing.T) {
	path := os.Getenv("OPSVIEW_TEST_LIVE_DNS_PROFILE")
	if path == "" {
		t.Skip("set OPSVIEW_TEST_LIVE_DNS_PROFILE to a private profile for an authorized test zone")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("cannot read the cloud DNS fixture profile")
	}
	var profile certificateDNSProfile
	if json.Unmarshal(data, &profile) != nil || len(profile.Zones) != 1 ||
		profile.AccessKey == "" || profile.SecretKey == "" ||
		(profile.Provider != "alidns" && profile.Provider != "tencentcloud") {
		t.Fatal("expected one authorized test zone and credentials for alidns or tencentcloud")
	}
	zones, err := certificateDomains(profile.Zones[0], false, false)
	if err != nil || len(zones) != 1 {
		t.Fatal("expected one valid test zone")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	root := t.TempDir()
	var pebbleArgs []string
	if authority := os.Getenv("OPSVIEW_TEST_LIVE_DNS_AUTHORITY"); authority != "" {
		endpoint, err := netip.ParseAddrPort(authority)
		if err != nil || endpoint.Port() != 53 || !endpoint.Addr().IsGlobalUnicast() || endpoint.Addr().IsPrivate() {
			t.Fatal("the test zone's authority must be a public DNS endpoint on port 53")
		}
		pebbleArgs = append(pebbleArgs, "-dnsserver", endpoint.String())
	}
	e := &Engine{Root: root, PanelCertificatePath: filepath.Join(root, "panel.pem"),
		testACMEDirectory: startCertificateTestACME(t, ctx, pebbleArgs...)}
	if err := e.Initialize(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		e.recoverCertificateDNSCleanup(cleanup)
	})
	log := func(line string) { t.Log(line) }
	result, err := e.Execute(ctx, model.Operation{Name: "ssl.dns-create", Params: model.Config{
		"provider": profile.Provider, "name": "Isolated cloud DNS acceptance", "zones": zones[0],
		"accessKey": profile.AccessKey, "secretKey": profile.SecretKey,
	}}, log)
	if err != nil || result.String("id") == "" {
		t.Fatal("could not store the temporary cloud DNS profile")
	}
	host := "opsview-acme-" + security.ID()[:12] + "." + zones[0]
	operation := model.Operation{Name: "ssl.issue", Params: model.Config{
		"domains": host + " *." + host, "method": "dns-auto", "profileId": result.String("id"),
		"email": "opsview@example.test", "acceptTerms": true,
	}}
	issued, err := e.Execute(ctx, operation, log)
	if err != nil || issued.String("certificateId") == "" {
		t.Fatal("cloud TXT validation and Pebble issuance did not complete", err)
	}
	id := issued.String("certificateId")
	var initial libraryCertificate
	if err := e.readCertificateRecord("library", id, &initial); err != nil ||
		!sameCertificateDomains(initial.Domains, []string{host, "*." + host}) {
		t.Fatal("issued certificate lacks the expected DNS names", err)
	}
	time.Sleep(time.Second) // Pebble records expiry at second precision.
	operation.Name, operation.Resource.ID = "ssl.renew", id
	renewed, err := e.Execute(ctx, operation, log)
	if err != nil || renewed.String("certificateId") != id {
		t.Fatal("cloud TXT validation and Pebble renewal did not complete", err)
	}
	var next libraryCertificate
	if err := e.readCertificateRecord("library", id, &next); err != nil ||
		next.Fingerprint == initial.Fingerprint || !next.Expires.After(initial.Expires) {
		t.Fatal("renewal did not install a new certificate version", err)
	}
	if ids, err := e.certificateIDs(certificateDNSCleanupDir); err != nil || len(ids) > 0 {
		t.Fatal("cloud provider did not confirm deletion of the test's TXT records", err)
	}
}
