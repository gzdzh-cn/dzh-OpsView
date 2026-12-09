//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"opsview/internal/catalog"
	"opsview/internal/model"
	"opsview/internal/security"
)

// Run only in a disposable systemd environment with free ports 80 and 443.
// With Pebble enabled, map both fixture domains below to loopback.
func TestLibraryCertificateAcrossWebServers(t *testing.T) {
	nginx, caddy := os.Getenv("OPSVIEW_TEST_SYSTEM_NGINX"), os.Getenv("OPSVIEW_TEST_SYSTEM_CADDY")
	if nginx == "" || caddy == "" {
		t.Skip("set both systemd fixture binary paths")
	}
	base, err := os.MkdirTemp("/var/lib", "opsview-web-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	e := &Engine{Root: base, PanelCertificatePath: filepath.Join(base, "no-panel.pem"), allowUnverifiedNative: true}
	if err := e.Initialize(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	log := func(line string) { t.Log(line) }
	const domain, secondDomain = "portable-cert.example.test", "second-portable-cert.example.test"
	chain, key, _, _, _ := saasTLSFixture(t, t.TempDir(), domain)
	certPEM, err := os.ReadFile(chain)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := parseLibraryCertificate(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(leaf.Raw)
	fingerprint := hex.EncodeToString(digest[:])
	var certificateID string
	var caBundle []byte
	useACME := os.Getenv("OPSVIEW_TEST_LIBRARY_PEBBLE") == "1"
	shortRenewal := os.Getenv("OPSVIEW_TEST_CADDY_AUTO_RENEWAL") == "1"
	if useACME {
		caCert, caKey, ca, roots, _ := saasTLSFixture(t, t.TempDir(), "localhost")
		lifetime := 0
		if shortRenewal {
			lifetime = 45
			// Pebble otherwise randomly chooses a profile for panel orders.
			e.testACMEProfile = "default"
		}
		directory, bundle, stop := startTestACMEWithRenewalProfile(t, ctx, t.TempDir(), caCert, caKey, ca, roots, lifetime)
		defer stop()
		if directory == "" {
			t.Fatal("Pebble fixture is missing")
		}
		data, err := os.ReadFile(bundle)
		if err != nil {
			t.Fatal(err)
		}
		caBundle = data
		trusted := x509.NewCertPool()
		if !trusted.AppendCertsFromPEM(data) {
			t.Fatal("Pebble trust bundle is invalid")
		}
		old := http.DefaultTransport
		http.DefaultTransport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: trusted, MinVersion: tls.VersionTLS12}}
		defer func() { http.DefaultTransport = old }()
		e.testACMEDirectory = directory
	}
	for index, engine := range []string{"nginx", "caddy", "nginx"} {
		instance := model.Resource{ID: security.ID(), Kind: "instance", Name: engine, Status: "ready",
			Config: model.Config{"software": engine, "port": 80, "mode": "native", "catalogId": engine + "-fixture"}}
		t.Cleanup(func() {
			recovery, stop := context.WithTimeout(context.Background(), 10*time.Second)
			defer stop()
			_ = systemctl(recovery, log, "stop", serviceName(instance))
			_ = systemctl(recovery, log, "disable", serviceName(instance))
			_ = os.Remove(filepath.Join("/etc/systemd/system", serviceName(instance)))
			_ = run(recovery, log, "", nil, nil, "systemctl", "daemon-reload")
		})
		dir := filepath.Join(base, "instances", instance.ID)
		if err := prepareInstanceLayout(dir); err != nil {
			t.Fatal(err)
		}
		source, target := nginx, filepath.Join(dir, "runtime/sbin/nginx")
		if engine == "caddy" {
			source, target = caddy, filepath.Join(dir, "runtime/bin/caddy")
		}
		if err := os.Mkdir(filepath.Dir(target), 0755); err != nil {
			t.Fatal(err)
		}
		binary, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, binary, 0755); err != nil {
			t.Fatal(err)
		}
		if err := e.configureNative(ctx, instance, dir, log); err != nil {
			t.Fatal(err)
		}
		site := model.Resource{ID: security.ID(), Kind: "site", Name: domain,
			Config: model.Config{"domains": domain, "instanceId": instance.ID, "type": "static"}}
		if err := os.MkdirAll(filepath.Join(base, "sites", site.ID, "www"), 0755); err != nil {
			t.Fatal(err)
		}
		if _, err := e.Execute(ctx, model.Operation{Name: "site.apply", Resource: site}, log); err != nil {
			t.Fatal(err)
		}
		site, err = e.load(site.ID)
		if err != nil {
			t.Fatal(err)
		}
		params := model.Config{"certificateId": certificateID}
		if certificateID == "" {
			params = model.Config{"certificate": string(certPEM), "privateKey": string(keyPEM)}
		}
		result, err := e.Execute(ctx, model.Operation{Name: "site.certificate", Resource: site, Params: params}, log)
		if err != nil {
			t.Fatal(err)
		}
		if certificateID == "" {
			certificateID = result.String("certificateId")
		}
		if certificateID == "" || certificateID != result.String("certificateId") || result.String("certificateFingerprint") != fingerprint {
			t.Fatalf("%s did not deploy the same leaf: %v", engine, result)
		}
		if err := probeLibraryCertificate(ctx, []string{domain}, fingerprint); err != nil {
			t.Fatal(err)
		}
		if index == 0 {
			verifyLegacyCertificateInventory(t, ctx, e, site.ID, certificateID, fingerprint, log)
		}
		if engine == "caddy" {
			instance, err = e.load(instance.ID)
			if err != nil {
				t.Fatal(err)
			}
			state, err := e.saasWebServerRuntime(ctx, instance)
			if err != nil || state.String("state") != "ready" {
				t.Fatalf("Caddy runtime identity was not verified: %v %v", state, err)
			}
			e.siteMu.Lock()
			state, err = e.saasWebServerRuntime(ctx, instance)
			e.siteMu.Unlock()
			if err != nil || state.String("state") != "busy" {
				t.Fatalf("busy Caddy node did not defer its diagnostic: %v %v", state, err)
			}
			if _, err := e.Execute(ctx, model.Operation{Name: "instance.uninstall", Resource: instance}, log); err == nil || !strings.Contains(err.Error(), domain) {
				t.Fatalf("uninstall with an attached site did not report its dependency: %v", err)
			}
			verifyCaddyReplacementRecovery(t, ctx, e, instance, dir, log)
			if archive := os.Getenv("OPSVIEW_TEST_SYSTEM_CADDY_SWITCH_ARCHIVE"); archive != "" {
				target, _ := catalog.Find("caddy-2.10.2")
				digest, err := hashFile(archive)
				if err != nil {
					t.Fatal(err)
				}
				switchCaddyFromAcceptanceArchive(t, ctx, e, instance, target, archive, digest, log)
				instance, err = e.load(instance.ID)
				if err != nil || instance.Config.String("version") != target.Version || probeCaddySite(ctx, site, instance) != nil {
					t.Fatalf("site did not survive the actual Caddy version switch: %v", err)
				}
				if err := probeLibraryCertificate(ctx, []string{domain}, fingerprint); err != nil {
					t.Fatal(err)
				}
			}
			if err := probeLibraryCertificate(ctx, []string{domain}, fingerprint); err != nil {
				t.Fatal("the previous HTTPS listener did not recover with its version", err)
			}
		}
		if useACME && engine == "caddy" {
			second := model.Resource{ID: security.ID(), Kind: "site", Name: secondDomain,
				Config: model.Config{"domains": secondDomain, "instanceId": instance.ID, "type": "static"}}
			if _, err := e.Execute(ctx, model.Operation{Name: "site.apply", Resource: second}, log); err != nil {
				t.Fatal(err)
			}
			second, err = e.load(second.ID)
			if err != nil {
				t.Fatal(err)
			}
			issued, err := e.Execute(ctx, model.Operation{Name: "ssl.issue", Params: model.Config{
				"domains": domain + " " + secondDomain, "method": "http", "email": "opsview@example.test", "acceptTerms": true,
			}}, log)
			if err != nil {
				t.Fatal(err)
			}
			certificateID = issued.String("certificateId")
			var row libraryCertificate
			if err := e.readCertificateRecord("library", certificateID, &row); err != nil {
				t.Fatal(err)
			}
			fingerprint = row.Fingerprint
			site, err = e.load(site.ID)
			if err != nil {
				t.Fatal(err)
			}
			result, err := e.Execute(ctx, model.Operation{Name: "site.certificate", Resource: site, Params: model.Config{"certificateId": certificateID}}, log)
			if err != nil || result.String("certificateFingerprint") != fingerprint {
				t.Fatal("Caddy did not deploy the Pebble certificate", err)
			}
			deploySecond := model.Operation{Name: "site.certificate", Resource: second, Params: model.Config{"certificateId": certificateID}}
			if _, err := e.Execute(ctx, deploySecond, log); err != nil {
				t.Fatal("the second site did not accept the shared certificate", err)
			}
			second, err = e.load(second.ID)
			if err != nil {
				t.Fatal(err)
			}
			if err := probeLibraryCertificate(ctx, []string{domain, secondDomain}, fingerprint); err != nil {
				t.Fatal(err)
			}
			// Pebble timestamps certificates at one-second granularity.
			// Renew through the same HTTP-01 challenge after that boundary.
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(time.Second):
			}
			previous := row
			renewed, err := e.Execute(ctx, model.Operation{Name: "ssl.renew", Resource: model.Resource{ID: certificateID}, Params: model.Config{
				"email": "opsview@example.test", "acceptTerms": true,
			}}, log)
			if err != nil || renewed.String("certificateId") != certificateID {
				t.Fatal("Pebble renewal did not preserve the certificate ID", err)
			}
			if err := e.readCertificateRecord("library", certificateID, &row); err != nil || row.Fingerprint == previous.Fingerprint || !row.Expires.After(previous.Expires) {
				t.Fatal("renewal did not archive a newer certificate", err)
			}
			if err := probeLibraryCertificate(ctx, []string{domain, secondDomain}, previous.Fingerprint); err != nil {
				t.Fatal("issuing a renewed certificate changed the live leaf before deployment", err)
			}
			site, err = e.load(site.ID)
			if err != nil {
				t.Fatal(err)
			}
			fingerprint = row.Fingerprint
			result, err = e.Execute(ctx, model.Operation{Name: "site.certificate", Resource: site, Params: model.Config{"certificateId": certificateID}}, log)
			if err != nil || result.String("certificateFingerprint") != fingerprint {
				t.Fatal("renewed certificate failed live deployment", err)
			}
			deploySecond.Resource = second
			edited := second
			edited.Config = cloneConfig(second.Config)
			edited.Config["redirectHTTPS"] = true
			if _, err := e.Execute(ctx, model.Operation{Name: "site.apply", Resource: edited}, log); err != nil {
				t.Fatal("the intervening site edit failed", err)
			}
			if _, err := e.Execute(ctx, deploySecond, log); err == nil || !strings.Contains(err.Error(), "站点入口已变更") {
				t.Fatalf("the stale deployment was not rejected: %v", err)
			}
			if err := probeLibraryCertificate(ctx, []string{secondDomain}, previous.Fingerprint); err != nil {
				t.Fatal("the failed site did not retain the previous HTTPS certificate", err)
			}
			second, err = e.load(second.ID)
			if err != nil {
				t.Fatal(err)
			}
			deploySecond.Resource = second
			if _, err := e.Execute(ctx, deploySecond, log); err != nil {
				t.Fatal("retry did not install the new certificate on the second site", err)
			}
			if err := probeLibraryCertificate(ctx, []string{domain, secondDomain}, fingerprint); err != nil {
				t.Fatal(err)
			}
			if _, err := e.Execute(ctx, model.Operation{Name: "site.delete", Resource: second, Params: model.Config{"deleteLogs": true}}, log); err != nil {
				t.Fatal(err)
			}
			t.Log("both sites used the same Pebble certificate, and a failed renewal deployment retained its live leaf until retry")
			site, err = e.load(site.ID)
			if err != nil {
				t.Fatal(err)
			}
			otherChain, otherKey, _, _, _ := saasTLSFixture(t, t.TempDir(), "unrelated.example.test")
			otherPEM, err := os.ReadFile(otherChain)
			if err != nil {
				t.Fatal(err)
			}
			otherKeyPEM, err := os.ReadFile(otherKey)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.Execute(ctx, model.Operation{Name: "site.certificate", Resource: site, Params: model.Config{
				"certificate": string(otherPEM), "privateKey": string(otherKeyPEM),
			}}, log); err == nil || !strings.Contains(err.Error(), "证书未覆盖站点域名") {
				t.Fatalf("mismatched certificate was not rejected: %v", err)
			}
			if err := probeLibraryCertificate(ctx, []string{domain}, fingerprint); err != nil {
				t.Fatal("certificate rejection did not preserve the live TLS leaf", err)
			}

			// Use the same runtime with the isolated CA. No Caddy site may
			// access the production CA during the fixture run.
			caPath := filepath.Join(dir, "conf", "pebble-ca.pem")
			if err := os.WriteFile(caPath, caBundle, 0644); err != nil {
				t.Fatal(err)
			}
			configPath := filepath.Join(dir, "conf", "Caddyfile")
			initial, err := os.ReadFile(configPath)
			if err != nil {
				t.Fatal(err)
			}
			options := " acme_ca " + e.testACMEDirectory + "\n acme_ca_root " + caPath + "\n"
			if shortRenewal {
				options += " renew_interval 1s\n cert_issuer acme {\n  dir " + e.testACMEDirectory + "\n  trusted_roots " + caPath + "\n  profile opsview-renewal\n }\n"
			}
			config := strings.Replace(string(initial), "{\n", "{\n"+options, 1)
			if err := security.WriteAtomic(configPath, []byte(config), 0644); err != nil {
				t.Fatal(err)
			}
			if shortRenewal {
				// CertMagic starts its renewal ticker when the process creates
				// the shared cache. Start it with the fixture interval.
				if err := systemctl(ctx, log, "restart", serviceName(instance)); err != nil {
					t.Fatal(err)
				}
			}
			site, err = e.load(site.ID)
			if err != nil {
				t.Fatal(err)
			}
			site.Config["tlsMode"], site.Config["email"], site.Config["acceptACMETerms"] = "caddy-auto", "opsview@example.test", true
			if _, err := e.Execute(ctx, model.Operation{Name: "site.apply", Resource: site}, log); err != nil {
				t.Fatal(err)
			}
			site, err = e.load(site.ID)
			if err != nil {
				t.Fatal(err)
			}
			certificateID = caddyCertificateID(site.ID, []string{domain})
			for {
				if _, err := e.Execute(ctx, model.Operation{Name: "ssl.scan"}, log); err != nil {
					t.Fatal(err)
				}
				if err := e.readCertificateRecord("library", certificateID, &row); err == nil {
					if row.RenewalSource != "caddy" || row.Source != "caddy" || row.Fingerprint == fingerprint || len(row.PrivateKey) == 0 {
						t.Fatalf("invalid Caddy certificate archive: %s", row.Fingerprint)
					}
					fingerprint = row.Fingerprint
					break
				} else if !os.IsNotExist(err) {
					t.Fatal(err)
				}
				select {
				case <-ctx.Done():
					t.Fatal("Caddy automatic certificate was not archived")
				case <-time.After(250 * time.Millisecond):
				}
			}
			if shortRenewal {
				if duration := row.Expires.Sub(row.NotBefore); duration > time.Minute {
					t.Fatalf("Caddy did not use the short-lived ACME profile: %s", duration)
				}
				original := row
				renewalDeadline := time.NewTimer(75 * time.Second)
				defer renewalDeadline.Stop()
				for row.Fingerprint == original.Fingerprint {
					select {
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					case <-renewalDeadline.C:
						t.Fatal("Caddy did not archive its automatically renewed certificate")
					case <-time.After(time.Second):
					}
					if _, err := e.Execute(ctx, model.Operation{Name: "ssl.scan"}, log); err != nil {
						t.Fatal(err)
					}
					if err := e.readCertificateRecord("library", certificateID, &row); err != nil {
						t.Fatal(err)
					}
				}
				if row.RenewalSource != "caddy" || !row.Expires.After(original.Expires) {
					t.Fatalf("Caddy archive did not advance: %v %v", original.Expires, row.Expires)
				}
				if err := probeLibraryCertificate(ctx, []string{domain}, row.Fingerprint); err != nil {
					t.Fatal(err)
				}
				for _, version := range []libraryCertificate{original, row} {
					data, err := os.ReadFile(e.certificatePath("versions/"+certificateID, version.Fingerprint))
					if err != nil || !strings.HasPrefix(string(data), "enc:") {
						t.Fatal("missing encrypted Caddy certificate version", version.Fingerprint, err)
					}
				}
				fingerprint = row.Fingerprint
				t.Log("Caddy renewed the live certificate and archived both versions under the same ID")
			}
		}
		if _, err := e.Execute(ctx, model.Operation{Name: "site.delete", Resource: site, Params: model.Config{"deleteLogs": true}}, log); err != nil {
			t.Fatal(err)
		}
		if engine == "caddy" {
			if _, err := os.Lstat(filepath.Join(base, "sites", site.ID, "web-logs")); !os.IsNotExist(err) {
				t.Fatalf("Caddy access log directory remains: %v", err)
			}
		}
		if _, err := e.Execute(ctx, model.Operation{Name: "instance.uninstall", Resource: instance}, log); err != nil {
			t.Fatal(err)
		}
		if useACME && engine == "caddy" {
			var row libraryCertificate
			if err := e.readCertificateRecord("library", certificateID, &row); err != nil || row.RenewalSource != "" || row.Fingerprint != fingerprint {
				t.Fatalf("Caddy archive was lost or the renewal scope was retained after uninstall: %v", err)
			}
		}
	}
}

func verifyLegacyCertificateInventory(t *testing.T, ctx context.Context, e *Engine, siteID, certificateID, fingerprint string, log func(string)) {
	t.Helper()
	site, err := e.load(siteID)
	if err != nil {
		t.Fatal(err)
	}
	// Recreate the pre-library state while the original HTTPS configuration
	// and the PEM files used by the live worker remain in service.
	delete(site.Config, "certificateId")
	delete(site.Config, "certificateFingerprint")
	if err := e.save(site); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(e.Root, "certificates")); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := e.Execute(ctx, model.Operation{Name: "ssl.scan"}, log); err != nil {
			t.Fatal(err)
		}
		current, err := e.load(siteID)
		if err != nil || current.Config.String("certificateId") != certificateID ||
			current.Config.String("certificateFingerprint") != fingerprint || current.Config.String("configHash") != site.Config.String("configHash") {
			t.Fatalf("the upgrade scan did not preserve the existing site binding: %v", err)
		}
		if err := probeLibraryCertificate(ctx, strings.Fields(site.Config.String("domains")), fingerprint); err != nil {
			t.Fatal("the legacy certificate stopped serving HTTPS during inventory", err)
		}
	}
	ids, err := e.certificateIDs("library")
	if err != nil || len(ids) != 1 || ids[0] != certificateID {
		t.Fatalf("repeated scans should keep one portable certificate: %v, %v", ids, err)
	}
	t.Log("legacy Nginx HTTPS kept serving its original leaf through two inventory scans")
}
