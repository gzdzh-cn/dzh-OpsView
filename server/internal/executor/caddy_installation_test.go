package executor

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"opsview/internal/catalog"
	"opsview/internal/model"
	"opsview/internal/security"
)

func TestCaddyBuildInputReusesOnlyMatchingArchive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "source.tar.gz")
	if err := os.WriteFile(path, []byte("pinned archive"), 0600); err != nil {
		t.Fatal(err)
	}
	digest, err := hashFile(path)
	if err != nil {
		t.Fatal(err)
	}
	const offlineSource = "file:///offline-fixture"
	log := func(string) {}
	if err := downloadCaddyBuildInput(context.Background(), offlineSource, digest, path, log); err != nil {
		t.Fatal("a matching local archive should work offline", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := downloadCaddyBuildInput(ctx, offlineSource, digest, path, log); !errors.Is(err, context.Canceled) {
		t.Fatalf("cached archive ignored cancellation: %v", err)
	}
	if err := os.WriteFile(path, []byte("changed archive"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := downloadCaddyBuildInput(context.Background(), offlineSource, digest, path, log); err == nil {
		t.Fatal("local archive with a mismatched checksum was trusted")
	}
}

func verifyCaddyInstallation(t *testing.T, ctx context.Context, e *Engine, instance model.Resource, base string, entry catalog.Entry, log func(string), switchVersion func(model.Resource) model.Resource) {
	t.Helper()
	version, err := output(ctx, filepath.Join(base, "runtime/bin/caddy"), "version")
	if err != nil || !strings.Contains(version, "v"+entry.Version+"-opsview."+entry.RecipeRevision) {
		t.Fatalf("Caddy recipe identity %q: %v", version, err)
	}
	verifyCaddyTrafficLimits(t, filepath.Join(base, "runtime/bin/caddy"))
	verifySaaSManagedCaddyIngress(t, filepath.Join(base, "runtime/bin/caddy"))
	socket := filepath.Join(base, "data/admin/caddy.sock")
	if stat, err := os.Lstat(socket); err != nil || stat.Mode()&os.ModeSocket == 0 {
		t.Fatalf("protected Caddy admin socket not available: %v", err)
	}
	site := model.Resource{
		ID: security.ID(), Kind: "site", Name: "caddy-acceptance.example.test",
		Config: model.Config{"type": "static", "domains": "caddy-acceptance.example.test", "instanceId": instance.ID},
	}
	if err := os.MkdirAll(filepath.Join(e.Root, "sites", site.ID, "www"), 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := e.site(ctx, model.Operation{Name: "site.apply", Resource: site}, log); err != nil {
		t.Fatal(err)
	}
	site, err = e.load(site.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := probeCaddySite(ctx, site, instance); err != nil {
		t.Fatal(err)
	}
	certPath, keyPath, _, _, _ := saasTLSFixture(t, t.TempDir(), site.Name)
	cert, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	result, err := e.site(ctx, model.Operation{Name: "site.certificate", Resource: site, Params: model.Config{
		"certificate": string(cert), "privateKey": string(key),
	}}, log)
	if err != nil {
		t.Fatal(err)
	}
	if result.String("certificateId") == "" || result.String("certificateFingerprint") == "" {
		t.Fatal("verified certificate is missing from the library")
	}
	verifyWebEngineExclusion(t, ctx, e, instance, log)
	verifyCaddyReplacementRecovery(t, ctx, e, instance, base, log)
	instance = switchVersion(site)
	configPath := filepath.Join(base, "conf/sites", site.ID+".conf")
	old, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.applyCaddy(ctx, instance, configPath, []byte("invalid Caddy configuration {\n"), old, log, func() error {
		return errors.New("invalid configuration reached the live probe")
	}); err == nil {
		t.Fatal("Caddy accepted an invalid configuration")
	}
	site, err = e.load(site.ID)
	if err != nil || probeCaddySite(ctx, site, instance) != nil {
		t.Fatal("previous HTTPS configuration was not preserved", err)
	}
	// Leave the instance empty so the normal uninstall path is testable.
	if err := os.Remove(configPath); err != nil {
		t.Fatal(err)
	}
	if err := e.webConfig(ctx, instance, log, true); err != nil {
		t.Fatal(err)
	}
	if err := e.forget(site.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.instance(ctx, model.Operation{Name: "instance.uninstall", Resource: instance}, log); err != nil {
		t.Fatal(err)
	}
	if state, err := output(ctx, "systemctl", "is-active", serviceName(instance)); err == nil || strings.TrimSpace(state) == "active" {
		t.Fatalf("Caddy service still active after uninstall: %q", state)
	}
}

// The request deliberately uses different ports, so an occupied socket or an
// identical-version check cannot satisfy the shared-engine assertion.
func verifyWebEngineExclusion(t *testing.T, ctx context.Context, e *Engine, installed model.Resource, log func(string)) {
	t.Helper()
	var nginx catalog.Entry
	for _, entry := range catalog.Entries() {
		if entry.Software == "nginx" && entry.DisabledReason == "" && entry.Source != "" {
			nginx = entry
			break
		}
	}
	if nginx.ID == "" {
		t.Fatal("no Nginx source recipe for conflict test")
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, port := range []int{18081, 18082} {
		go func() {
			candidate := model.Resource{ID: security.ID(), Kind: "instance", Name: nginx.ID, Status: "pending", Config: model.Config{
				"software": nginx.Software, "catalogId": nginx.ID, "version": nginx.Version, "mode": "native", "installMethod": "source", "port": port,
			}}
			<-start
			_, err := e.Execute(ctx, model.Operation{Name: "instance.install", Resource: candidate}, log)
			results <- err
		}()
	}
	close(start)
	for range 2 {
		var conflict *model.WebServerOccupied
		if err := <-results; !errors.As(err, &conflict) || conflict.ResourceID != installed.ID || conflict.Software != "caddy" {
			t.Fatalf("concurrent Nginx install was not rejected by the Caddy reservation: %v", err)
		}
	}
}

// Reproduce an interruption after a candidate replaces the old executable but
// before its runtime health is confirmed. Exercise normal executor recovery.
func verifyCaddyReplacementRecovery(t *testing.T, ctx context.Context, e *Engine, instance model.Resource, base string, log func(string)) {
	t.Helper()
	oldBinary := filepath.Join(base, "runtime/bin/caddy")
	before, err := hashFile(oldBinary)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(e.nginxRecovery(instance.ID), 0700); err != nil {
		t.Fatal(err)
	}
	instance.Status = "running"
	if err := e.saveNginxReplacement(instance.ID, nginxReplacement{Original: instance, Phase: "swapping"}); err != nil {
		t.Fatal(err)
	}
	if err := systemctl(ctx, log, "stop", serviceName(instance)); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(base, "runtime"), filepath.Join(e.nginxRecovery(instance.ID), "runtime")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(oldBinary), 0755); err != nil {
		t.Fatal(err)
	}
	if err := security.WriteAtomic(oldBinary, []byte("#!/bin/sh\nexit 1\n"), 0755); err != nil {
		t.Fatal(err)
	}
	recovery, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := e.recoverNginxReplacements(recovery); err != nil {
		t.Fatal(err)
	}
	if after, err := hashFile(oldBinary); err != nil || after != before {
		t.Fatalf("rollback did not restore the verified binary: %v", err)
	}
	if current, err := e.load(instance.ID); err != nil || current.Config.String("version") != instance.Config.String("version") {
		t.Fatalf("rollback did not restore the same instance and version: %v", err)
	}
}

// Build a second fixed release in the source job, then use its archived binary
// for the switch in the clean binary job.
func verifyCaddyVersionSwitch(t *testing.T, ctx context.Context, e *Engine, inst, site model.Resource, mode, outputDir string, report model.Config, log func(string)) model.Resource {
	t.Helper()
	targetID := "caddy-2.11.9"
	if inst.Config.String("catalogId") == targetID {
		targetID = "caddy-2.10.2"
	}
	target, ok := catalog.Find(targetID)
	if !ok {
		t.Fatal("missing Caddy version switch target")
	}
	switchDir := filepath.Join(outputDir, "caddy-switch")
	archive := filepath.Join(switchDir, target.ID+".tar.gz")
	if mode == "build" {
		if err := os.MkdirAll(switchDir, 0755); err != nil {
			t.Fatal(err)
		}
		method := model.Config{"catalogId": target.ID, "installMethod": "source", "maintenanceConfirmed": true}
		if _, err := e.softwareOperation(ctx, model.Operation{Name: "instance.switch-version", Resource: inst, Params: method}, log); err != nil {
			t.Fatal(err)
		}
		base := filepath.Join(e.Root, "instances", inst.ID)
		if err := run(ctx, log, "", nil, nil, "tar", "-czf", archive, "-C", filepath.Join(base, "runtime"), "."); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(archive, 0644); err != nil {
			t.Fatal(err)
		}
		digest, err := hashFile(archive)
		if err != nil {
			t.Fatal(err)
		}
		report["switchPackageSHA256"] = digest
	} else {
		// Use a disposable catalog entry because the embedded entry has no
		// promoted binary yet. The archive still passes normal SHA-256 checks.
		switchCaddyFromAcceptanceArchive(t, ctx, e, inst, target, archive, report.String("switchPackageSHA256"), log)
	}
	current, err := e.load(inst.ID)
	if err != nil || current.ID != inst.ID || current.Config.String("version") != target.Version {
		t.Fatalf("version switch changed instance identity or kept the previous version: %v", err)
	}
	stored, err := e.load(site.ID)
	if err != nil || stored.Config.String("instanceId") != current.ID || stored.Config.String("certificateFingerprint") == "" {
		t.Fatalf("version switch lost site or certificate association: %v", err)
	}
	if err := probeCaddySite(ctx, stored, current); err != nil {
		t.Fatal(err)
	}
	if err := probeLibraryCertificate(ctx, strings.Fields(stored.Config.String("domains")), stored.Config.String("certificateFingerprint")); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(e.Root, "instances", inst.ID, "runtime/bin/caddy")
	if actual, err := output(ctx, binary, "version"); err != nil || !strings.Contains(actual, "v"+target.Version+"-opsview."+target.RecipeRevision) {
		t.Fatalf("live runtime package has the wrong release: %q %v", actual, err)
	}
	return current
}

func switchCaddyFromAcceptanceArchive(t *testing.T, ctx context.Context, e *Engine, inst model.Resource, target catalog.Entry, archive, expectedDigest string, log func(string)) {
	t.Helper()
	digest, err := hashFile(archive)
	if err != nil || digest != expectedDigest {
		t.Fatalf("version switch artifact digest mismatch: %v", err)
	}
	server := httptest.NewTLSServer(http.FileServer(http.Dir(filepath.Dir(archive))))
	defer server.Close()
	oldTransport := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	defer func() { http.DefaultTransport = oldTransport }()
	target.ID += "-acceptance"
	target.Binaries = []catalog.BinaryArtifact{{
		System: hostSystem(), Source: server.URL + "/" + filepath.Base(archive), SHA256: digest,
		BuildPrefix: "/var/lib/opsview/fast-acceptance/runtime",
	}}
	if err := catalog.Validate(target); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(target)
	if err != nil {
		t.Fatal(err)
	}
	if err := security.WriteAtomic(filepath.Join(e.Root, "catalog", target.ID+".json"), payload, 0600); err != nil {
		t.Fatal(err)
	}
	params := model.Config{"catalogId": target.ID, "installMethod": "binary", "maintenanceConfirmed": true}
	if _, err := e.softwareOperation(ctx, model.Operation{Name: "instance.switch-version", Resource: inst, Params: params}, log); err != nil {
		t.Fatal(err)
	}
}
