package executor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"opsview/internal/model"
	"opsview/internal/security"
)

func TestCertificateLibraryArchivesAndProtectsPrivateMaterial(t *testing.T) {
	base := t.TempDir()
	executorKey, err := security.OpenVault(filepath.Join(base, "executor.key"))
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{Root: base, Vault: executorKey, PanelCertificatePath: filepath.Join(base, "no-panel.pem")}
	ctx := context.Background()
	log := func(string) {}
	site := model.Resource{
		ID: security.ID(), Name: "archive.example.test", Kind: "site",
		Config: model.Config{"tls": true, "certificateProvider": "acme", "configHash": "fixture"},
	}
	if err := os.MkdirAll(filepath.Join(base, "state"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := e.save(site); err != nil {
		t.Fatal(err)
	}
	certDir := filepath.Join(base, "sites", site.ID, "cert")
	if err := os.MkdirAll(certDir, 0700); err != nil {
		t.Fatal(err)
	}
	certPath, keyPath, _, _, _ := saasTLSFixture(t, t.TempDir(), site.Name)
	for name, path := range map[string]string{"fullchain.pem": certPath, "key.pem": keyPath} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(certDir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	broken := model.Resource{ID: "00000000000000000000000000000001", Name: "broken.example.test", Kind: "site", Config: model.Config{"tls": true}}
	if err := e.save(broken); err != nil {
		t.Fatal(err)
	}
	brokenCert := filepath.Join(base, "sites", broken.ID, "cert")
	if err := os.MkdirAll(brokenCert, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"fullchain.pem", "key.pem"} {
		if err := os.WriteFile(filepath.Join(brokenCert, name), []byte("invalid PEM"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	legacyMetadata := filepath.Join(base, "panel-acme", "renewal.enc")
	if err := os.MkdirAll(filepath.Dir(legacyMetadata), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyMetadata, []byte("enc:invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := e.Execute(ctx, model.Operation{Name: "ssl.scan"}, log)
	if err != nil {
		t.Fatal(err)
	}
	bindings, _ := result["bindings"].([]model.Config)
	if len(bindings) != 1 || bindings[0].String("siteId") != site.ID {
		t.Fatal(result)
	}
	warnings, _ := result["inventoryWarnings"].([]string)
	if len(warnings) != 2 || !strings.Contains(warnings[0], broken.Name) || result.Bool("panelCertificateEmailKnown") {
		t.Fatalf("incomplete legacy records were not identified: %v", result)
	}
	id := bindings[0].String("certificateId")
	row, err := e.Execute(ctx, model.Operation{Name: "ssl.list"}, log)
	if err != nil {
		t.Fatal(err)
	}
	public, err := json.Marshal(row)
	if err != nil || strings.Contains(string(public), "privateKey") || !strings.Contains(string(public), site.Name) {
		t.Fatalf("unexpected certificate metadata: %s, %v", public, err)
	}
	ciphertext, err := os.ReadFile(e.certificatePath("library", id))
	if err != nil || !strings.HasPrefix(string(ciphertext), "enc:") {
		t.Fatal("certificate record is not encrypted", err)
	}
	remove := model.Operation{Name: "ssl.delete", Resource: model.Resource{ID: id, Kind: "certificate"}}
	if _, err := e.Execute(ctx, remove, log); err == nil {
		t.Fatal("deleting an in-use certificate succeeded")
	}
	if err := e.forget(site.ID); err != nil {
		t.Fatal(err)
	}
	var archived libraryCertificate
	if err := e.readCertificateRecord("library", id, &archived); err != nil || len(archived.PrivateKey) == 0 {
		t.Fatal("deleting site removed portable archive", err)
	}
	if _, err := e.Execute(ctx, remove, log); err != nil {
		t.Fatal(err)
	}
}

func TestCertificateDNSCleanupSurvivesInterruptedOrder(t *testing.T) {
	base := t.TempDir()
	key, err := security.OpenVault(filepath.Join(base, "executor.key"))
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{Root: base, Vault: key}
	ctx := context.Background()
	profile := security.ID()
	want := certificateDNSTXT{ProfileID: profile, RecordID: "1357908642", Zone: "example.test"}
	p := &managedCertificateDNS{
		ctx: ctx, engine: e, profileID: profile, zones: []string{want.Zone},
		create: func(_ context.Context, zone, name, value string) (string, error) {
			if zone != want.Zone || name != "_acme-challenge" || value == "" {
				t.Fatalf("unexpected DNS verification target %s %s", name, zone)
			}
			return want.RecordID, nil
		},
		records: map[string]string{},
	}
	if err := p.Present(want.Zone, "token", "key-auth"); err != nil {
		t.Fatal(err)
	}
	// A new executor must be able to recover the exact provider record without
	// knowing the original token or keeping the original order in memory.
	afterRestart := &Engine{Root: base, Vault: key}
	ids, err := afterRestart.certificateIDs(certificateDNSCleanupDir)
	if err != nil || len(ids) != 1 {
		t.Fatalf("expected one recoverable DNS record: %v %v", ids, err)
	}
	path := afterRestart.certificatePath(certificateDNSCleanupDir, ids[0])
	data, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(data), want.RecordID) || !strings.HasPrefix(string(data), "enc:") {
		t.Fatal("DNS cleanup record was not encrypted", err)
	}
	err = afterRestart.cleanCertificateDNSRecord(ctx, ids[0], func(context.Context, certificateDNSTXT) error {
		return errors.New("provider unavailable")
	})
	if err == nil {
		t.Fatal("provider failure unexpectedly confirmed DNS cleanup")
	}
	if err := afterRestart.cleanCertificateDNSRecord(ctx, ids[0], func(_ context.Context, got certificateDNSTXT) error {
		if got != want {
			t.Fatalf("DNS cleanup selected the wrong record: %+v", got)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("confirmed cleanup did not remove its journal", err)
	}
}
