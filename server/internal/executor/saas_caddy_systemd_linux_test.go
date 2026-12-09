//go:build linux

package executor

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"opsview/internal/model"
	"opsview/internal/security"
)

func TestSaaSCaddyPreparedSystemd(t *testing.T) {
	binary := os.Getenv("OPSVIEW_TEST_SYSTEM_CADDY")
	if binary == "" {
		t.Skip("set OPSVIEW_TEST_SYSTEM_CADDY in a disposable systemd environment")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	e, inst := saasCaddySystemdFixture(t, ctx, binary)
	root := e.Root
	base := filepath.Join(root, "instances", inst.ID)
	log := func(line string) { t.Log(line) }
	const host = "prepared-caddy.example.test"
	site := model.Resource{ID: security.ID(), Kind: "site", Name: host, Status: "pending", Revision: 1,
		Config: model.Config{"domains": host, "instanceId": inst.ID, "type": "static", "disabled": true}}
	proof := security.ID() + security.ID()
	op := model.Operation{Name: "site.saas-prepare", Resource: site, Params: model.Config{"proof": proof}}
	if _, err := e.Execute(ctx, op, log); err != nil {
		t.Fatal(err)
	}
	op.Name = "site.saas-prepare-observe"
	if _, err := e.observeSaaSPreparedSite(ctx, op); err != nil {
		t.Fatal(err)
	}
	site, err := e.load(site.ID)
	if err != nil {
		t.Fatal(err)
	}
	chain, key, _, roots, _ := saasTLSFixture(t, t.TempDir(), host)
	siteDir := filepath.Join(root, "sites", site.ID)
	for name, source := range map[string]string{"fullchain.pem": chain, "key.pem": key} {
		pem, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(siteDir, "cert", name), pem, 0600); err != nil {
			t.Fatal(err)
		}
	}
	scoped, err := os.OpenRoot(siteDir)
	if err != nil {
		t.Fatal(err)
	}
	defer scoped.Close()
	fingerprint, err := saasVerifyInstalledCertificate(scoped, host, roots, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	site.Config["tls"] = true
	conf := []byte(e.renderSite(site, inst, siteDir))
	if err := os.WriteFile(filepath.Join(base, "conf/sites", site.ID+".conf"), conf, 0644); err != nil {
		t.Fatal(err)
	}
	if err := e.saasRestartCaddy(ctx, inst, log); err != nil {
		t.Fatal(err)
	}
	client, closeProbe, err := saasPinnedTLSProbe(host, netip.MustParseAddr("127.0.0.1"), 443, fingerprint, roots)
	if err != nil {
		t.Fatal(err)
	}
	defer closeProbe()
	if res, err := client.Get("https://" + host + "/"); err != nil {
		t.Fatal(err)
	} else {
		res.Body.Close()
		if res.StatusCode != 403 {
			t.Fatalf("prepared HTTPS status = %d", res.StatusCode)
		}
	}
	if _, err := output(ctx, "runuser", "-u", webServiceUser(inst), "--", "test", "!", "-r", filepath.Join(siteDir, "cert/key.pem")); err != nil {
		t.Fatal("Caddy can read the executor-owned private key")
	}
}

func saasCaddySystemdFixture(t *testing.T, ctx context.Context, binary string) (*Engine, model.Resource) {
	t.Helper()
	root, err := os.MkdirTemp("/var/lib", "opsview-caddy-saas-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	e := &Engine{Root: root}
	if err := e.Initialize(); err != nil {
		t.Fatal(err)
	}

	log := func(line string) { t.Log(line) }
	inst := model.Resource{ID: security.ID(), Kind: "instance", Name: "caddy", Status: "ready",
		Config: model.Config{"software": "caddy", "mode": "native", "port": 80, "catalogId": "caddy-fixture", "version": "2.11.9"}}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		_ = systemctl(cleanup, log, "stop", serviceName(inst))
		_ = systemctl(cleanup, log, "disable", serviceName(inst))
		_ = os.Remove(filepath.Join("/etc/systemd/system", serviceName(inst)))
		_ = run(cleanup, log, "", nil, nil, "systemctl", "daemon-reload")
	})
	base := filepath.Join(root, "instances", inst.ID)
	if err := prepareInstanceLayout(base); err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(base, "runtime/bin")
	if err := os.Mkdir(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "caddy"), data, 0755); err != nil {
		t.Fatal(err)
	}
	if err := e.configureNative(ctx, inst, base, log); err != nil {
		t.Fatal(err)
	}
	inst, err = e.load(inst.ID)
	if err != nil {
		t.Fatal(err)
	}
	return e, inst
}
