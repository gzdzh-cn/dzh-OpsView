package executor

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"opsview/internal/dao"
	"opsview/internal/model"
	"opsview/internal/security"
)

func TestLinuxInstanceUninstallPreservesData(t *testing.T) {
	if os.Getenv("OPSVIEW_INSTANCE_UNINSTALL_SMOKE") != "true" || os.Geteuid() != 0 {
		t.Skip("requires the disposable root systemd test container")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("expected a Docker container")
	}
	if _, err := os.Stat("/opsview-disposable-uninstall"); err != nil {
		t.Fatal("expected the OpsView uninstall test image")
	}
	ctx := context.Background()
	store, err := dao.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.DB.Close()
	instance := model.Resource{Kind: "instance", Name: "nginx-uninstall-smoke", Config: model.Config{
		"software": "nginx", "version": "1.30.6", "catalogId": "nginx-1.30.6", "mode": "native", "port": 18081,
	}}
	if err := store.Create(&instance); err != nil {
		t.Fatal(err)
	}
	// GitHub's systemd container can give the service a separate /tmp mount.
	root, err := os.MkdirTemp("/var/lib", "opsview-uninstall-smoke-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	vault, err := security.OpenVault(filepath.Join(root, "executor.key"))
	if err != nil {
		t.Fatal(err)
	}
	engine := Engine{Root: root, Vault: vault}
	base := filepath.Join(root, "instances", instance.ID)
	if err := os.MkdirAll(base, 0700); err != nil {
		t.Fatal(err)
	}
	dataFile := filepath.Join(base, "business-data")
	if err := os.WriteFile(dataFile, []byte("retained"), 0600); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(base, "nginx.conf")
	if err := os.WriteFile(config, []byte(`pid /run/opsview-uninstall-smoke.pid;
events {}
http { server { listen 127.0.0.1:18081; location / { return 200 "fixture"; } } }
`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "state"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := engine.save(instance); err != nil {
		t.Fatal(err)
	}
	unit := serviceName(instance)
	unitPath := filepath.Join("/etc/systemd/system", unit)
	if err := os.WriteFile(unitPath, []byte("[Service]\nExecStart=/usr/sbin/nginx -g 'daemon off;' -c "+config+"\n[Install]\nWantedBy=multi-user.target\n"), 0644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command("systemctl", "disable", "--now", unit).Run()
		_ = os.Remove(unitPath)
		_ = exec.Command("systemctl", "daemon-reload").Run()
	})
	for _, args := range [][]string{{"daemon-reload"}, {"enable", "--now", unit}} {
		if output, err := exec.Command("systemctl", args...).CombinedOutput(); err != nil {
			t.Fatalf("systemctl %v: %v: %s", args, err, output)
		}
	}
	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(5 * time.Second)
	for {
		response, err := client.Get("http://127.0.0.1:18081/")
		if err == nil {
			response.Body.Close()
			if response.StatusCode != http.StatusOK {
				t.Fatal(response.Status)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	task, err := store.Enqueue(model.Operation{Name: "instance.uninstall", Resource: instance})
	if err != nil {
		t.Fatal(err)
	}
	_, operation, err := store.Claim()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Execute(ctx, operation, func(message string) { t.Log(message) }); err != nil {
		t.Fatal(err)
	}
	// A retry after the executor finished must still verify that the service is absent.
	if _, err := engine.Execute(ctx, operation, func(message string) { t.Log(message) }); err != nil {
		t.Fatal(err)
	}
	if err := store.CompleteUninstall(task.ID, instance); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(unitPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("uninstall did not remove service unit: %v", err)
	}
	if _, err := engine.load(instance.ID); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("uninstall did not remove runtime registration: %v", err)
	}
	if out, _ := exec.Command("systemctl", "is-active", unit).CombinedOutput(); strings.TrimSpace(string(out)) != "inactive" {
		t.Fatalf("service still active: %s", out)
	}
	if response, err := client.Get("http://127.0.0.1:18081/"); err == nil {
		response.Body.Close()
		t.Fatal("nginx still serves requests after uninstall")
	}
	if retained, err := os.ReadFile(dataFile); err != nil || string(retained) != "retained" {
		t.Fatalf("business data lost: %q %v", retained, err)
	}
}
