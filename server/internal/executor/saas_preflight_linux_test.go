//go:build linux

package executor

import (
	"context"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"opsview/internal/model"
	"opsview/internal/security"
)

// Opt in on a disposable Linux node with an existing Nginx binary. Starts
// an isolated process with temporary config and high loopback probe port.
func saasFreePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func saasNginxFixture(t *testing.T) (*Engine, model.Resource, string, []byte) {
	return saasNginxFixtureAt(t, "/tmp", saasFreePort(t))
}

// Fixed ports are used only by the dedicated production flow in its own
// network namespace. The other fixtures continue to use ephemeral ports.
func saasNginxFixtureAt(t *testing.T, parent string, mainPort int) (*Engine, model.Resource, string, []byte) {
	t.Helper()
	return saasNginxFixtureFor(t, parent, mainPort, 90*time.Second)
}

func saasNginxFixtureFor(t *testing.T, parent string, mainPort int, lifetime time.Duration) (*Engine, model.Resource, string, []byte) {
	t.Helper()
	binary := os.Getenv("OPSVIEW_SAAS_NGINX_TEST_BINARY")
	if binary == "" {
		t.Skip("set OPSVIEW_SAAS_NGINX_TEST_BINARY on a disposable Linux node")
	}
	statusPort := saasFreePort(t)
	for mainPort == statusPort {
		statusPort = saasFreePort(t)
	}

	ctx, cancel := context.WithTimeout(context.Background(), lifetime)
	t.Cleanup(cancel)
	workspace, err := os.MkdirTemp(parent, "opsview-native-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(workspace) })
	e := &Engine{Root: workspace}
	if err := e.Initialize(); err != nil {
		t.Fatal(err)
	}
	inst := model.Resource{ID: security.ID(), Kind: "instance", Name: "nginx-fixture", Status: "ready", Config: model.Config{
		"software": "nginx", "mode": "native", "catalogId": "nginx-fixture", "port": mainPort, "statusPort": statusPort,
	}}
	base := filepath.Join(e.Root, "instances", inst.ID)
	for _, p := range []string{"runtime/sbin", "logs"} {
		if err := os.MkdirAll(filepath.Join(base, p), 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(binary, filepath.Join(base, "runtime/sbin/nginx")); err != nil {
		t.Fatal(err)
	}
	if err := e.writeNginxBase(inst, base); err != nil {
		t.Fatal(err)
	}
	// The fixture needs only one worker. Keep the distro's Nginx runtime paths
	// out of the project and support Debian's www-data user.
	mainConfig := filepath.Join(base, "conf/nginx.conf")
	b, err := os.ReadFile(mainConfig)
	if err != nil {
		t.Fatal(err)
	}
	tempDirs := " client_body_temp_path " + base + "/runtime/body; proxy_temp_path " + base + "/runtime/proxy; fastcgi_temp_path " + base + "/runtime/fcg; uwsgi_temp_path " + base + "/runtime/uwsgi; scgi_temp_path " + base + "/runtime/scgi;"
	b = []byte(strings.ReplaceAll(strings.ReplaceAll(string(b), "worker_processes auto;", "worker_processes 1;"), "http {", "http {"+tempDirs))
	if err := os.WriteFile(mainConfig, b, 0644); err != nil {
		t.Fatal(err)
	}
	if err := e.save(inst); err != nil {
		t.Fatal(err)
	}
	nginx := exec.CommandContext(ctx, binary, "-p", base+"/runtime/", "-c", mainConfig, "-g", "daemon off;")
	nginx.Stdout, nginx.Stderr = os.Stdout, os.Stderr
	if err := nginx.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- nginx.Wait() }()
	t.Cleanup(func() {
		_ = nginx.Process.Signal(syscall.SIGQUIT)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			_ = nginx.Process.Kill()
			<-done
		}
	})
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		for _, log := range []string{"error.log", "access.log"} {
			data, err := os.ReadFile(filepath.Join(base, "logs", log))
			if err == nil {
				if len(data) > 4096 {
					data = data[len(data)-4096:]
				}
				t.Logf("fixture Nginx %s:\n%s", log, data)
			}
		}
	})
	startup, cancelStartup := context.WithTimeout(ctx, 3*time.Second)
	defer cancelStartup()
	probe := inst
	probe.Config = model.Config{"port": statusPort}
	if err := probeNginx(startup, probe, []byte(nginxStatusServer(statusPort, "abcdef"))); err != nil {
		t.Fatal("fixture did not start:", err)
	}
	return e, inst, mainConfig, b
}

func TestSaaSPreflightNativeNginx(t *testing.T) {
	e, inst, mainConfig, b := saasNginxFixture(t)
	mainPort := inst.Config.Int("port")
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	probe := func(want string) {
		t.Helper()
		out, err := e.saasNginxPreflight(ctx, inst, "saas-probe.test", false)
		if err != nil || out.String("blocker") != want {
			t.Fatalf("want %q; got %v / %v", want, out, err)
		}
	}
	probe("")
	runtime := func(want string) {
		t.Helper()
		out, err := e.saasWebServerRuntime(ctx, inst)
		if err != nil || out.String("state") != want {
			t.Fatalf("node runtime: want %q; got %v / %v", want, out, err)
		}
	}
	runtime("ready")
	// The controller increments the panel revision after saving a successful
	// installation. This must not make a freshly installed Nginx unhealthy.
	inst.Revision++
	runtime("ready")
	panelConfig := inst.Config
	inst.Config = maps.Clone(panelConfig)
	inst.Config["statusPort"] = inst.Config.Int("statusPort") + 1
	runtime("unavailable")
	inst.Config = panelConfig
	e.siteMu.Lock()
	runtime("busy")
	e.siteMu.Unlock()
	existing := model.Resource{ID: security.ID(), Kind: "site", Name: "other-site", Config: model.Config{"domains": "*.test.example saas-probe.test:" + strconv.Itoa(mainPort)}}
	if err := e.save(existing); err != nil {
		t.Fatal(err)
	}
	probe("DOMAIN_CONFLICT")
	runtime("ready") // diagnostics does not depend on a specific site's domain.
	if err := os.Remove(filepath.Join(e.Root, "state", existing.ID+".json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mainConfig, append(b, []byte("\ninvalid_saas_test_directive;\n")...), 0644); err != nil {
		t.Fatal(err)
	}
	probe("NGINX_CONFIG_INVALID")
	runtime("configuration_invalid")
	if err := os.WriteFile(mainConfig, b, 0644); err != nil {
		t.Fatal(err)
	}
	status := filepath.Join(filepath.Dir(mainConfig), "status.conf")
	if err := os.WriteFile(status, []byte(nginxStatusServer(inst.Config.Int("statusPort"), "badbad")), 0644); err != nil {
		t.Fatal(err)
	}
	runtime("unavailable") // valid config, but Nginx is not serving its expected revision.
}

func TestSaaSManagedSiteHealthNativeNginx(t *testing.T) {
	e, inst, _, _ := saasNginxFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	log := func(line string) { t.Log(line) }
	site := model.Resource{ID: security.ID(), Kind: "site", Name: "health-fixture", Revision: 1,
		Config: model.Config{"instanceId": inst.ID, "type": "static", "domains": "site-health.invalid"}}
	check := func(want string) {
		t.Helper()
		out, err := e.Execute(ctx, model.Operation{Name: "site.saas-health", Resource: site}, log)
		if err != nil || out.String("local_ingress") != want {
			t.Fatalf("want %q; got %v / %v", want, out, err)
		}
	}
	check("unconfigured")
	documentRoot := filepath.Join(e.Root, "sites", site.ID, "www")
	if err := os.MkdirAll(documentRoot, 0755); err != nil {
		t.Fatal(err)
	}
	execute := func(action string) model.Config {
		t.Helper()
		resource := site
		resource.Config = maps.Clone(site.Config)
		out, err := e.Execute(ctx, model.Operation{Name: "site." + action, Resource: resource}, log)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	applied := execute("apply")
	check("reconcile")
	site.Config["configHash"] = applied.String("configHash")
	check("observed")
	stopped := execute("stop")
	site.Config["configHash"] = stopped.String("configHash")
	check("disabled")
	resumed := execute("resume")
	site.Config["configHash"] = resumed.String("configHash")
	check("observed")
	p := filepath.Join(e.Root, "instances", inst.ID, "conf", "sites", site.ID+".conf")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, append(raw, []byte("\n# manual drift\n")...), 0644); err != nil {
		t.Fatal(err)
	}
	check("drift")
}
