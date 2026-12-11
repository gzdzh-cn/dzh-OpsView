package maintenance

import (
	"bytes"
	"opsview/internal/runtimeconfig"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallEntranceAndUpdatePreservation(t *testing.T) {
	original := runtimeconfig.Default()
	a, err := initOptions(original, []string{"--new-install", "--public-host", "panel.example.com"}, true)
	if err != nil || len(a.Entry) != 32 || a.PublicHost != "panel.example.com" || a.Scheme() != "https" {
		t.Fatal("new installation missing entrance", err)
	}
	if !a.SaaSBoundPairing {
		t.Fatal("new installation did not enable bound SaaS pairing")
	}
	b, err := initOptions(original, []string{"--new-install"}, true)
	if err != nil || a.Entry == b.Entry || b.Scheme() != "http" {
		t.Fatal("entrances are not independent", err)
	}
	ip, err := initOptions(original, []string{"--new-install", "--public-host", "192.0.2.40"}, true)
	if err != nil || ip.Scheme() != "http" || !strings.HasPrefix(ip.LocalHealthURL(), "http://") ||
		!strings.HasPrefix(ip.URL(ip.PublicHost), "http://192.0.2.40:") {
		t.Fatal("fresh IP installation did not use HTTP", err)
	}
	for _, c := range []runtimeconfig.Config{original, a, b, ip} {
		for _, flags := range [][]string{nil, {"--new-install"}} {
			updated, err := initOptions(c, flags, false)
			if err != nil || updated.Entry != c.Entry || updated.Protocol != c.Protocol || updated.SaaSBoundPairing != c.SaaSBoundPairing {
				t.Fatal("initialization changed existing panel settings", err)
			}
		}
	}
	if _, err = initOptions(original, []string{"--public-host"}, true); err == nil {
		t.Fatal("accepted incomplete flag")
	}
}

func TestEntranceRotationAndDisabledOutput(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "panel.json")
	original := runtimeconfig.Default()
	original.Protocol = "http"
	original.PublicHost = "panel.example.com"
	if err := runtimeconfig.Save(path, original); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	r := Runner{Out: &output, ConfigPath: path}
	for i := 0; i < 2; i++ {
		if err := r.entry([]string{"on"}); err != nil {
			t.Fatal(err)
		}
		current, err := runtimeconfig.Load(path)
		if err != nil || current.Entry == "" || current.Entry == original.Entry || current.Protocol != original.Protocol || current.Port != original.Port {
			t.Fatal("rotation changed unrelated config", err)
		}
		if !strings.Contains(output.String(), current.URL(current.PublicHost)) {
			t.Fatal("missing terminal entrance URL")
		}
		original = current
		output.Reset()
	}
	if err := os.WriteFile(filepath.Join(dir, "panel-pending.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := r.entry([]string{"off"}); err == nil {
		t.Fatal("overrode pending transaction")
	}
	os.Remove(filepath.Join(dir, "panel-pending.json"))
	if err := r.entry([]string{"off"}); err != nil {
		t.Fatal(err)
	}
	if output.String() != "安全入口已关闭\n" {
		t.Fatal("off disclosed more than confirmation")
	}
	current, err := runtimeconfig.Load(path)
	if err != nil || current.Entry != "" {
		t.Fatal("off did not persist", err)
	}
	output.Reset()
	r.menuColumns()
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 10 || !strings.HasPrefix(lines[0], "0. 退出") || !strings.Contains(lines[0], "10. ") || !strings.Contains(lines[7], "17. 关闭安全入口") || !strings.Contains(lines[8], "18. 卸载 OpsView") {
		t.Fatal("invalid two-column ordering")
	}
}
