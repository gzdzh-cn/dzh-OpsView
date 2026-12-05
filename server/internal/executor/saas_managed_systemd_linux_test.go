//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
	"opsview/internal/security"
)

func TestSaaSManagedRuntimeSystemd(t *testing.T) {
	if os.Getenv("OPSVIEW_SAAS_SITE_SYSTEMD_FIXTURE") != "isolated-container" {
		t.Skip("run only with scripts/test-saas-systemd-linux.sh")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	engineRoot, err := os.MkdirTemp("/var/lib", "opsview-saas-service-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(engineRoot)
	e := Engine{Root: engineRoot}
	if err := e.Initialize(); err != nil {
		t.Fatal(err)
	}
	install := func(host string) (saasService, saasruntime.Definition, string) {
		t.Helper()
		r := model.Resource{ID: security.ID(), Kind: "site", Config: model.Config{
			"documentRoot": filepath.Join(engineRoot, "sites", security.ID()), "user": "isolated",
		}}
		account, err := e.ensureSiteAccount(ctx, r, func(line string) { t.Log(line) })
		if err != nil {
			t.Fatal(err)
		}
		def := saasruntime.Definition{Schema: 1, Site: security.ID(), Release: security.ID()}
		manifest := saasHash([]byte(def.Release))
		s, err := saasServiceFor(engineRoot, r.ID, manifest, account, false)
		if err != nil {
			t.Fatal(err)
		}
		candidate := filepath.Join(engineRoot, "candidate-"+r.ID)
		version := filepath.Join(candidate, "versions", manifest)
		if err := os.MkdirAll(version, 0700); err != nil {
			t.Fatal(err)
		}
		binary, _ := json.Marshal(def)
		layout := saasLayout{Release: def.Release, Runtime: &saasintegration.RuntimeFile{SHA256: saasHash(binary), Size: int64(len(binary))}}
		if err := os.WriteFile(filepath.Join(version, "runtime.json"), binary, 0600); err != nil {
			t.Fatal(err)
		}
		for _, device := range []string{"pc", "mobile"} {
			contents := []byte(host + " " + device)
			digest := saasHash(contents)
			if err := os.WriteFile(filepath.Join(version, digest), contents, 0444); err != nil {
				t.Fatal(err)
			}
			layout.Files = append(layout.Files, saasintegration.StaticFile{URL: "/", Device: device, Size: int64(len(contents)), SHA256: digest})
		}
		root, err := os.OpenRoot(candidate)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		policy := saasruntime.LocalPolicy{Version: 1, Policy: saasruntime.AccessPolicy{Site: def.Site, Authorities: []string{host}, Expires: time.Now().Add(time.Hour), Enabled: true, ContentEnabled: true}}
		if _, err := s.install(ctx, root, layout, def.Site, "https", policy); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if t.Failed() {
				journal, _ := output(ctx, "journalctl", "-u", s.unit(), "--no-pager", "-n", "20")
				t.Log(journal)
			}
		}()
		for range 2 {
			if err := s.start(ctx, def, host); err != nil {
				show, _ := output(ctx, "systemctl", "show", "--property=FragmentPath,DropInPaths,MainPID,Result", "--", s.unit())
				t.Log(show)
				t.Fatal(err)
			}
		}
		return s, def, account.Username
	}
	one, def, _ := install("one.s.invalid")
	two, second, user := install("two.s.invalid")
	if one.UID == two.UID || one.socket() == two.socket() {
		t.Fatal("two sites share an account or socket")
	}
	if _, err := output(ctx, "runuser", "-u", user, "--", "cat", filepath.Join(one.Directory, "state", "messages.sqlite")); err == nil {
		t.Fatal("another site could read the first site's database")
	}
	if _, err := output(ctx, "runuser", "-u", user, "--", "test", "-w", one.socket()); err == nil {
		t.Fatal("another site's account can reach first runtime socket")
	}
	pid := func(s saasService) string {
		out, err := output(ctx, "systemctl", "show", "--property=MainPID", "--value", "--", s.unit())
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(out)
	}
	before, otherBefore := pid(one), pid(two)
	if before == "0" || otherBefore == "0" {
		t.Fatal("site runtime process is not independent")
	}
	if _, err := output(ctx, "systemctl", "kill", "--kill-who=main", "--signal=SIGKILL", "--", one.unit()); err != nil {
		t.Fatal(err)
	}
	for {
		if after := pid(one); after != "0" && after != before {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("systemd did not replace killed site process %s", before)
		case <-time.After(100 * time.Millisecond):
		}
	}
	if err := one.probe(ctx, def, "one.s.invalid"); err != nil || pid(two) != otherBefore {
		t.Fatal(fmt.Errorf("failure recovery changed another site or lost the original version: %v", err))
	}
	if err := two.probe(ctx, second, "two.s.invalid"); err != nil {
		t.Fatal(err)
	}
}
