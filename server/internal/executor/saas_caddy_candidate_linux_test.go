//go:build linux

package executor

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
	"opsview/internal/security"
)

func TestCaddyPrivateSaaSCandidate(t *testing.T) {
	binary := os.Getenv("OPSVIEW_TEST_CADDY")
	if binary == "" {
		t.Skip("set OPSVIEW_TEST_CADDY to a Caddy binary built with the OpsView recipe")
	}
	work, err := os.MkdirTemp("/tmp", "opsview-caddy-candidate-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(work)
	e := &Engine{Root: work}
	inst := model.Resource{ID: security.ID(), Kind: "instance", Config: model.Config{"software": "caddy"}}
	bin := filepath.Join(work, "instances", inst.ID, "runtime/bin")
	if err := os.MkdirAll(bin, 0700); err != nil {
		t.Fatal(err)
	}
	binary, err = filepath.Abs(binary)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(binary, filepath.Join(bin, "caddy")); err != nil {
		t.Fatal(err)
	}
	version := filepath.Join(work, "version")
	if err := os.Mkdir(version, 0700); err != nil {
		t.Fatal(err)
	}
	definition := saasruntime.Definition{Schema: 1, Site: security.ID(), Release: security.ID(),
		Counters: map[string]saasruntime.CounterBinding{"1": {URL: "/", Baseline: 100}}}
	form := saasruntime.FormDefinition{
		TypeID: 17, Language: "cn", Name: "留言",
		Fields: []saasruntime.FormField{{ID: 1, Name: "留言内容"}},
	}
	definition.Forms = map[string]saasruntime.FormDefinition{form.Key(): form}
	layout := saasLayout{Release: definition.Release, Runtime: &saasintegration.RuntimeFile{SHA256: saasHash([]byte("runtime")), Size: 7}}
	for _, entry := range []struct{ path, device, body string }{
		{"/", "pc", "desktop home"},
		{"/", "mobile", "mobile home"},
		{"/theme.css", "", "body {margin:0}"},
	} {
		data := []byte(entry.body)
		digest := saasHash(data)
		if err := os.WriteFile(filepath.Join(version, digest), data, 0600); err != nil {
			t.Fatal(err)
		}
		layout.Files = append(layout.Files, saasintegration.StaticFile{URL: entry.path, Device: entry.device, SHA256: digest, Size: int64(len(data))})
	}
	revision := saasActivated{Revision: security.ID()}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if err := e.saasPrivateWebServer(ctx, inst, version, revision, layout, &definition); err != nil {
		t.Fatal(err)
	}
	form.CaptchaOptional = true
	definition.Forms[form.Key()] = form
	if err := e.saasPrivateWebServer(ctx, inst, version, revision, layout, &definition); err != nil {
		t.Fatal(err)
	}
	file := layout.Files[0]
	if err := os.WriteFile(filepath.Join(version, file.SHA256), bytes.Repeat([]byte("x"), int(file.Size)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := e.saasPrivateWebServer(ctx, inst, version, revision, layout, &definition); err == nil {
		t.Fatal("candidate did not reject changed desktop bytes")
	}
}
