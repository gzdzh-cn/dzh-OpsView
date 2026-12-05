package executor

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"opsview/internal/saasruntime"
)

func TestSaaSSiteBackupSealsScopedArchiveBeforeSiteChanges(t *testing.T) {
	ctx := t.Context()
	base := t.TempDir()
	e := &Engine{Root: base}
	id := func(letter string) string { return strings.Repeat(letter, 32) }
	policy, conf := []byte("registered disabled policy"), []byte("registered nginx ingress")
	b := saasSiteBackupBinding{
		Owner:    saasCandidateOwner{Node: id("a"), Principal: id("b"), Site: id("c"), Resource: id("d")},
		Request:  id("e"),
		Instance: id("f"),
		Version:  6,
		Installed: saasActivated{
			Revision: id("0"),
			Manifest: saasHash([]byte("sealed version")),
		},
		Policy: saasHash(policy), Ingress: saasHash(conf),
	}
	siteDir := filepath.Join(base, "sites", b.Owner.Resource)
	managedDir := filepath.Join(base, "saas-managed", b.Owner.Resource)
	nginxDir := filepath.Join(base, "instances", b.Instance, "conf", "sites")
	mkdir := func(path string) {
		t.Helper()
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{filepath.Join(siteDir, "cert"), filepath.Join(managedDir, "state"), filepath.Join(managedDir, "versions", b.Installed.Manifest), nginxDir, filepath.Join(base, "sites", id("1"))} {
		mkdir(dir)
	}
	write(filepath.Join(nginxDir, b.Owner.Resource+".conf"), conf)
	write(filepath.Join(siteDir, "cert", "key.pem"), []byte("private fixture certificate key"))
	write(filepath.Join(base, "sites", id("1"), "foreign.txt"), []byte("different site"))
	write(filepath.Join(managedDir, "policy.json"), policy)
	write(filepath.Join(managedDir, "versions", b.Installed.Manifest, "release.html"), []byte("site fixture release"))
	root, err := os.OpenRoot(managedDir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := saasJSON(root, "owner.json", b.Owner); err != nil {
		t.Fatal(err)
	}
	if err := saasJSON(root, "active.json", saasManagedActive{Owner: b.Owner, Version: b.Installed, ConfigHash: b.Ingress}); err != nil {
		t.Fatal(err)
	}
	live, err := saasruntime.OpenMessages(ctx, filepath.Join(managedDir, "state"), b.Owner.Site)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	calls := 0
	stopped := func() error { calls++; return nil }
	archived := filepath.Join(base, "saas-site-backups", b.Owner.Resource, b.Request, saasSiteArchive)
	fault := errors.New("site re-enabled after snapshot")
	if _, err := e.sealSaaSSiteBackup(ctx, b, func() error {
		calls++
		if calls == 2 {
			return fault
		}
		return nil
	}); !errors.Is(err, fault) {
		t.Fatalf("published unverified snapshot: %v", err)
	}
	if _, err := os.Stat(archived); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a failed check left a committed archive")
	}
	interrupted := filepath.Join(filepath.Dir(filepath.Dir(archived)), ".capture-"+b.Request)
	mkdir(interrupted)
	staging, err := os.OpenRoot(interrupted)
	if err != nil {
		t.Fatal(err)
	}
	defer staging.Close()
	changed := b
	changed.Owner.Site = id("1")
	if err := saasJSON(staging, "capture.json", changed); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(interrupted, "unfinished"), []byte("original source material"))
	if _, err := e.sealSaaSSiteBackup(ctx, b, stopped); err == nil {
		t.Fatal("discarded an uncommitted capture with a different owner")
	}
	if _, err := os.Stat(filepath.Join(interrupted, "unfinished")); err != nil {
		t.Fatal("removed the other owner's interruption state")
	}
	if err := saasJSON(staging, "capture.json", b); err != nil {
		t.Fatal(err)
	}
	calls = 0
	receipt, err := e.sealSaaSSiteBackup(ctx, b, stopped)
	if err != nil || receipt.Binding != b || calls != 2 || receipt.Bytes < 1 {
		t.Fatalf("could not seal the stopped site: %+v (%v)", receipt, err)
	}
	if _, err := os.Lstat(interrupted); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("interrupted capture was not cleaned after sealing the original request")
	}
	if again, err := e.sealSaaSSiteBackup(ctx, b, stopped); err != nil || again != receipt || calls != 2 {
		t.Fatalf("repeated request did not return the same archive: %+v (%v)", again, err)
	}
	wrong := b
	wrong.Owner.Site = id("1")
	if _, err := e.sealSaaSSiteBackup(ctx, wrong, stopped); err == nil {
		t.Fatal("archive was reused across site IDs")
	}
	for _, path := range []string{archived, filepath.Join(managedDir, "state", "messages.sqlite")} {
		if file, err := e.openFile(path, true); err == nil {
			file.Close()
			t.Fatalf("protected recovery material available through file manager: %s", path)
		}
	}
	plain, err := e.decryptTrustedArchive(archived)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(plain)
	f, err := os.Open(plain)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	want := map[string]string{
		"managed/versions/" + b.Installed.Manifest + "/release.html": "site fixture release",
		"site/cert/key.pem":  "private fixture certificate key",
		"entrance/site.conf": string(conf),
	}
	tr := tar.NewReader(gz)
	count := 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(h.Name, "foreign.txt") || strings.HasSuffix(h.Name, "-wal") || strings.HasSuffix(h.Name, "-shm") {
			t.Fatalf("archive contains unintended file %s", h.Name)
		}
		if val, ok := want[h.Name]; ok {
			data, err := io.ReadAll(tr)
			if err != nil || string(data) != val {
				t.Fatalf("archived file %s differs", h.Name)
			}
			count++
		}
	}
	if count != len(want) {
		t.Fatalf("archive missing site material: checked %d of %d", count, len(want))
	}
	write(archived, []byte("replaced"))
	if _, err := e.sealSaaSSiteBackup(context.Background(), b, stopped); err == nil {
		t.Fatal("accepted altered encrypted archive")
	}
}
