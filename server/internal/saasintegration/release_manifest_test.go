package saasintegration

import (
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

func TestCDNManifestOnlyTransportsBundledBytes(t *testing.T) {
	homePC, homeMobile, asset, runtime := hashBytes([]byte("pc")), hashBytes([]byte("mobile")), hashBytes([]byte("asset")), hashBytes([]byte("runtime"))
	m := releaseManifest{Schema: 3, ReleaseID: strings.Repeat("a", 32), SourceSHA256: hashBytes([]byte("local seal")), Runtime: &RuntimeFile{SHA256: runtime, Size: 7},
		Files: []releaseFile{
			{URL: "/uploads/img/20261203/" + strings.Repeat("c", 32) + ".png", SHA256: asset, Size: 5, CDN: true},
			{URL: "/", Device: "mobile", SHA256: homeMobile, Size: 6},
			{URL: "/", Device: "pc", SHA256: homePC, Size: 2},
		}}
	blobs, size, ok := validateManifest(m)
	if _, sent := blobs[asset]; !ok || sent || len(blobs) != 3 || size != 15 {
		t.Fatalf("CDN bytes admitted to blob inventory: %v, %d, %t", blobs, size, ok)
	}
	m.Schema = 4
	if _, _, ok := validateManifest(m); ok {
		t.Fatal("schema 4 accepted an unversioned CDN reference")
	}
	m.Files[0].CDNBinding = hashBytes([]byte("dedicated test binding"))
	if _, _, ok := validateManifest(m); !ok {
		t.Fatal("schema 4 rejected a versioned CDN reference")
	}
	m.Files[0].CDNBinding, m.Files[0].CDN = "", false
	if blobs, _, ok := validateManifest(m); !ok || blobs[asset] != m.Files[0].Size {
		t.Fatal("schema 4 must support a bundled local-only release")
	}
	m.Files[0].CDN = true
	m.Schema = 2
	if _, _, ok := validateManifest(m); ok {
		t.Fatal("schema 2 accepted CDN reference")
	}
	m.Schema = 3
	for _, invalid := range []string{"/uploads/avatar/file.png", "/template/demo/app.js", "/uploads/files/20261203/../../file.pdf"} {
		m.Files[0].URL = invalid
		if _, _, ok := validateManifest(m); ok {
			t.Fatal("accepted CDN path", invalid)
		}
	}
}

func TestSiteRuntimeArchiveStaysPrivateAfterChunkedVerification(t *testing.T) {
	parent := t.TempDir()
	inbox, err := openReleaseInbox(parent)
	if err != nil {
		t.Fatal(err)
	}
	defer inbox.close()
	id := func(s string) string { return strings.Repeat(s, 32) }
	ctx := t.Context()
	allow := func() bool { return true }
	archive := make([]byte, maxBlobBytes+maxChunkBytes+17)
	archive[0], archive[len(archive)-1] = 1, 9
	home, def := []byte("homepage"), []byte("definition")
	m := releaseManifest{Schema: 5, ReleaseID: id("d"), SourceSHA256: hashBytes(home),
		SiteRuntime: &SiteRuntimeArchive{Tenant: id("e"), Compiler: "site-php", ThemeSHA256: hashBytes(home), ArchiveSHA256: hashBytes(archive),
			ArchiveBytes: int64(len(archive)), PageMode: "pseudostatic", Theme: "example", TemplateMode: "webman"},
		Runtime: &RuntimeFile{SHA256: hashBytes(def), Size: int64(len(def))},
		Files:   []releaseFile{{URL: "/", Device: "mobile", SHA256: hashBytes(home), Size: int64(len(home))}, {URL: "/", Device: "pc", SHA256: hashBytes(home), Size: int64(len(home))}},
	}
	key := releaseRecord{releaseReceipt: releaseReceipt{Node: id("a"), Site: id("b"), Request: id("d")}, Principal: id("c")}
	start, err := inbox.begin(key, m, allow)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range [][]byte{home, def} {
		if _, err := inbox.blob(key, hashBytes(b), 0, b, allow); err != nil {
			t.Fatal(err)
		}
	}
	for len(archive) > 0 {
		chunk := archive[:min(maxChunkBytes, len(archive))]
		offset := m.SiteRuntime.ArchiveBytes - int64(len(archive))
		if _, err := inbox.blob(key, m.SiteRuntime.ArchiveSHA256, offset, chunk, allow); err != nil {
			t.Fatal(err)
		}
		archive = archive[len(chunk):]
	}
	if _, err := inbox.finish(ctx, key, allow); err != nil {
		t.Fatal(err)
	}
	ref := LocalPackage{Node: key.Node, Site: key.Site, Principal: key.Principal, Upload: key.Request, Manifest: start.Manifest}
	layout, root, err := OpenLocalPackage(parent, ref)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if layout.SiteRuntime == nil || *layout.SiteRuntime != *m.SiteRuntime || len(layout.Files) != 2 {
		t.Fatal("private archive metadata misplaced")
	}
	if _, err := root.Lstat("blob-" + m.SiteRuntime.ArchiveSHA256); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("private archive was stored as a route blob", err)
	}
	if err := CopyVerifiedSiteRuntime(root, io.Discard, *layout.SiteRuntime); err != nil {
		t.Fatal(err)
	}
	bad := *layout.SiteRuntime
	bad.ArchiveSHA256 = hashBytes(home)
	if CopyVerifiedSiteRuntime(root, io.Discard, bad) == nil {
		t.Fatal("private archive copied under incorrect digest")
	}
	receipt, err := inbox.cancel(key, allow)
	if err != nil || receipt.State != "canceled" || receipt.Manifest != start.Manifest {
		t.Fatalf("cancel did not retain archive upload receipt: %+v, %v", receipt, err)
	}
	if _, err := root.Lstat("engine-" + m.SiteRuntime.ArchiveSHA256); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cancel did not remove staged engine: %v", err)
	}
}
