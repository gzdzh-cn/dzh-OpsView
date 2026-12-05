package saasintegration

import (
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
