package saasintegration

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestReleaseInboxDiskPressure(t *testing.T) {
	const volume = "/test-release-inbox"
	if os.Getenv("OPSVIEW_SAAS_DISK_FIXTURE") != "1" {
		t.Skip("requires the dedicated Linux tmpfs fixture")
	}
	var stat unix.Statfs_t
	if err := unix.Statfs(volume, &stat); err != nil || stat.Type != unix.TMPFS_MAGIC || stat.Blocks*uint64(stat.Bsize) != 160<<20 {
		t.Fatal("expected the isolated 160 MiB tmpfs")
	}
	dir, err := os.MkdirTemp(volume, "release-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	inbox, err := openReleaseInbox(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer inbox.close()

	node, principal, site, neighbor := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32), strings.Repeat("d", 32)
	now := time.Now()
	leaf := &x509.Certificate{Raw: []byte("authorized post-TLS test identity"), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute)}
	fp := sha256.Sum256(leaf.Raw)
	policy := allowlist{NodeID: node, Clients: map[string]access{
		hex.EncodeToString(fp[:]): {Principal: principal, Scopes: []string{"release.read", "release.write"}, ReleaseSites: []string{site, neighbor}},
	}}
	policyPath := filepath.Join(t.TempDir(), "allowlist.json")
	raw, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policyPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Allowlist: policyPath, inbox: inbox}
	var offset int
	call := func(method, siteID, request, suffix string, body []byte, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://fixture.example"+prefix+"sites/"+siteID+"/uploads/"+request+suffix, bytes.NewReader(body))
		r.TLS.PeerCertificates = []*x509.Certificate{leaf}
		r.Header.Set("SaaS-Node-ID", node)
		if method == http.MethodPut && suffix != "" {
			r.Header.Set("Content-Type", "application/octet-stream")
			r.Header.Set("Upload-Offset", strconv.Itoa(offset))
			r.Header.Set("Upload-SHA256", hashBytes(body))
		} else if method == http.MethodPut {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		serveRelease(cfg, node, w, r, releaseRoute.FindStringSubmatch(r.URL.Path), false)
		if w.Code != want {
			t.Fatalf("%s %s: got %d (%s), want %d", method, suffix, w.Code, w.Body, want)
		}
		return w
	}
	body := []byte("existing sealed contents")
	digest := hashBytes(body)
	manifest := func(release string, assets ...releaseFile) []byte {
		files := []releaseFile{
			{URL: "/", Device: "mobile", SHA256: digest, Size: int64(len(body))},
			{URL: "/", Device: "pc", SHA256: digest, Size: int64(len(body))},
		}
		data, err := json.Marshal(releaseManifest{Schema: 1, ReleaseID: release, SourceSHA256: digest, Files: append(assets, files...)})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	oldRequest, newRequest := strings.Repeat("e", 32), strings.Repeat("f", 32)
	var files []releaseFile
	var contents [][]byte
	for _, name := range []string{"one", "three", "two"} {
		asset := make([]byte, 6<<20)
		copy(asset, name)
		contents = append(contents, asset)
		files = append(files, releaseFile{URL: "/" + name + ".png", SHA256: hashBytes(asset), Size: int64(len(asset))})
	}
	call(http.MethodPut, neighbor, oldRequest, "", manifest(oldRequest, files...), http.StatusOK)
	for i, asset := range contents {
		for offset = 0; offset < len(asset); offset += maxChunkBytes {
			call(http.MethodPut, neighbor, oldRequest, "/blobs/"+files[i].SHA256, asset[offset:offset+maxChunkBytes], http.StatusOK)
		}
	}
	offset = 0
	next := manifest(newRequest)
	call(http.MethodPut, site, newRequest, "", next, http.StatusInsufficientStorage)
	call(http.MethodGet, site, newRequest, "", nil, http.StatusNotFound)
	call(http.MethodPut, neighbor, oldRequest, "/blobs/"+digest, body, http.StatusOK)
	sealed := call(http.MethodPost, neighbor, oldRequest, "/verify", nil, http.StatusOK).Body.String()

	filler, err := os.CreateTemp(dir, "pressure-")
	if err != nil {
		t.Fatal(err)
	}
	allocateErr := unix.Fallocate(int(filler.Fd()), 0, 0, 48<<20)
	if err := filler.Close(); allocateErr != nil || err != nil {
		t.Fatalf("could not reserve fixture blocks: %v, %v", allocateErr, err)
	}
	if free := AvailableDisk(dir); free == nil || *free >= inboxMinFree {
		t.Fatal("tmpfs free space did not fall below the release reserve")
	}
	rejected := call(http.MethodPut, site, newRequest, "", next, http.StatusInsufficientStorage)
	if !strings.Contains(rejected.Body.String(), `"RELEASE_STAGING_FULL"`) {
		t.Fatal("the machine API did not identify the staging capacity error")
	}
	call(http.MethodGet, site, newRequest, "", nil, http.StatusNotFound)
	if got := call(http.MethodGet, neighbor, oldRequest, "", nil, http.StatusOK).Body.String(); got != sealed {
		t.Fatal("staging pressure changed the existing site's verified receipt")
	}
	if err := os.Remove(filler.Name()); err != nil {
		t.Fatal(err)
	}
	if free := AvailableDisk(dir); free == nil || *free < inboxMinFree+uint64(len(next)+len(body)) || *free >= inboxMinFree+(18<<20) {
		t.Fatal("expected room for the new upload and reserve only when existing verified bytes are counted once")
	}
	call(http.MethodPut, site, newRequest, "", next, http.StatusOK)
	call(http.MethodPut, site, newRequest, "/blobs/"+digest, body, http.StatusOK)
	call(http.MethodPost, site, newRequest, "/verify", nil, http.StatusOK)
	t.Log("Linux tmpfs pressure rejected a new upload without a receipt; the neighbor's verified receipt survived and the original request completed without counting verified packages twice")
}
