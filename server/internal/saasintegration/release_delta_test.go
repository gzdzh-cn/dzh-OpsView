package saasintegration

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestDeltaSeedsOnlyBoundVerifiedBytes(t *testing.T) {
	parent := t.TempDir()
	inbox, err := openReleaseInbox(parent)
	if err != nil {
		t.Fatal(err)
	}
	defer inbox.close()
	id := func(c string) string { return strings.Repeat(c, 32) }
	pc, mobile, runtime := []byte("baseline home"), []byte("new mobile home"), []byte("runtime")
	manifest := releaseManifest{Schema: 2, ReleaseID: id("d"), SourceSHA256: hashBytes(pc),
		Runtime: &RuntimeFile{SHA256: hashBytes(runtime), Size: int64(len(runtime))},
		Files: []releaseFile{
			{URL: "/", Device: "mobile", SHA256: hashBytes(mobile), Size: int64(len(mobile))},
			{URL: "/", Device: "pc", SHA256: hashBytes(pc), Size: int64(len(pc))},
		}}
	ctx := context.Background()
	key := releaseRecord{releaseReceipt: releaseReceipt{Node: id("a"), Site: id("b"), Request: id("d")}, Principal: id("c")}
	delta := &ReleaseDelta{Revision: id("e"), Manifest: hashBytes([]byte("online manifest")), ResourceVersion: 1,
		Reuse: []deltaBlob{{Digest: hashBytes(pc), Size: int64(len(pc))}}}
	allow := func() bool { return true }
	open, err := inbox.beginWithDelta(key, manifest, delta, allow)
	if err != nil {
		t.Fatal(err)
	}
	bound := LocalPackage{Node: key.Node, Site: key.Site, Principal: key.Principal, Upload: key.Request, Manifest: open.Manifest}
	read := func(_ context.Context, digest string, size int64) ([]byte, error) {
		if digest != hashBytes(pc) || size != int64(len(pc)) {
			t.Fatal("unregistered bytes requested")
		}
		return pc, nil
	}
	crossSite := bound
	crossSite.Site = id("f")
	if err := SeedLocalRelease(ctx, parent, crossSite, delta, read); err == nil {
		t.Fatal("seed accepted a different site")
	}
	corrupt := func(context.Context, string, int64) ([]byte, error) { return make([]byte, len(pc)), nil }
	if err := SeedLocalRelease(ctx, parent, bound, delta, corrupt); !errors.Is(err, errDeltaBaseline) {
		t.Fatalf("corrupt base returned %v", err)
	}
	changed := *delta
	changed.Revision = id("f")
	if _, err := inbox.beginWithDelta(key, manifest, &changed, allow); !errors.Is(err, errConflict) {
		t.Fatalf("changed intent returned %v", err)
	}
	if err := SeedLocalRelease(ctx, parent, bound, delta, read); err != nil {
		t.Fatal(err)
	}
	if _, err := inbox.finish(ctx, key, allow); !errors.Is(err, errIncomplete) {
		t.Fatalf("incomplete candidate returned %v", err)
	}
	offset, err := inbox.blob(key, hashBytes(pc), 0, nil, allow)
	if err != nil || offset.Offset != int64(len(pc)) {
		t.Fatalf("base bytes not present: %+v %v", offset, err)
	}
	var uploaded int64
	for _, b := range [][]byte{mobile, runtime} {
		r, err := inbox.blob(key, hashBytes(b), 0, b, allow)
		if err != nil {
			t.Fatal(err)
		}
		uploaded += r.Offset
	}
	done, err := inbox.finish(ctx, key, allow)
	if err != nil || done.State != "verified" || uploaded != int64(len(mobile)+len(runtime)) {
		t.Fatalf("delta did not verify with only the changed bytes: %+v %d %v", done, uploaded, err)
	}
	inbox.recordPublishFault(key, "upload", "RELEASE_DELTA_BASELINE_INVALID")
	name := requestKey(key) + "/fault-" + hashBytes([]byte("upload:RELEASE_DELTA_BASELINE_INVALID"))
	if _, err := inbox.root.Lstat(name); err != nil {
		t.Fatal(err)
	}
	if _, err := inbox.cancel(key, allow); err != nil {
		t.Fatal(err)
	}
	if _, err := inbox.root.Lstat(name); errors.Is(err, os.ErrNotExist) {
		t.Fatal("cancel discarded an unacknowledged fault")
	}
}
