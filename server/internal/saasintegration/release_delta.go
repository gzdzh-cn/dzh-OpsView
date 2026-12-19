package saasintegration

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

const releaseDeltaMedia = "application/vnd.saas.release-delta+json"
const releaseDeltaCapability = "release.delta"

var errDeltaBaseline = errors.New("RELEASE_DELTA_BASELINE_INVALID")
var errDeltaUnsupported = errors.New("RELEASE_DELTA_UNSUPPORTED")

type ReleaseDelta struct {
	Revision        string      `json:"base_revision"`
	Manifest        string      `json:"base_manifest_sha256"`
	ResourceVersion int         `json:"resource_version"`
	Reuse           []deltaBlob `json:"reuse"`
}

type deltaBlob struct {
	Digest string `json:"sha256"`
	Size   int64  `json:"size"`
}

type deltaReleaseEnvelope struct {
	Manifest releaseManifest `json:"manifest"`
	Delta    *ReleaseDelta   `json:"delta"`
}

type releaseDeltaBackend interface {
	SeedRelease(context.Context, LocalPackage, string, *ReleaseDelta, string) error
}

func (d ReleaseDelta) valid(m releaseManifest, blobs map[string]int64) bool {
	if !idPattern.MatchString(d.Revision) || !certPattern.MatchString(d.Manifest) || d.ResourceVersion < 1 ||
		m.Runtime == nil || m.SiteRuntime != nil || len(d.Reuse) > len(blobs) {
		return false
	}
	last := ""
	for _, b := range d.Reuse {
		if !certPattern.MatchString(b.Digest) || last >= b.Digest || b.Size < 1 || blobs[b.Digest] != b.Size || m.Runtime.SHA256 == b.Digest {
			return false
		}
		last = b.Digest
	}
	return true
}

type VersionBlobReader func(context.Context, string, int64) ([]byte, error)

// SeedLocalRelease only populates the receiving inbox entry bound to this
// request and intent. Its source is the executor's verified installed version.
func SeedLocalRelease(ctx context.Context, parent string, ref LocalPackage, delta *ReleaseDelta, read VersionBlobReader) error {
	if delta == nil || !idPattern.MatchString(ref.Node) || !idPattern.MatchString(ref.Principal) ||
		!idPattern.MatchString(ref.Site) || !idPattern.MatchString(ref.Upload) || !certPattern.MatchString(ref.Manifest) ||
		ref.Namespace != "" {
		return errInput
	}
	parent, err := filepath.EvalSymlinks(parent)
	if err != nil || !filepath.IsAbs(parent) {
		return errInbox
	}
	base, err := os.OpenRoot(parent)
	if err != nil {
		return errInbox
	}
	defer base.Close()
	key := releaseRecord{releaseReceipt: releaseReceipt{Node: ref.Node, Site: ref.Site, Request: ref.Upload}, Principal: ref.Principal}
	dir := "saas-release-inbox/" + requestKey(key)
	for _, p := range []string{"saas-release-inbox", dir} {
		st, err := base.Lstat(p)
		if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
			return errInbox
		}
	}
	root, err := base.OpenRoot(dir)
	if err != nil {
		return errInbox
	}
	defer root.Close()
	recRaw, err := loadInboxFile(root, "receipt.json", 4096)
	var rec releaseRecord
	intent, encodeErr := json.Marshal(delta)
	if err != nil || encodeErr != nil || decodeJSON(recRaw, &rec) != nil ||
		requestKey(rec) != requestKey(key) || rec.Manifest != ref.Manifest || rec.Delta != hashBytes(intent) || rec.State != "receiving" {
		return errConflict
	}
	raw, err := loadInboxFile(root, "manifest.json", maxManifestBytes)
	var m releaseManifest
	if err != nil || hashBytes(raw) != ref.Manifest || decodeJSON(raw, &m) != nil {
		return errInbox
	}
	blobs, _, ok := validateManifest(m)
	if !ok || !delta.valid(m, blobs) {
		return errInput
	}
	for _, b := range delta.Reuse {
		if err := ctx.Err(); err != nil {
			return err
		}
		body, err := read(ctx, b.Digest, b.Size)
		if err != nil || int64(len(body)) != b.Size || hashBytes(body) != b.Digest {
			return errDeltaBaseline
		}
		name := "blob-" + b.Digest
		old, err := loadInboxFile(root, name, b.Size)
		if err == nil && int64(len(old)) == b.Size && hashBytes(old) == b.Digest {
			continue
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return errInbox
		}
		if err := seedBlob(root, name, body); err != nil {
			return err
		}
	}
	return syncDir(root, ".")
}

func seedBlob(root *os.Root, name string, body []byte) error {
	tmp := name + ".seed"
	if err := root.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errInbox
	}
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errInbox
	}
	_, err = f.Write(body)
	if err == nil {
		// The enclosing inbox is private. The panel and privileged executor
		// may run as different users; the panel must be able to verify bytes.
		err = f.Chmod(0644)
	}
	if err == nil {
		err = f.Sync()
	}
	if errors.Join(err, f.Close()) != nil || root.Rename(tmp, name) != nil {
		return errInbox
	}
	return nil
}
