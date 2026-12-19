package saasintegration

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
)

// LocalPackage is passed only to the local executor. The mTLS API never
// accepts a directory, a file path, or an executor operation as input.
type LocalPackage struct {
	Node, Principal, Site, Upload, Manifest string
	Namespace                               string
}

type StaticFile struct {
	URL, Device, SHA256 string
	Size                int64
	CDN                 bool   `json:",omitempty"`
	CDNBinding          string `json:"cdn_binding,omitempty"`
}

type PackageLayout struct {
	ExplicitAssetDelivery bool
	Release               string
	Files                 []StaticFile
	Runtime               *RuntimeFile
	SiteRuntime           *SiteRuntimeArchive
}

// OpenLocalPackage rechecks the inbox receipt and manifest in the executor.
// The caller holding the inbox lock keeps cancellation from racing the copy.
func OpenLocalPackage(parent string, ref LocalPackage) (PackageLayout, *os.Root, error) {
	if !idPattern.MatchString(ref.Node) || !idPattern.MatchString(ref.Principal) ||
		!idPattern.MatchString(ref.Site) || !idPattern.MatchString(ref.Upload) || !certPattern.MatchString(ref.Manifest) ||
		ref.Namespace != "" && !certPattern.MatchString(ref.Namespace) {
		return PackageLayout{}, nil, errInput
	}
	parent, err := filepath.EvalSymlinks(parent)
	if err != nil || !filepath.IsAbs(parent) {
		return PackageLayout{}, nil, errInbox
	}
	base, err := os.OpenRoot(parent)
	if err != nil {
		return PackageLayout{}, nil, errInbox
	}
	defer base.Close()
	key := releaseRecord{releaseReceipt: releaseReceipt{Node: ref.Node, Site: ref.Site, Request: ref.Upload}, Principal: ref.Principal, Namespace: ref.Namespace}
	entry := filepath.Join("saas-release-inbox", requestKey(key))
	for _, dir := range []string{"saas-release-inbox", entry} {
		st, err := base.Lstat(dir)
		if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
			return PackageLayout{}, nil, errInbox
		}
	}
	root, err := base.OpenRoot(entry)
	if err != nil {
		return PackageLayout{}, nil, errInbox
	}
	reject := func() (PackageLayout, *os.Root, error) { root.Close(); return PackageLayout{}, nil, errInbox }
	b, err := loadInboxFile(root, "receipt.json", 4096)
	var receipt releaseRecord
	if err != nil || decodeJSON(b, &receipt) != nil || requestKey(receipt) != requestKey(key) ||
		receipt.State != "verified" || receipt.Manifest != ref.Manifest {
		return reject()
	}
	raw, err := loadInboxFile(root, "manifest.json", maxManifestBytes)
	var manifest releaseManifest
	if err != nil || hashBytes(raw) != ref.Manifest || decodeJSON(raw, &manifest) != nil || manifest.ReleaseID != receipt.Release {
		return reject()
	}
	if _, _, valid := validateManifest(manifest); !valid {
		return reject()
	}
	out := make([]StaticFile, 0, len(manifest.Files))
	for _, f := range manifest.Files {
		out = append(out, StaticFile{URL: f.URL, Device: f.Device, SHA256: f.SHA256, Size: f.Size, CDN: f.CDN, CDNBinding: f.CDNBinding})
	}
	return PackageLayout{ExplicitAssetDelivery: manifest.Schema >= 4, Release: manifest.ReleaseID, Files: out, Runtime: manifest.Runtime, SiteRuntime: manifest.SiteRuntime}, root, nil
}

// CopyVerifiedBlob checks again while copying. The target is a fresh immutable
// candidate, never a hard link to mutable inbox content.
func CopyVerifiedBlob(root *os.Root, dst io.Writer, f StaticFile) error {
	if f.CDN {
		return errInput
	}
	return copyVerified(root, dst, f.SHA256, f.Size, privateBlobs{})
}

func CopyVerifiedRuntime(root *os.Root, dst io.Writer, f RuntimeFile) error {
	return copyVerified(root, dst, f.SHA256, f.Size, privateBlobs{Runtime: f.SHA256})
}

func CopyVerifiedSiteRuntime(root *os.Root, dst io.Writer, a SiteRuntimeArchive) error {
	if !a.Valid() {
		return errInput
	}
	return copyVerified(root, dst, a.ArchiveSHA256, a.ArchiveBytes, privateBlobs{Archive: a.ArchiveSHA256})
}

func copyVerified(root *os.Root, dst io.Writer, digest string, size int64, private privateBlobs) error {
	maximum := int64(maxBlobBytes)
	if private.Archive != "" {
		maximum = maxSiteRuntimeArchive
	}
	if !certPattern.MatchString(digest) || size < 0 || size > maximum || (private.Runtime != "" && size == 0) {
		return errInput
	}
	if size == 0 {
		if digest != hashBytes(nil) {
			return errDigest
		}
		return nil
	}
	path := releaseBlobName(digest, private)
	st, err := root.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() != size {
		return errDigest
	}
	fd, err := root.Open(path)
	if err != nil {
		return errDigest
	}
	defer fd.Close()
	opened, err := fd.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return errDigest
	}
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, sum), io.LimitReader(fd, size+1))
	if err != nil {
		return err
	}
	if n != size || hex.EncodeToString(sum.Sum(nil)) != digest {
		return errDigest
	}
	return nil
}
