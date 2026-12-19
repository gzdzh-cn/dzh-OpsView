package saasintegration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	inboxMaxBytes     = 4 << 30
	principalMaxBytes = 1 << 30
	inboxMinFree      = 128 << 20
	inboxMaxReceipts  = 2048
	inboxMaxBlobs     = 40000
	inboxMaxOpen      = 128
)

var (
	errInbox          = errors.New("RELEASE_STORE_UNAVAILABLE")
	errCapacity       = errors.New("RELEASE_STAGING_FULL")
	errConflict       = errors.New("RELEASE_REQUEST_CONFLICT")
	errReleaseMissing = errors.New("RELEASE_NOT_FOUND")
	errOffset         = errors.New("RELEASE_OFFSET_CONFLICT")
	errIncomplete     = errors.New("RELEASE_INCOMPLETE")
	errDigest         = errors.New("RELEASE_DIGEST_MISMATCH")
	errInput          = errors.New("INVALID_REQUEST")
)

type releaseReceipt struct {
	Node     string `json:"node_id"`
	Site     string `json:"site_id"`
	Request  string `json:"request_id"`
	Release  string `json:"release_id"`
	Manifest string `json:"manifest_sha256"`
	State    string `json:"state"`
}

type releaseRecord struct {
	releaseReceipt
	Principal string `json:"principal"`
	Namespace string `json:"handoff_namespace,omitempty"`
	Delta     string `json:"delta_sha256,omitempty"`
	Bytes     int64  `json:"reserved_bytes"`
	Blobs     int    `json:"reserved_blobs"`
}

type releaseInbox struct {
	mu             sync.Mutex
	root           *os.Root
	lock           *os.File
	slots          chan struct{}
	cachedManifest string
	cachedBlobs    map[string]int64
	cachedPrivate  privateBlobs
}

func openReleaseInbox(parent string) (*releaseInbox, error) {
	parent, err := filepath.Abs(parent)
	if err != nil {
		return nil, errInbox
	}
	// Resolve the operator-selected base (e.g. macOS /var), never the inbox entry.
	parent, err = filepath.EvalSymlinks(parent)
	if err != nil {
		return nil, errInbox
	}
	base, err := os.OpenRoot(parent)
	if err != nil {
		return nil, errInbox
	}
	defer base.Close()
	const name = "saas-release-inbox"
	if err = base.Mkdir(name, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, errInbox
	}
	info, err := base.Lstat(name)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return nil, errInbox
	}
	root, err := base.OpenRoot(name)
	if err != nil {
		return nil, errInbox
	}
	lock, err := root.OpenFile("lock", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if errors.Is(err, os.ErrExist) {
		info, err = root.Lstat("lock")
		if err == nil && info.Mode().IsRegular() && info.Mode().Perm() == 0600 {
			lock, err = root.OpenFile("lock", os.O_RDWR, 0)
		}
	}
	if err != nil || lock == nil || lockReleaseInbox(lock) != nil {
		if lock != nil {
			_ = lock.Close()
		}
		_ = root.Close()
		return nil, errInbox
	}
	if err := syncDir(base, "."); err != nil {
		_ = lock.Close()
		_ = root.Close()
		return nil, errInbox
	}
	return &releaseInbox{root: root, lock: lock, slots: make(chan struct{}, 4)}, nil
}

func (s *releaseInbox) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.root.Close()
	_ = s.lock.Close()
}

func requestKey(key releaseRecord) string {
	id := key.Node + key.Principal + key.Site + key.Request
	if key.Namespace != "" {
		id += ":domain-handoff:" + key.Namespace
	}
	return hashBytes([]byte(id))
}

func syncDir(root *os.Root, name string) error {
	f, err := root.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func writeReceiptFile(root *os.Root, dir, name string, data []byte) error {
	tmp := dir + "/" + name + ".next"
	if err := root.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	if writeErr == nil {
		writeErr = f.Sync()
	}
	if err := errors.Join(writeErr, f.Close()); err != nil {
		return err
	}
	if err := root.Rename(tmp, dir+"/"+name); err != nil {
		return err
	}
	return syncDir(root, dir)
}

func loadInboxFile(root *os.Root, path string, max int64) ([]byte, error) {
	st, err := root.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > max {
		return nil, errInbox
	}
	f, err := root.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(b)) != st.Size() {
		return nil, errInbox
	}
	return b, nil
}

func (s *releaseInbox) record(dir string) (releaseRecord, error) {
	var rec releaseRecord
	info, err := s.root.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return rec, errReleaseMissing
	}
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return rec, errInbox
	}
	b, err := loadInboxFile(s.root, dir+"/receipt.json", 4096)
	if errors.Is(err, os.ErrNotExist) { // No accepted upload; create can resume.
		return rec, errReleaseMissing
	}
	if err != nil || decodeJSON(b, &rec) != nil || requestKey(rec) != dir ||
		!idPattern.MatchString(rec.Release) || !certPattern.MatchString(rec.Manifest) ||
		rec.Namespace != "" && !certPattern.MatchString(rec.Namespace) || rec.Delta != "" && !certPattern.MatchString(rec.Delta) ||
		rec.Bytes < 0 || rec.Bytes > maxPackageBytes+maxManifestBytes || rec.Blobs < 0 || rec.Blobs > maxReleaseFiles+2 ||
		(rec.State != "receiving" && rec.State != "verified" && rec.State != "canceled") {
		return rec, errInbox
	}
	return rec, nil
}

func (s *releaseInbox) boundRecord(key releaseRecord) (releaseRecord, error) {
	rec, err := s.record(requestKey(key))
	if err == nil && key.Namespace != "" && (rec.Namespace != key.Namespace || rec.Manifest != key.Manifest) {
		return releaseRecord{}, errConflict
	}
	return rec, err
}

func (s *releaseInbox) save(rec releaseRecord) error {
	b, err := json.Marshal(rec)
	if err != nil || writeReceiptFile(s.root, requestKey(rec), "receipt.json", b) != nil {
		return errInbox
	}
	return nil
}

func (s *releaseInbox) reserve(dir string, rec releaseRecord) ([]string, error) {
	root, err := s.root.Open(".")
	if err != nil {
		return nil, errInbox
	}
	defer root.Close()
	entries, err := root.ReadDir(inboxMaxReceipts + 2)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, errInbox
	}
	var bytes, principalBytes, receivingBytes int64
	var priorVerified []string
	count, blobs, open := 0, 0, 0
	for _, entry := range entries {
		if entry.Name() == "lock" || entry.Name() == dir {
			continue
		}
		count++
		if !entry.IsDir() || !certPattern.MatchString(entry.Name()) {
			return nil, errInbox
		}
		other, err := s.record(entry.Name())
		if errors.Is(err, errReleaseMissing) {
			continue
		}
		if err != nil {
			return nil, err
		}
		// Canceled with a pending cleanup still occupies quota.
		if other.State == "canceled" && other.Blobs == 0 {
			continue
		}
		bytes += other.Bytes
		// Verified packages and canceled uploads are already reflected in
		// filesystem free space. Keep a conservative reservation for uploads
		// that can still receive data.
		if other.State == "receiving" {
			receivingBytes += other.Bytes
		}
		blobs += other.Blobs
		open++
		if other.Principal == rec.Principal {
			principalBytes += other.Bytes
			if other.Site == rec.Site && other.Node == rec.Node && other.Namespace == rec.Namespace && other.State == "verified" {
				priorVerified = append(priorVerified, entry.Name())
			}
		}
	}
	space := AvailableDisk(s.root.Name())
	if count >= inboxMaxReceipts || open >= inboxMaxOpen || bytes+rec.Bytes > inboxMaxBytes ||
		principalBytes+rec.Bytes > principalMaxBytes || blobs+rec.Blobs > inboxMaxBlobs ||
		space == nil || *space < uint64(inboxMinFree+receivingBytes+rec.Bytes) {
		return nil, errCapacity
	}
	return priorVerified, nil
}

func (s *releaseInbox) begin(rec releaseRecord, manifest releaseManifest, authorize func() bool) (releaseReceipt, error) {
	return s.beginWithDelta(rec, manifest, nil, authorize)
}

func (s *releaseInbox) beginWithDelta(rec releaseRecord, manifest releaseManifest, delta *ReleaseDelta, authorize func() bool) (releaseReceipt, error) {
	blobs, size, ok := validateManifest(manifest)
	if !ok || delta != nil && !delta.valid(manifest, blobs) {
		return releaseReceipt{}, errInput
	}
	b, err := json.Marshal(manifest)
	if err != nil || len(b) > maxManifestBytes {
		return releaseReceipt{}, errInput
	}
	if delta != nil {
		intent, err := json.Marshal(delta)
		if err != nil {
			return releaseReceipt{}, errInput
		}
		rec.Delta = hashBytes(intent)
	}
	rec.Release, rec.Manifest, rec.State = manifest.ReleaseID, hashBytes(b), "receiving"
	rec.Bytes, rec.Blobs = size+int64(len(b)), len(blobs)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !authorize() {
		return releaseReceipt{}, errRevoked
	}
	dir := requestKey(rec)
	prior, err := s.record(dir)
	if err == nil {
		if prior.Manifest != rec.Manifest || prior.Delta != rec.Delta {
			return releaseReceipt{}, errConflict
		}
		return prior.releaseReceipt, nil
	}
	if err != errReleaseMissing {
		return releaseReceipt{}, err
	}
	priorVerified, err := s.reserve(dir, rec)
	if err != nil {
		return releaseReceipt{}, err
	}
	if err := s.root.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return releaseReceipt{}, errInbox
	}
	if syncDir(s.root, ".") != nil || writeReceiptFile(s.root, dir, "manifest.json", b) != nil || s.save(rec) != nil {
		return releaseReceipt{}, errInbox
	}
	if manifest.Runtime != nil {
		delete(blobs, manifest.Runtime.SHA256)
	}
	if manifest.SiteRuntime != nil {
		delete(blobs, manifest.SiteRuntime.ArchiveSHA256)
	}
	if delta == nil {
		s.reuseVerifiedBlobs(dir, priorVerified, blobs)
	}

	return rec.releaseReceipt, nil
}

// Reuse links only from already verified packages of the same site and
// machine principal. The new package is independently verified in full. A
// missing link or interrupted reuse simply leaves more bytes to upload.
func (s *releaseInbox) reuseVerifiedBlobs(target string, sources []string, wanted map[string]int64) {
	remaining := len(wanted)
	for _, source := range sources {
		if remaining == 0 {
			break
		}
		f, err := s.root.Open(source)
		if err != nil {
			continue
		}
		entries, _ := f.ReadDir(maxReleaseFiles + 4)
		f.Close()
		for _, entry := range entries {
			name := entry.Name()
			if entry.Type() != 0 || len(name) != 69 || name[:5] != "blob-" {
				continue
			}
			digest := name[5:]
			size, ok := wanted[digest]
			if !ok || size == 0 {
				continue
			}
			old := source + "/" + name
			st, err := s.root.Lstat(old)
			if err != nil || !st.Mode().IsRegular() || st.Size() != size {
				continue
			}
			dst := target + "/" + name
			if s.root.Link(old, dst) == nil {
				delete(wanted, digest)
				remaining--
			}
		}
	}
	_ = syncDir(s.root, target)
}

type privateBlobs struct{ Runtime, Archive string }

func (s *releaseInbox) blobList(dir, hash string) (map[string]int64, privateBlobs, error) {
	var m releaseManifest
	var private privateBlobs
	b, err := loadInboxFile(s.root, dir+"/manifest.json", maxManifestBytes)
	if err != nil || hashBytes(b) != hash || decodeJSON(b, &m) != nil {
		return nil, private, errInbox
	}
	blobs, _, ok := validateManifest(m)
	if !ok {
		return nil, private, errInbox
	}
	if m.Runtime != nil {
		private.Runtime = m.Runtime.SHA256
	}
	if m.SiteRuntime != nil {
		private.Archive = m.SiteRuntime.ArchiveSHA256
	}
	return blobs, private, nil
}

func releaseBlobName(digest string, private privateBlobs) string {
	if digest != "" && digest == private.Runtime {
		return "runtime-" + digest
	}
	if digest != "" && digest == private.Archive {
		return "engine-" + digest
	}
	return "blob-" + digest
}

type blobReceipt struct {
	releaseReceipt
	Digest string `json:"sha256"`
	Size   int64  `json:"size"`
	Offset int64  `json:"offset"`
}

func (s *releaseInbox) blob(rec releaseRecord, digest string, expect int64, chunk []byte, authorize func() bool) (blobReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !authorize() {
		return blobReceipt{}, errRevoked
	}
	dir := requestKey(rec)
	rec, err := s.boundRecord(rec)
	if err != nil {
		return blobReceipt{}, err
	}
	if rec.State == "canceled" || (chunk != nil && rec.State != "receiving") {
		return blobReceipt{}, errConflict
	}
	if rec.Manifest != s.cachedManifest {
		blobs, private, err := s.blobList(dir, rec.Manifest)
		if err != nil {
			return blobReceipt{}, err
		}
		s.cachedManifest, s.cachedBlobs, s.cachedPrivate = rec.Manifest, blobs, private
	}
	size, ok := s.cachedBlobs[digest]
	if !ok {
		return blobReceipt{}, errReleaseMissing
	}
	result := blobReceipt{releaseReceipt: rec.releaseReceipt, Digest: digest, Size: size}
	path := dir + "/" + releaseBlobName(digest, s.cachedPrivate)
	st, err := s.root.Lstat(path)
	if err == nil {
		if !st.Mode().IsRegular() || st.Size() > size {
			return blobReceipt{}, errInbox
		}
		result.Offset = st.Size()
	} else if !errors.Is(err, os.ErrNotExist) {
		return blobReceipt{}, errInbox
	}
	if chunk == nil {
		return result, nil
	}
	if expect != result.Offset {
		return result, errOffset
	}
	if int64(len(chunk)) > size-result.Offset {
		return blobReceipt{}, errInput
	}
	flags := os.O_WRONLY | os.O_APPEND
	newFile := st == nil
	if newFile {
		flags |= os.O_CREATE | os.O_EXCL
	}
	if !newFile && sharedBlob(st) {
		// A reused inode is immutable. If its size changed outside the
		// integration, detach this request and allow a clean resend.
		if s.root.Remove(path) != nil || syncDir(s.root, dir) != nil {
			return blobReceipt{}, errInbox
		}
		return blobReceipt{}, errDigest
	}

	f, err := s.root.OpenFile(path, flags, 0600)
	if err != nil {
		return blobReceipt{}, errInbox
	}
	_, err = f.Write(chunk)
	if err == nil {
		err = f.Sync()
	}
	if errors.Join(err, f.Close()) != nil || (newFile && syncDir(s.root, dir) != nil) {
		return blobReceipt{}, errInbox
	}
	result.Offset += int64(len(chunk))
	return result, nil
}

func (s *releaseInbox) finish(ctx context.Context, request releaseRecord, authorize func() bool) (releaseReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !authorize() {
		return releaseReceipt{}, errRevoked
	}
	dir := requestKey(request)
	rec, err := s.boundRecord(request)
	if err != nil || rec.State == "verified" {
		return rec.releaseReceipt, err
	}
	if rec.State != "receiving" {
		return releaseReceipt{}, errConflict
	}
	blobs, runtime, err := s.blobList(dir, rec.Manifest)
	if err != nil {
		return releaseReceipt{}, err
	}
	for digest, size := range blobs {
		if ctx.Err() != nil {
			return releaseReceipt{}, errInbox
		}
		if size == 0 { // The digest of the empty blob is checked at admission.
			continue
		}
		path := dir + "/" + releaseBlobName(digest, runtime)
		st, err := s.root.Lstat(path)
		if errors.Is(err, os.ErrNotExist) || (err == nil && st.Mode().IsRegular() && st.Size() < size) {
			return releaseReceipt{}, errIncomplete
		}
		if err != nil || !st.Mode().IsRegular() || st.Size() != size {
			return releaseReceipt{}, errInbox
		}
		f, err := s.root.Open(path)
		if err != nil {
			return releaseReceipt{}, errInbox
		}
		sum := sha256.New()
		n, err := io.Copy(sum, io.LimitReader(f, size+1))
		if errors.Join(err, f.Close()) != nil || n != size {
			return releaseReceipt{}, errInbox
		}
		if hex.EncodeToString(sum.Sum(nil)) != digest {
			// Drop only a fully received blob proven to be corrupt. The current
			// request stays receiving and the next GET reports an offset of zero.
			if s.root.Remove(path) != nil || syncDir(s.root, dir) != nil {
				return releaseReceipt{}, errInbox
			}
			return releaseReceipt{}, errDigest
		}
	}
	if ctx.Err() != nil {
		return releaseReceipt{}, errInbox
	}
	if !authorize() {
		return releaseReceipt{}, errRevoked
	}
	rec.State = "verified"
	return rec.releaseReceipt, s.save(rec)
}

func (s *releaseInbox) cancel(key releaseRecord, authorize func() bool) (releaseReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !authorize() {
		return releaseReceipt{}, errRevoked
	}
	dir := requestKey(key)
	rec, err := s.boundRecord(key)
	if err != nil {
		return releaseReceipt{}, err
	}
	rec.State = "canceled"
	if err := s.save(rec); err != nil {
		return releaseReceipt{}, err
	}
	f, err := s.root.Open(dir)
	if err != nil {
		return releaseReceipt{}, errInbox
	}
	entries, err := f.ReadDir(maxReleaseFiles + 54)
	_ = f.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return releaseReceipt{}, errInbox
	}
	if len(entries) > maxReleaseFiles+53 {
		return releaseReceipt{}, errInbox
	}
	for _, entry := range entries {
		name := entry.Name()
		if leader, digest, ok := strings.Cut(name, "-"); ok && (leader == "blob" || leader == "runtime" || leader == "engine") && certPattern.MatchString(digest) {
			if !entry.Type().IsRegular() || s.root.Remove(dir+"/"+name) != nil {
				return releaseReceipt{}, errInbox
			}
		}
	}
	if err := s.root.Remove(dir + "/manifest.json"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return releaseReceipt{}, errInbox
	}
	// The next receipt's directory fsync also commits the removals.
	rec.Bytes, rec.Blobs = 0, 0
	return rec.releaseReceipt, s.save(rec)
}
