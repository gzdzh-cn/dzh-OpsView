package saasintegration

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"

	"opsview/internal/saasruntime"
)

const (
	maxPackageBytes       = 512 << 20
	maxBlobBytes          = 8 << 20
	maxSiteRuntimeArchive = saasruntime.MaxSiteEngineArchive
	maxChunkBytes         = 1 << 20
	maxManifestBytes      = 8 << 20
	maxReleaseFiles       = 10000
)

type releaseFile struct {
	URL        string `json:"url"`
	Device     string `json:"device,omitempty"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	CDN        bool   `json:"cdn,omitempty"`
	CDNBinding string `json:"cdn_binding,omitempty"`
}

type releaseManifest struct {
	Schema       int                 `json:"schema"`
	ReleaseID    string              `json:"release_id"`
	SourceSHA256 string              `json:"source_sha256"`
	Files        []releaseFile       `json:"files"`
	Runtime      *RuntimeFile        `json:"runtime,omitempty"`
	SiteRuntime  *SiteRuntimeArchive `json:"site_runtime,omitempty"`
}

type SiteRuntimeArchive = saasruntime.SiteEngineArchive

// RuntimeFile has no route and cannot be returned as a static file. It shares
// only the transport's digest, size and resumable blob verification.
type RuntimeFile struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

func hashBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func decodeJSON(b []byte, value any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(value) != nil || d.Decode(new(any)) != io.EOF {
		return errors.New("invalid JSON")
	}
	return nil
}

// These are logical routes, never local filesystem paths. The only on-disk
// names taken from a package are validated hex blob digests.
func validReleaseURL(s string) bool {
	if len(s) == 0 || len(s) > 2048 || !utf8.ValidString(s) || !strings.HasPrefix(s, "/") ||
		strings.ContainsAny(s, "\\%?#") || (path.Clean(s) != s && path.Clean(s)+"/" != s) ||
		strings.Contains(s, "//") || strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) {
		return false
	}
	for _, p := range strings.Split(s, "/") {
		if strings.HasPrefix(p, ".") {
			return false
		}
	}
	return true
}

func validateManifest(m releaseManifest) (map[string]int64, int64, bool) {
	if (m.Schema < 1 || m.Schema > 5) || (m.Schema >= 2) != (m.Runtime != nil) || (m.Schema == 5) != (m.SiteRuntime != nil) ||
		!idPattern.MatchString(m.ReleaseID) || !certPattern.MatchString(m.SourceSHA256) || len(m.Files) < 2 || len(m.Files) > maxReleaseFiles {
		return nil, 0, false
	}
	blobs := make(map[string]int64, len(m.Files))
	var total, unique int64
	pc, mobile, cdn := false, false, false
	var last string
	for _, f := range m.Files {
		key := f.Device + ":" + f.URL
		if !validReleaseURL(f.URL) || key <= last ||
			(f.Device != "" && f.Device != "pc" && f.Device != "mobile") ||
			(f.Device == "" && strings.HasSuffix(f.URL, "/")) ||
			!certPattern.MatchString(f.SHA256) || f.Size < 0 || f.Size > maxBlobBytes ||
			(f.Size == 0 && (f.Device != "" || f.URL != "/robots.txt" || f.SHA256 != hashBytes(nil))) {
			return nil, 0, false
		}
		last = key
		total += f.Size
		if f.CDNBinding != "" && (!f.CDN || m.Schema < 4 || !certPattern.MatchString(f.CDNBinding)) {
			return nil, 0, false
		}
		if f.CDN {
			if m.Schema < 3 || m.Schema >= 4 && f.CDNBinding == "" || f.Device != "" || f.Size == 0 || !saasruntime.CDNAssetPath(f.URL) {
				return nil, 0, false
			}
			cdn = true
			continue
		}
		if previous, ok := blobs[f.SHA256]; ok && previous != f.Size {
			return nil, 0, false
		} else if !ok {
			blobs[f.SHA256] = f.Size
			unique += f.Size
		}
		pc = pc || (f.URL == "/" && f.Device == "pc")
		mobile = mobile || (f.URL == "/" && f.Device == "mobile")
	}
	if rt := m.Runtime; rt != nil {
		if !certPattern.MatchString(rt.SHA256) || rt.Size < 1 || rt.Size > maxBlobBytes {
			return nil, 0, false
		}
		for _, f := range m.Files {
			if f.SHA256 == rt.SHA256 {
				return nil, 0, false
			}
		}
		blobs[rt.SHA256] = rt.Size
		total += rt.Size
		unique += rt.Size
	}
	if archive := m.SiteRuntime; archive != nil {
		if !archive.Valid() || m.Runtime.SHA256 == archive.ArchiveSHA256 {
			return nil, 0, false
		}
		for _, file := range m.Files {
			if file.SHA256 == archive.ArchiveSHA256 {
				return nil, 0, false
			}
		}
		blobs[archive.ArchiveSHA256] = archive.ArchiveBytes
		total += archive.ArchiveBytes
		unique += archive.ArchiveBytes
	}
	return blobs, unique, pc && mobile && (m.Schema != 3 || cdn) && total <= maxPackageBytes
}
