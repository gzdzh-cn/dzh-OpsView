package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
)

var saasDomainURL = regexp.MustCompile(`(?i)(?:https?:)?(?://|\\/\\/)[a-z0-9.-]+(?::[0-9]+)?`)
var errSaaSDomainDerivation = errors.New("domain candidate is not derived from the current published version")

// Match the SaaS sealed-release copier: replace only exact URL authorities
// in published textual routes. Do not rewrite subdomains, credentials, host
// substrings, a URL embedded in another path, or binary file bytes.
func saasRewriteDomain(data []byte, old, target string) []byte {
	var out bytes.Buffer
	offset := 0
	for _, span := range saasDomainURL.FindAllIndex(data, -1) {
		at, end := span[0], span[1]
		if end < len(data) && strings.ContainsRune("@%_:", rune(data[end])) ||
			at > 0 && strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-.%_:/", rune(data[at-1])) {
			continue
		}
		part := string(data[at:end])
		hostStart := strings.LastIndex(part, "/") + 1
		authority := part[hostStart:]
		host, port := authority, ""
		if strings.Contains(authority, ":") {
			var err error
			host, port, err = net.SplitHostPort(authority)
			n, numErr := strconv.Atoi(port)
			if err != nil || numErr != nil || n < 1 || n > 65535 {
				continue
			}
		}
		if !strings.EqualFold(host, old) {
			continue
		}
		out.Write(data[offset : at+hostStart])
		out.WriteString(target)
		if port != "" {
			out.WriteByte(':')
			out.WriteString(port)
		}
		offset = end
	}
	if offset == 0 {
		return data
	}
	out.Write(data[offset:])
	return out.Bytes()
}

var saasManagedDownload = regexp.MustCompile(`^/uploads/files/[0-9]{8}/[a-f0-9]{32}\.(pdf|txt|csv|docx|xlsx|pptx)$`)

func saasRewriteDomainRoute(f saasintegration.StaticFile) bool {
	if f.Device != "" {
		return true
	}
	if saasManagedDownload.MatchString(f.URL) {
		return false
	}
	// Keep the same attachment boundary as the SaaS copier. robots.txt is
	// generated routing metadata, but a .txt under a legacy resource root is a download.
	top, _, nested := strings.Cut(strings.TrimPrefix(f.URL, "/"), "/")
	if nested && strings.EqualFold(path.Ext(f.URL), ".txt") &&
		slices.Contains([]string{"assets", "css", "files", "fonts", "images", "img", "inc", "js", "media", "static"}, top) {
		return false
	}
	switch strings.ToLower(path.Ext(f.URL)) {
	case ".html", ".htm", ".css", ".js", ".mjs", ".xml", ".txt", ".svg", ".json", ".webmanifest":
		return true
	}
	return false
}

func saasRewriteDomainCatalog(c *saasruntime.SearchCatalog, old, target string) {
	if c == nil {
		return
	}
	for device, view := range c.Devices {
		view.Shell = string(saasRewriteDomain([]byte(view.Shell), old, target))
		view.Empty = string(saasRewriteDomain([]byte(view.Empty), old, target))
		for i := range view.Documents {
			doc := &view.Documents[i]
			doc.HTML = string(saasRewriteDomain([]byte(doc.HTML), old, target))
		}
		c.Devices[device] = view
	}
}

// Both versions have been digest checked by the caller. The new sealed
// package must have the same logical URLs, unchanged media bytes and
// unchanged runtime semantics. It may only change exact old-domain URLs,
// including URL links in published search result HTML, and the release ID.
func saasVerifyDomainDerivation(ctx context.Context, original *os.Root, originalManifest string, source, target saasLayout,
	originalDefinition, targetDefinition saasruntime.Definition, oldDomain, newDomain string) error {
	rejected := errSaaSDomainDerivation
	if len(source.Files) != len(target.Files) || source.Release == target.Release ||
		originalDefinition.Release != source.Release || targetDefinition.Release != target.Release ||
		source.Runtime == nil || target.Runtime == nil || oldDomain == "" || newDomain == "" || oldDomain == newDomain {
		return rejected
	}
	targetFiles := make(map[string]saasintegration.StaticFile, len(target.Files))
	for _, f := range target.Files {
		targetFiles[f.Device+":"+f.URL] = f
	}
	for _, f := range source.Files {
		if err := ctx.Err(); err != nil {
			return err
		}
		next, ok := targetFiles[f.Device+":"+f.URL]
		if !ok {
			return rejected
		}
		if !saasRewriteDomainRoute(f) {
			if f.SHA256 != next.SHA256 || f.Size != next.Size {
				return rejected
			}
			continue
		}
		b, err := saasRead(original, "versions/"+originalManifest+"/"+f.SHA256, f.Size)
		if err != nil || int64(len(b)) != f.Size || saasHash(b) != f.SHA256 {
			return rejected
		}
		updated := saasRewriteDomain(b, oldDomain, newDomain)
		if int64(len(updated)) != next.Size || saasHash(updated) != next.SHA256 {
			return rejected
		}
	}
	if search := originalDefinition.Search; search != nil {
		saasRewriteDomainCatalog(search.Default, oldDomain, newDomain)
		for _, catalog := range search.Languages {
			saasRewriteDomainCatalog(catalog, oldDomain, newDomain)
		}
	}
	originalDefinition.Release = targetDefinition.Release
	old, err := json.Marshal(originalDefinition)
	if err != nil {
		return err
	}
	actual, err := json.Marshal(targetDefinition)
	if err != nil {
		return err
	}
	if !bytes.Equal(old, actual) {
		return rejected
	}
	return ctx.Err()
}
