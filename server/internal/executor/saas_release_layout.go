package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
)

var (
	saasID     = regexp.MustCompile(`^[a-f0-9]{32}$`)
	saasDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)
	// A logical URL must be representable without Nginx metacharacters.
	saasRoute      = regexp.MustCompile(`^/[A-Za-z0-9_./()~+@-]*$`)
	saasConfigRoot = regexp.MustCompile(`^/[A-Za-z0-9_./-]+$`)
)

const siteEngineArchiveName = "site-engine.tar"

type saasLayout struct {
	ExplicitAssetDelivery bool `json:",omitempty"`
	Files                 []saasintegration.StaticFile
	Runtime               *saasintegration.RuntimeFile        `json:",omitempty"`
	Release               string                              `json:",omitempty"`
	SiteRuntime           *saasintegration.SiteRuntimeArchive `json:",omitempty"`
}

func (layout saasLayout) livePages() bool {
	return layout.SiteRuntime != nil && layout.SiteRuntime.PageMode == "pseudostatic"
}

func saasHash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func saasContentType(file saasintegration.StaticFile) (string, bool) {
	if file.Device != "" {
		return "text/html; charset=utf-8", file.Device == "pc" || file.Device == "mobile"
	}
	ext := strings.ToLower(path.Ext(file.URL))
	switch ext {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".avif", ".bmp", ".tif", ".tiff", ".cur",
		".css", ".js", ".mjs", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".txt", ".xml", ".webmanifest",
		".mp4", ".m4v", ".mov", ".m4a", ".webm", ".mp3", ".ogg", ".ogv", ".vtt", ".wav",
		".pdf", ".doc", ".docx", ".xls", ".xlsx", ".zip", ".csv", ".pptx":
		kind := mime.TypeByExtension(ext)
		if kind == "" {
			kind = "application/octet-stream"
		}
		return kind, true
	}
	return "", false
}

func validateSaaSLayout(layout saasLayout) bool {
	if layout.SiteRuntime != nil && (layout.Runtime == nil || !layout.SiteRuntime.Valid()) {
		return false
	}
	if layout.Runtime != nil {
		if !saasID.MatchString(layout.Release) || !saasDigest.MatchString(layout.Runtime.SHA256) || layout.Runtime.Size < 1 || layout.Runtime.Size > 8<<20 {
			return false
		}
	} else if layout.Release != "" {
		return false
	}
	byRoute := map[string]bool{}
	homes := map[string]bool{}
	for _, f := range layout.Files {
		if layout.Runtime != nil && (layout.Runtime.SHA256 == f.SHA256 || f.URL == "/__site" || strings.HasPrefix(f.URL, "/__site/") || f.URL == "/index.php") {
			return false
		}
		if f.CDN && (layout.Runtime == nil || f.Device != "" || f.Size == 0 || !saasruntime.CDNAssetPath(f.URL)) ||
			f.CDNBinding != "" && (!f.CDN || !saasDigest.MatchString(f.CDNBinding)) {
			return false
		}
		_, valid := saasContentType(f)
		if !valid || !saasRoute.MatchString(f.URL) || (path.Clean(f.URL) != f.URL && path.Clean(f.URL)+"/" != f.URL) ||
			len(f.URL) > 2048 || strings.Contains(f.URL, "//") || strings.Contains(f.URL, "/.") ||
			!saasDigest.MatchString(f.SHA256) || f.Size < 0 || f.Size > 8<<20 || byRoute[f.Device+":"+f.URL] {
			return false
		}
		for _, reserved := range []string{"/api", "/platform", "/tenant", "/site", "/__opsview"} {
			if f.URL == reserved || strings.HasPrefix(f.URL, reserved+"/") {
				return false
			}
		}
		byRoute[f.Device+":"+f.URL] = true
		if f.URL == "/" {
			homes[f.Device] = true
		}
	}
	for _, f := range layout.Files {
		if f.Device != "" && byRoute[":"+f.URL] {
			return false
		}
	}
	return len(layout.Files) <= 10000 && homes["pc"] && homes["mobile"]
}

func saasWriteNew(root *os.Root, name string, mode os.FileMode, copy func(io.Writer) error) error {
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	err = copy(f)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

func saasAtomic(root *os.Root, name string, mode os.FileMode, data []byte) error {
	tmp := name + ".next"
	if err := root.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := saasWriteNew(root, tmp, mode, func(w io.Writer) error { _, err := w.Write(data); return err }); err != nil {
		return err
	}
	if err := root.Rename(tmp, name); err != nil {
		return err
	}
	return saasSyncDir(root, filepath.Dir(name))
}

func saasSyncDir(root *os.Root, name string) error {
	f, err := root.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func saasRead(root *os.Root, name string, max int64) ([]byte, error) {
	st, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > max {
		return nil, errors.New("invalid release state file")
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(st, actual) {
		return nil, errors.New("release state file changed")
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(b)) != st.Size() {
		return nil, errors.New("release state file changed")
	}
	return b, nil
}

func saasLoadLayout(site *os.Root, manifest string) (saasLayout, error) {
	var layout saasLayout
	if !saasDigest.MatchString(manifest) {
		return layout, errors.New("invalid package reference")
	}
	st, err := site.Lstat("versions/" + manifest)
	if err != nil {
		return layout, err
	}
	if !st.IsDir() || st.Mode()&0022 != 0 {
		return layout, errors.New("invalid package directory")
	}
	raw, err := saasRead(site, "versions/"+manifest+"/routes.json", 8<<20)
	if err != nil {
		return layout, err
	}
	if json.Unmarshal(raw, &layout) != nil || !validateSaaSLayout(layout) {
		return layout, errors.New("invalid package layout")
	}
	return layout, nil
}

// Recheck the entire stored version before using it for a switch or rollback.
// An HTTP probe covers representative routes and cannot detect every missing blob.
func saasCheckVersion(ctx context.Context, site *os.Root, manifest string, layout saasLayout) error {
	dir, err := site.OpenRoot("versions/" + manifest)
	if err != nil {
		return err
	}
	defer dir.Close()
	seen := make(map[string]int64)
	buffer := make([]byte, 64<<10)
	digest := sha256.New()
	for _, f := range layout.Files {
		if f.CDN {
			continue
		}
		if size, ok := seen[f.SHA256]; ok {
			if f.Size != size {
				return errors.New("inconsistent blob size")
			}
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		digest.Reset()
		if err := saasCopyStoredFile(ctx, dir, f.SHA256, f.Size, digest, buffer); err != nil {
			return errors.Join(errors.New("stored release blob changed"), err)
		}
		if hex.EncodeToString(digest.Sum(nil)) != f.SHA256 {
			return errors.New("stored release blob changed")
		}
		seen[f.SHA256] = f.Size
	}
	if layout.SiteRuntime != nil {
		scope := *layout.SiteRuntime
		digest.Reset()
		if err := saasCopyStoredFile(ctx, dir, siteEngineArchiveName, scope.ArchiveBytes, digest, buffer); err != nil {
			return err
		}
		if hex.EncodeToString(digest.Sum(nil)) != scope.ArchiveSHA256 {
			return errors.New("stored site engine archive digest mismatch")
		}
	}
	if layout.Runtime != nil {
		raw, err := saasRead(dir, "runtime.json", layout.Runtime.Size)
		if err != nil || int64(len(raw)) != layout.Runtime.Size || saasHash(raw) != layout.Runtime.SHA256 {
			return errors.New("stored runtime definition changed")
		}
	}
	return nil
}

func saasCopyStoredFile(ctx context.Context, root *os.Root, name string, size int64, destination io.Writer, buffer []byte) error {
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() != size {
		return errors.New("invalid stored release file")
	}
	file, err := root.Open(name)
	if err != nil {
		return err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return errors.New("stored release file changed")
	}
	reader := &contextReader{ctx: ctx, r: io.LimitReader(file, size+1)}
	n, err := io.CopyBuffer(destination, reader, buffer)
	if err != nil {
		return err
	}
	if n != size {
		return errors.New("stored release file size changed")
	}
	return nil
}

func saasBuildLayout(ctx context.Context, site *os.Root, panelPath string, ref saasintegration.LocalPackage, acceptRuntime bool) (saasLayout, error) {
	pkg, inbox, err := saasintegration.OpenLocalPackage(panelPath, ref)
	if err != nil {
		return saasLayout{}, err
	}
	defer inbox.Close()
	layout := saasLayout{Files: pkg.Files, Runtime: pkg.Runtime, SiteRuntime: pkg.SiteRuntime, ExplicitAssetDelivery: pkg.ExplicitAssetDelivery}
	if pkg.Runtime != nil {
		if !acceptRuntime {
			return saasLayout{}, errors.New("test activation does not support the managed runtime package")
		}
		layout.Release = pkg.Release
	}
	if !validateSaaSLayout(layout) {
		return saasLayout{}, errors.New("unsupported static route")
	}
	final := "versions/" + ref.Manifest
	if prev, e := saasLoadLayout(site, ref.Manifest); e == nil {
		a, _ := json.Marshal(layout)
		b, _ := json.Marshal(prev)
		if string(a) != string(b) {
			return saasLayout{}, errors.New("release layout changed")
		}
		return prev, nil
	} else if !errors.Is(e, os.ErrNotExist) {
		return saasLayout{}, e
	}
	tmp := final + ".next"
	if err := site.RemoveAll(tmp); err != nil {
		return saasLayout{}, err
	}
	if err := site.Mkdir(tmp, 0700); err != nil {
		return saasLayout{}, err
	}
	defer site.RemoveAll(tmp)
	dir, err := site.OpenRoot(tmp)
	if err != nil {
		return saasLayout{}, err
	}
	defer dir.Close()
	seen := map[string]bool{}
	for _, f := range pkg.Files {
		if f.CDN {
			continue
		}
		if ctx.Err() != nil {
			return saasLayout{}, ctx.Err()
		}
		if seen[f.SHA256] {
			continue
		}
		if err := saasWriteNew(dir, f.SHA256, 0444, func(w io.Writer) error { return saasintegration.CopyVerifiedBlob(inbox, w, f) }); err != nil {
			return saasLayout{}, err
		}
		seen[f.SHA256] = true
	}
	if rt := pkg.Runtime; rt != nil {
		if err := saasWriteNew(dir, "runtime.json", 0600, func(w io.Writer) error {
			return saasintegration.CopyVerifiedRuntime(inbox, w, *rt)
		}); err != nil {
			return saasLayout{}, err
		}
		raw, err := saasRead(dir, "runtime.json", rt.Size)
		if err != nil || saasHash(raw) != rt.SHA256 {
			return saasLayout{}, errors.New("candidate runtime bundle changed")
		}
		if _, err := layout.decodeRuntime(raw, ref.Site); err != nil {
			return saasLayout{}, err
		}
	}
	if engine := pkg.SiteRuntime; engine != nil {
		if err := saasWriteNew(dir, siteEngineArchiveName, 0600, func(w io.Writer) error {
			return saasintegration.CopyVerifiedSiteRuntime(inbox, w, *engine)
		}); err != nil {
			return saasLayout{}, err
		}
	}
	data, err := json.Marshal(layout)
	if err != nil {
		return saasLayout{}, err
	}
	if err := saasAtomic(dir, "routes.json", 0600, data); err != nil {
		return saasLayout{}, err
	}
	if err := dir.Chmod(".", 0711); err != nil {
		return saasLayout{}, err
	}
	if err := saasSyncDir(dir, "."); err != nil {
		return saasLayout{}, err
	}
	if err := site.Rename(tmp, final); err != nil {
		return saasLayout{}, err
	}
	return layout, saasSyncDir(site, "versions")
}

func (l saasLayout) decodeRuntime(raw []byte, site string) (saasruntime.Definition, error) {
	pages := make(map[string]bool, len(l.Files))
	for _, f := range l.Files {
		if f.Device != "" {
			pages[f.Device+":"+f.URL] = true
		}
	}
	return saasruntime.DecodeDefinition(raw, site, l.Release, func(route, device string) bool { return pages[device+":"+route] })
}

func (l saasLayout) config(base, host string, port int, site, revision string, candidate bool) ([]byte, error) {
	if !saasConfigRoot.MatchString(base) || !saasID.MatchString(site) || !saasID.MatchString(revision) ||
		port < 1024 || port > 65535 || host != saasTestHost(site, revision, candidate) || !validateSaaSLayout(l) {
		return nil, errors.New("invalid static ingress")
	}
	return l.staticIngress(base, host, net.JoinHostPort("127.0.0.1", fmt.Sprint(port)), strings.ReplaceAll(host, ".", "[.]")+fmt.Sprintf("(:%d)?", port), revision, "", nil, nil)
}

// listen and authority are assembled by the executor from fixed local
// addresses; callers never supply Nginx directives or a listen address.
func (l saasLayout) staticIngress(base, host, listen, authority, revision, runtimeSocket string, runtimeRoutes []string, managed *saasManagedIngress) ([]byte, error) {
	versionedCDN := l.ExplicitAssetDelivery
	for _, file := range l.Files {
		versionedCDN = versionedCDN || file.CDNBinding != ""
	}

	dynamic := map[string]bool{}
	for _, u := range runtimeRoutes {
		if !saasRoute.MatchString(u) {
			return nil, errors.New("invalid dynamic release route")
		}
		dynamic[u] = true
	}
	if runtimeSocket != "" && (!saasConfigRoot.MatchString(runtimeSocket) || len(dynamic) == 0 || len(dynamic) > 20) {
		return nil, errors.New("invalid dynamic release socket")
	}
	byRoute := map[string]map[string]saasintegration.StaticFile{}
	var routes []string
	for _, f := range l.Files {
		if byRoute[f.URL] == nil {
			byRoute[f.URL] = map[string]saasintegration.StaticFile{}
			routes = append(routes, f.URL)
		}
		byRoute[f.URL][f.Device] = f
	}
	sort.Strings(routes)
	var out strings.Builder
	// Use a short variable unique to this server without changing the
	// instance's variables_hash settings. The map selects between two
	// digests set in the location; no location-level 'if' changes modules.
	selectFile := "$sr_" + saasHash([]byte(host))[:26]
	deviceFiles := false
	fmt.Fprintf(&out, "server { listen %s; server_name %s;\n", listen, host)
	if managed != nil && managed.certDir != "" {
		if managed.ipv6Port != 0 {
			fmt.Fprintf(&out, "listen [::]:%d ssl;\n", managed.ipv6Port)
		}
		fmt.Fprintf(&out, "ssl_certificate %s/cert/fullchain.pem;\nssl_certificate_key %s/cert/key.pem;\nssl_protocols TLSv1.2 TLSv1.3;\n", managed.certDir, managed.certDir)
		if managed.http2 {
			out.WriteString("http2 on;\n")
		}
		out.WriteString("gzip on;\ngzip_vary on;\ngzip_min_length 1024;\ngzip_types text/css text/javascript application/javascript;\n")
	}
	// $host alone falls back to the first server name for HTTP/1.0
	// requests without Host and may prefer the request-line authority.
	fmt.Fprintf(&out, "if ($http_host !~* \"^%s$\") { return 404; }\n", authority)
	fmt.Fprintf(&out, "if ($host != %s) { return 404; }\n", host)
	out.WriteString("if ($request_uri ~ \"^(?:[^?]*%|[^?]*/[.][.]?(?:/|[?]|$))\") { return 404; }\n")

	fmt.Fprintf(&out, "add_header X-OpsView-Revision %s;\nadd_header Cache-Control no-store always;\nadd_header Vary User-Agent always;\nadd_header X-Content-Type-Options nosniff always;\n", revision)
	out.WriteString("merge_slashes off;\nautoindex off;\ntypes {}\n")
	livePages := l.livePages() && runtimeSocket != "" && managed != nil && managed.cdnRoutes
	if !livePages {
		out.WriteString("location / { return 404; }\n")
	}
	var assetProxy string
	if runtimeSocket != "" {
		upstreamHost := "$http_host"
		if managed != nil {
			upstreamHost = managed.authority
		}
		proxyBase := " client_max_body_size 96k; proxy_pass http://unix:" + runtimeSocket + "; proxy_set_header Host " + upstreamHost + "; proxy_set_header X-OpsView-Visitor-IP $remote_addr; proxy_set_header Connection close;"
		proxy := proxyBase + ` proxy_set_header X-OpsView-CDN-Route ""; `
		assetProxy = proxyBase + " proxy_set_header X-OpsView-CDN-Route 1;"
		if livePages {
			fmt.Fprintf(&out, "location / {%s }\n", proxy)
			fmt.Fprintf(&out, "location ^~ /uploads/images/ {%s }\n", assetProxy)
		}
		fmt.Fprintf(&out, "location ^~ /__site/forms/ {%s }\n", proxy)
		for _, u := range runtimeRoutes {
			fmt.Fprintf(&out, "location = %q {%s }\n", u, proxy)
		}
		if managed != nil {
			out.WriteString("location /__opsview/ { return 404; }\n")
			if managed.cdnRoutes {
				fmt.Fprintf(&out, "location ~ \"^/__opsview/cdn-origin/([a-f0-9]{64})$\" { internal; alias %s/$1; }\n", base)
			}
			fmt.Fprintf(&out, "location = /__opsview/permit { internal; proxy_method GET; proxy_pass_request_body off; proxy_set_header Content-Length \"\"; proxy_set_header Host %s; proxy_pass http://unix:%s; }\n", upstreamHost, runtimeSocket)
			fmt.Fprintf(&out, "location @saas_policy {%s }\n", proxy)
			fmt.Fprintf(&out, "location = /__site/expired {%s }\n", proxy)
		}
	}
	for _, u := range routes {
		if dynamic[u] {
			continue
		}
		entries := byRoute[u]
		f, asset := entries[""]
		if livePages && (!asset || strings.HasPrefix(u, "/uploads/images/")) {
			continue
		}
		if !asset {
			f = entries["pc"]
			if f.Device == "" {
				f = entries["mobile"]
			}
		}
		if f.CDN && assetProxy == "" {
			return nil, errors.New("CDN route requires the site runtime")
		}
		if asset && assetProxy != "" && (f.CDN || managed != nil && managed.cdnRoutes && !versionedCDN && saasruntime.CDNAssetPath(u)) {
			fmt.Fprintf(&out, "location = %q { if ($request_method !~ \"^(GET|HEAD)$\") { return 405; } %s }\n", u, assetProxy)
			continue
		}
		kind, _ := saasContentType(f)
		media, utf8 := strings.CutSuffix(kind, "; charset=utf-8")
		fmt.Fprintf(&out, "location = %q { default_type %q; ", u, media)
		if utf8 {
			out.WriteString("charset utf-8; charset_types *; ")
		}
		if managed != nil {
			out.WriteString("if ($request_method !~ \"^(GET|HEAD)$\") { return 405; } auth_request /__opsview/permit; error_page 403 = @saas_policy; ")
		}
		if asset {
			fmt.Fprintf(&out, "alias %s/%s; ", base, f.SHA256)
		} else {
			// The map only chooses a fixed digest or yields a 404. There is no
			// user input in the filesystem location and no fallback to disk.
			deviceFiles = true
			pc, mobile := "none", "none"
			if entry, ok := entries["pc"]; ok {
				pc = entry.SHA256
			}
			if entry, ok := entries["mobile"]; ok {
				mobile = entry.SHA256
			}
			fmt.Fprintf(&out, "set $saas_pc %s; set $saas_mobile %s; root %s; try_files /%s =404; ", pc, mobile, base, selectFile)
		}
		out.WriteString("limit_except GET { deny all; } }\n")
	}
	out.WriteString("}\n")
	if deviceFiles {
		fmt.Fprintf(&out, "map $http_user_agent %s { default $saas_pc; ~*(mobile|android|iphone) $saas_mobile; }\n", selectFile)
	}
	return []byte(out.String()), nil
}

func saasTestHost(site, revision string, candidate bool) string {
	// Both hosts can be installed at once without enlarging the default
	// server_names_hash_bucket_size.
	if candidate {
		return "c-" + saasHash([]byte(site + revision))[:32] + ".s.invalid"
	}
	return site + ".s.invalid"
}

func saasCheckCDN(ctx context.Context, site string, layout saasLayout) error {
	var refs []saasruntime.CDNReference
	for _, f := range layout.Files {
		if f.CDN {
			refs = append(refs, saasruntime.CDNReference{Route: f.URL, Digest: f.SHA256, Binding: f.CDNBinding, Size: f.Size})
		}
	}
	return saasruntime.CheckCDNReferences(ctx, site, refs)
}

func copyStoredSiteEngine(ctx context.Context, root *os.Root, destination io.Writer, scope saasintegration.SiteRuntimeArchive) error {
	digest := sha256.New()
	if err := saasCopyStoredFile(ctx, root, siteEngineArchiveName, scope.ArchiveBytes, io.MultiWriter(destination, digest), nil); err != nil {
		return err
	}
	if hex.EncodeToString(digest.Sum(nil)) != scope.ArchiveSHA256 {
		return errors.New("stored site engine archive digest mismatch")
	}
	return nil
}
