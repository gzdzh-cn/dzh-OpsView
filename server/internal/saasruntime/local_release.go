package saasruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type LocalRelease struct {
	explicitAssetDelivery bool
	root                  *os.Root
	store                 *MessageStore
	messages              *MessageStore
	platform              *platformPublic
	engine                *siteEngine
	pageMode              string
	base                  string
	manifest              string
	scheme                string
	authority             *LocalAuthorityTransition
	definition            Definition
	files                 map[string]localFile
	active                atomic.Pointer[Runtime]
	mu                    sync.Mutex
	policyVersion         uint64
	policyDigest          string
	aliasDigest           string
	primaryPolicy         AccessPolicy
	cdn                   localCDN
}

type LocalRegistration struct {
	Schema       int                       `json:"schema"`
	Site         string                    `json:"site_id"`
	Release      string                    `json:"release_id"`
	Manifest     string                    `json:"manifest_sha256"`
	Routes       string                    `json:"routes_sha256"`
	Definition   string                    `json:"definition_sha256"`
	PublicScheme string                    `json:"public_scheme"`
	Authority    *LocalAuthorityTransition `json:"authority_transition,omitempty"`
}

// LocalAuthorityTransition is written by the executor into the protected
// version registration. It lets that version start on the new authority
// while the live version still uses the existing shared access policy.
type LocalAuthorityTransition struct {
	Previous string `json:"previous"`
	Current  string `json:"current"`
}

var localAuthorityLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func validLocalDomain(value string) bool {
	if len(value) > 253 || !strings.Contains(value, ".") {
		return false
	}
	if _, err := netip.ParseAddr(value); err == nil {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if !localAuthorityLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func (t LocalAuthorityTransition) Valid() bool {
	return t.Previous != t.Current && validLocalDomain(t.Previous) && validLocalDomain(t.Current)
}

func (t LocalAuthorityTransition) apply(policy AccessPolicy) (AccessPolicy, error) {
	if !t.Valid() || len(policy.Authorities) != 1 || policy.Authorities[0] != t.Previous && policy.Authorities[0] != t.Current {
		return AccessPolicy{}, errors.New("local site policy authority does not match release registration")
	}
	policy.Authorities = []string{t.Current}
	return policy, nil
}

type LocalPolicy struct {
	Version uint64       `json:"version"`
	Policy  AccessPolicy `json:"policy"`
}

// LocalDiagnostic contains no message content or visitor information. It is
// only served on the version's private Unix socket, never on the public host.
type LocalDiagnostic struct {
	Site            string `json:"site_id"`
	Release         string `json:"release_id"`
	Manifest        string `json:"manifest_sha256"`
	Policy          string `json:"policy"`
	PolicyVersion   uint64 `json:"policy_version"`
	PolicyDigest    string `json:"policy_sha256"`
	AliasDigest     string `json:"aliases_sha256,omitempty"`
	PendingMessages *int   `json:"pending_messages,omitempty"`
}

type localFile struct {
	URL, Device, SHA256 string
	Size                int64
	CDN                 bool
	CDNBinding          string `json:"cdn_binding,omitempty"`
}

type localFileList struct {
	ExplicitAssetDelivery bool `json:",omitempty"`
	Files                 []localFile
	Release               string
	SiteRuntime           *SiteEngineArchive
	Runtime               *struct {
		SHA256 string
		Size   int64
	}
}

// OpenLocalRelease pins the process to one installed revision. Node control
// writes the protected registration and policy files; the runtime makes no
// requests to OpsView or SaaS to start or handle visits.
func OpenLocalRelease(ctx context.Context, siteDirectory, manifest string) (*LocalRelease, error) {
	return OpenLocalReleaseWithMessages(ctx, siteDirectory, manifest, nil)
}

// OpenLocalReleaseWithMessages keeps counters, search limits and access
// state local even when the operator has selected a dedicated message store.
func OpenLocalReleaseWithMessages(ctx context.Context, siteDirectory, manifest string, open MessageStoreOpener) (*LocalRelease, error) {
	return OpenLocalReleaseWithPlatform(ctx, siteDirectory, manifest, open, nil)
}

func OpenLocalReleaseWithPlatform(ctx context.Context, siteDirectory, manifest string, open MessageStoreOpener, relay func() (MessageRelayConfig, error)) (*LocalRelease, error) {
	if !filepath.IsAbs(siteDirectory) || filepath.Clean(siteDirectory) != siteDirectory || !hashPattern.MatchString(manifest) {
		return nil, errors.New("invalid local release directory or digest")
	}
	before, err := os.Lstat(siteDirectory)
	if err != nil || !before.IsDir() || before.Mode().Perm()&0022 != 0 {
		return nil, errors.New("unprotected local site directory")
	}
	root, err := os.OpenRoot(siteDirectory)
	if err != nil {
		return nil, err
	}
	r := &LocalRelease{root: root, base: "versions/" + manifest, manifest: manifest}
	fail := func(err error) (*LocalRelease, error) { _ = r.Close(); return nil, err }
	if actual, err := root.Stat("."); err != nil || !os.SameFile(before, actual) {
		return fail(errors.New("local site directory changed"))
	}
	for _, dir := range []string{".", "versions", r.base, "state", "registrations"} {
		listed, err := root.Lstat(dir)
		if err != nil || !listed.IsDir() || listed.Mode().Perm()&0022 != 0 || dir == "state" && listed.Mode().Perm() != 0700 {
			return fail(fmt.Errorf("unprotected local release directory %s: %w", dir, errors.Join(err, errors.New("invalid directory permissions"))))
		}
	}
	raw, err := readLocalFile(root, "registrations/"+manifest+".json", 8192, true)
	var registration LocalRegistration
	if err != nil || strictLocalJSON(raw, &registration) != nil || !idPattern.MatchString(registration.Site) || !idPattern.MatchString(registration.Release) ||
		registration.Schema != 1 || registration.Manifest != manifest || !hashPattern.MatchString(registration.Routes) || !hashPattern.MatchString(registration.Definition) ||
		(registration.PublicScheme != "http" && registration.PublicScheme != "https") ||
		(registration.Authority != nil && (registration.PublicScheme != "https" || !registration.Authority.Valid())) {
		return fail(errors.New("invalid local release registration"))
	}
	r.scheme, r.authority = registration.PublicScheme, registration.Authority
	raw, err = readLocalFile(root, r.base+"/routes.json", 8<<20, true)
	var list localFileList
	if err != nil || hash(raw) != registration.Routes || strictLocalJSON(raw, &list) != nil ||
		list.Release != registration.Release || list.Runtime == nil || list.Runtime.SHA256 != registration.Definition || list.Runtime.Size < 1 || list.Runtime.Size > 8<<20 ||
		len(list.Files) < 2 || len(list.Files) > 10000 {
		return fail(errors.New("invalid local route registration"))
	}
	r.explicitAssetDelivery = list.ExplicitAssetDelivery
	r.files = make(map[string]localFile, len(list.Files))
	for _, file := range list.Files {
		key := file.Device + ":" + file.URL
		if file.Device != "" && file.Device != "pc" && file.Device != "mobile" ||
			!validCatalogURL(file.URL) || !hashPattern.MatchString(file.SHA256) || file.Size < 0 || file.Size > 8<<20 || r.files[key].URL != "" {
			return fail(errors.New("invalid local route file"))
		}
		if file.CDN && (file.Device != "" || file.Size == 0 || !CDNAssetPath(file.URL)) ||
			file.CDNBinding != "" && (!file.CDN || !hashPattern.MatchString(file.CDNBinding)) {
			return fail(errors.New("invalid CDN route"))
		}
		r.files[key] = file
	}
	hasPage := func(url, device string) bool { return r.files[device+":"+url].URL != "" }
	if !hasPage("/", "pc") || !hasPage("/", "mobile") {
		return fail(errors.New("local release missing device home"))
	}
	body, err := readLocalFile(root, r.base+"/runtime.json", list.Runtime.Size, true)
	if err != nil || int64(len(body)) != list.Runtime.Size || hash(body) != registration.Definition {
		return fail(errors.New("local runtime definition failed byte verification"))
	}
	r.definition, err = DecodeDefinition(body, registration.Site, registration.Release, hasPage)
	if err != nil {
		return fail(err)
	}
	if list.SiteRuntime != nil {
		if !list.SiteRuntime.Valid() || !r.definition.PlatformPublic {
			return fail(errors.New("invalid signed site engine binding"))
		}
		r.pageMode = list.SiteRuntime.PageMode
	}
	if r.definition.PlatformPublic {
		if relay == nil || open != nil || r.scheme != "https" {
			return fail(errors.New("missing dedicated platform site relay configuration"))
		}
		config, err := relay()
		if err != nil {
			return fail(err)
		}
		r.platform, err = newPlatformPublic(config, registration.Site, registration.Release)
		if err != nil {
			return fail(err)
		}
	}
	r.store, err = OpenMessages(ctx, filepath.Join(root.Name(), "state"), registration.Site)
	if err != nil {
		return fail(err)
	}
	r.messages = r.store
	if open != nil {
		r.messages, err = open(ctx, registration.Site)
		if err != nil || r.messages == nil || r.messages.site != registration.Site {
			return fail(errMySQLMessageStore)
		}
	}
	if err := r.ReloadPolicy(); err != nil {
		return fail(err)
	}
	if r.pageMode == "pseudostatic" {
		r.engine, err = startSiteEngine(ctx, r.root, registration, *list.SiteRuntime, r.primaryPolicy.Authorities[0])
		if err != nil {
			return fail(err)
		}
	}
	return r, nil
}

func readLocalFile(root *os.Root, file string, max int64, private bool) ([]byte, error) {
	st, err := root.Lstat(file)
	if err != nil || !st.Mode().IsRegular() || st.Size() > max || st.Mode().Perm()&0022 != 0 || private && st.Mode().Perm()&0037 != 0 {
		return nil, errors.New("invalid local release file")
	}
	f, err := root.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(st, actual) {
		return nil, errors.New("local release file changed while opening")
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(b)) != st.Size() {
		return nil, errors.New("local release file changed while reading")
	}
	return b, nil
}

func strictLocalJSON(raw []byte, value any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(value) != nil || dec.Decode(new(any)) != io.EOF {
		return errors.New("invalid local configuration JSON")
	}
	return nil
}

// ReloadPolicy supports local disable, renewal and domain updates without
// changing the release. A stale or conflicting registration is rejected.
func (r *LocalRelease) ReloadPolicy() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	raw, err := readLocalFile(r.root, "policy.json", 64<<10, true)
	if err != nil {
		return errors.New("local site policy is unavailable")
	}
	digest := hash(raw)
	primary, version := r.primaryPolicy, r.policyVersion
	if digest != r.policyDigest {
		var policy LocalPolicy
		if strictLocalJSON(raw, &policy) != nil || policy.Version == 0 || policy.Policy.Site != r.definition.Site ||
			policy.Version <= r.policyVersion {
			return errors.New("invalid or stale local site policy")
		}
		primary, version = policy.Policy, policy.Version
		if r.authority != nil {
			primary, err = r.authority.apply(primary)
			if err != nil {
				return err
			}
		}
	}
	access, aliasDigest := r.withLocalAliases(primary)
	if digest == r.policyDigest && aliasDigest == r.aliasDigest {
		return nil
	}
	runtime, err := r.definition.runtimeWithMessages(r.store, r.messages, access, r.scheme, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.serveStatic(w, req, access.Expires)
	}))
	if err != nil {
		return err
	}
	runtime.platform = r.platform
	if r.pageMode == "pseudostatic" {
		runtime.livePage = r.serveSiteEngine
	}
	runtime.offlineSearch = r.pageMode == "static"
	runtime.localPolicyVersion, runtime.localPolicyDigest, runtime.localAliasDigest = version, digest, aliasDigest
	r.active.Store(runtime)
	r.policyVersion, r.policyDigest, r.aliasDigest, r.primaryPolicy = version, digest, aliasDigest, primary
	return nil
}

func (r *LocalRelease) Close() error {
	if r.engine != nil {
		r.engine.close()
	}

	var e error
	if r.platform != nil {
		r.platform.client.CloseIdleConnections()
		r.platform.projection.CloseIdleConnections()
	}
	if r.store != nil {
		e = r.store.Close()
	}
	if r.messages != nil && r.messages != r.store {
		e = errors.Join(e, r.messages.Close())
	}
	return errors.Join(e, r.root.Close())
}

// ServeHTTP is only for the installed private Unix socket. The installer has
// to overwrite the IP header at Nginx and keep the control paths internal.
func (r *LocalRelease) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	// Releases share an atomic on-disk policy. Read it before authorizing
	// access so older workers and still running rollback versions cannot
	// serve under a stale grant, even if a reload signal was lost.
	if err := r.ReloadPolicy(); err != nil {
		http.Error(w, "SITE_POLICY_UNAVAILABLE", http.StatusServiceUnavailable)
		return
	}
	rt := r.active.Load()
	if req.URL.Path == "/__opsview/health" || req.URL.Path == "/__opsview/permit" || req.URL.Path == "/__opsview/diagnostics" {
		if req.Method != http.MethodGet || req.URL.RawPath != "" || req.URL.RawQuery != "" || !rt.hosts[req.Host] {
			http.NotFound(w, req)
			return
		}
		if req.URL.Path == "/__opsview/diagnostics" {
			count, err := r.messages.PendingCount(req.Context())
			var pending *int
			if err == nil {
				pending = &count
			} else if !r.messages.mysql {
				http.Error(w, "SITE_STATE_UNAVAILABLE", http.StatusServiceUnavailable)
				return
			}
			policy := "enabled"
			switch {
			case !rt.policy.Enabled:
				policy = "disabled"
			case !rt.policy.Expires.After(rt.now()):
				policy = "expired"
			case rt.policy.Closed || !rt.policy.ContentEnabled:
				policy = "maintenance"
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(LocalDiagnostic{Site: r.definition.Site, Release: r.definition.Release, Manifest: r.manifest, Policy: policy, PolicyVersion: rt.localPolicyVersion, PolicyDigest: rt.localPolicyDigest, AliasDigest: rt.localAliasDigest, PendingMessages: pending})
			return
		}
		if req.URL.Path == "/__opsview/permit" {
			if !rt.policy.Enabled || !rt.policy.ContentEnabled || rt.policy.Closed || !rt.policy.Expires.After(rt.now()) {
				http.Error(w, "SITE_ACCESS_DENIED", 403)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"site_id": r.definition.Site, "release_id": r.definition.Release, "manifest_sha256": r.manifest})
		return
	}
	ip, err := netip.ParseAddr(req.Header.Get("X-OpsView-Visitor-IP"))
	if err != nil || ip.Zone() != "" || len(req.Header.Values("X-OpsView-Visitor-IP")) != 1 {
		http.Error(w, "SITE_PROXY_INVALID", 403)
		return
	}
	rt.Serve(w, req, ip.Unmap().String())
}

func (r *LocalRelease) serveStatic(w http.ResponseWriter, req *http.Request, expires time.Time) {
	device := requestDevice(req)
	f, ok := r.files[device+":"+req.URL.Path]
	delivery := req.Header.Get("X-OpsView-CDN-Route")
	cdn := (delivery == "1" || delivery == "inline") && CDNAssetPath(req.URL.Path)
	if !ok || cdn {
		f, ok = r.files[":"+req.URL.Path]
	}
	if !ok {
		http.NotFound(w, req)
		return
	}
	content := "text/html; charset=utf-8"
	if f.Device == "" {
		content = mime.TypeByExtension(path.Ext(f.URL))
		if content == "" {
			content = "application/octet-stream"
		}
	}
	if f.CDN {
		if !cdn || r.cdn.redirect(w, req, r.definition.Site, f.URL, f.SHA256, f.CDNBinding, expires) != nil {
			http.Error(w, "SITE_CDN_UNAVAILABLE", http.StatusServiceUnavailable)
		}
		return
	}
	var link string
	if cdn && !r.explicitAssetDelivery {
		cfg, err := r.cdn.load(localCDNDirectory, r.definition.Site, "")
		if err != nil {
			http.Error(w, "SITE_CDN_UNAVAILABLE", http.StatusServiceUnavailable)
			return
		}
		now := time.Now()
		if !slices.Contains(cfg.Assets[f.URL], f.SHA256) || expires.Unix()-1 <= now.Unix() {
			// The origin bytes were bundled with explicit approval. Let
			// Nginx serve the exact sealed file without copying it via Go.
			if delivery == "1" {
				w.Header().Set("Content-Type", content)
				w.Header().Set("X-Accel-Redirect", "/__opsview/cdn-origin/"+f.SHA256)
				return
			}
		} else {
			link, err = cfg.signed(f.URL, f.SHA256, now, expires)
			if err != nil {
				http.Error(w, "SITE_CDN_UNAVAILABLE", http.StatusServiceUnavailable)
				return
			}
		}
	}
	raw, err := readLocalFile(r.root, r.base+"/"+f.SHA256, f.Size, false)
	if err != nil || int64(len(raw)) != f.Size || hash(raw) != f.SHA256 {
		http.Error(w, "SITE_FILE_UNAVAILABLE", http.StatusServiceUnavailable)
		return
	}
	if link != "" {
		w.Header().Set("X-OpsView-Asset-SHA256", f.SHA256)
		http.Redirect(w, req, link, http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", content)
	w.Header().Set("Vary", "User-Agent")
	http.ServeContent(w, req, path.Base(f.URL), time.Time{}, bytes.NewReader(raw))
}

func (r *LocalRelease) serveSiteEngine(w http.ResponseWriter, req *http.Request, clientIP string) bool {
	route := req.URL.Path
	for _, prefix := range []string{"/__site", "/api", "/platform", "/tenant", "/site", "/__opsview", "/runtime", "/state", "/versions", "/registrations"} {
		if route == prefix || strings.HasPrefix(route, prefix+"/") {
			return false
		}
	}
	if strings.HasPrefix(route, "/uploads/images/") {
		if r.files[":"+route].CDN {
			return false // use the sealed CDN binding in serveStatic
		}
		r.platform.serve(w, req, clientIP)
		return true
	}
	if route == "/sitemap.html" || r.files[":"+route].URL != "" || strings.HasPrefix(route, "/template/") || strings.HasPrefix(route, "/uploads/") {
		return false
	}
	if route == "/index.php" && !strings.EqualFold(req.URL.Query().Get("m"), "home") && !strings.EqualFold(req.URL.Query().Get("c"), "search") {
		return false
	}
	if r.engine == nil || r.engine.ensure(req.Context()) != nil {
		http.Error(w, "SITE_RENDER_UNAVAILABLE", http.StatusServiceUnavailable)
		return true
	}
	r.engine.renderer.serve(w, req, clientIP, r.platform, func() bool {
		return r.permitsDynamicHost(req.Host)
	})
	return true
}

func (r *LocalRelease) permitsDynamicHost(host string) bool {
	if err := r.ReloadPolicy(); err != nil {
		return false
	}
	active := r.active.Load()
	return active != nil && active.hosts[host] && active.policy.Enabled && active.policy.ContentEnabled &&
		!active.policy.Closed && active.policy.Expires.After(active.now())
}

// PrepareHome visits the primary home on the private serving path. A candidate
// may have started before SaaS commits it, so retry with a bounded backoff.
// The site and platform policy checks are identical to those for visitors.
func (r *LocalRelease) PrepareHome(ctx context.Context) {
	if r.pageMode != "pseudostatic" || r.engine == nil || r.platform == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	r.mu.Lock()
	authorities := r.primaryPolicy.Authorities
	r.mu.Unlock()
	if len(authorities) != 1 {
		return
	}
	host := authorities[0]
	devices := []string{"desktop", "mobile"}
	defer func() {
		if ctx.Err() == context.DeadlineExceeded && len(devices) > 0 {
			log.Printf("site home preparation timed out host=%s pending=%s", host, strings.Join(devices, ","))
		}
	}()
	for attempt := 0; attempt < 24; attempt++ {
		delay := min(time.Duration(attempt)*time.Second, 4*time.Second)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if !r.permitsDynamicHost(host) {
			log.Printf("site home preparation skipped host=%s reason=local_policy", host)
			return
		}
		retry := devices[:0]
		for _, device := range devices {
			if ctx.Err() != nil {
				return
			}
			probe, stop := context.WithTimeout(ctx, 8*time.Second)
			req := (&http.Request{
				Method: http.MethodHead,
				URL:    &url.URL{Path: "/"},
				Host:   host,
				Header: http.Header{"User-Agent": {device}},
			}).WithContext(probe)
			out := &homePreparationResponse{header: make(http.Header)}
			handled := r.serveSiteEngine(out, req, "127.0.0.1")
			stop()
			if !handled {
				log.Printf("site home preparation skipped host=%s reason=route", host)
				return
			}
			if out.status == http.StatusOK {
				log.Printf("site home prepared host=%s device=%s", host, device)
			} else {
				// The private relay may reject the candidate while the platform
				// commits its active release and deployment slot. Retry through
				// the normal authorization path while local access is still allowed.
				log.Printf("site home preparation pending host=%s device=%s status=%d", host, device, out.status)
				retry = append(retry, device)
			}
		}
		devices = retry
		if len(devices) == 0 {
			return
		}
	}
	log.Printf("site home preparation exhausted host=%s pending=%s", host, strings.Join(devices, ","))
}

type homePreparationResponse struct {
	header http.Header
	status int
}

func (w *homePreparationResponse) Header() http.Header { return w.header }

func (w *homePreparationResponse) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *homePreparationResponse) Write(data []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	return len(data), nil
}
