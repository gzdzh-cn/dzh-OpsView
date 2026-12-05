package saasruntime

import (
	"context"
	"crypto/md5" // The OSS Type A and Qiniu edge protocols specify MD5.
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sync/errgroup"
)

const localCDNDirectory = "/etc/opsview-saas-cdn"
const localCDNSeconds = 60

var (
	cdnUpload = regexp.MustCompile(`^/uploads/((files|img)/[0-9]{8}/[a-f0-9]{32}\.[a-z0-9]+|images/[a-f0-9]{64}\.(jpg|png|gif))$`)
	cdnKey    = regexp.MustCompile(`^[A-Za-z0-9]{16,64}$`)
	cdnNonce  = regexp.MustCompile(`^[a-f0-9]{24}$`)
)

// CDNAssetPath is deliberately narrower than the static layout. It excludes
// avatars, scripts, legacy uploads, and paths the HTML scanner cannot bless.
func CDNAssetPath(p string) bool {
	if !cdnUpload.MatchString(p) {
		return false
	}
	switch path.Ext(p) {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".svg", ".ico", ".bmp", ".tif", ".tiff", ".cur",
		".mp3", ".mp4", ".m4v", ".mov", ".m4a", ".wav", ".webm", ".ogg", ".ogv", ".vtt":
		return true
	case ".pdf", ".txt", ".csv", ".docx", ".xlsx", ".pptx":
		return strings.HasPrefix(p, "/uploads/files/")
	}
	return false
}

type localCDNConfig struct {
	Site     string `json:"site_id"`
	Binding  string `json:"binding,omitempty"`
	Provider string `json:"provider"`
	Host     string `json:"host"`
	Key      string `json:"signing_key"`
	// Only the node operator can attest that these exact bytes have been
	// staged in the site's separately protected delivery bucket.
	Assets map[string][]string `json:"assets"`
	// Opt in to references from installed site-owned release manifests.
	ReleaseReferences bool `json:"allow_release_references,omitempty"`
}

type localCDN struct {
	mu    sync.Mutex
	cache map[string]cachedCDN
}

type cachedCDN struct {
	stamp  os.FileInfo
	config localCDNConfig
}

func cdnHost(host string) bool {
	if !strings.Contains(host, ".") || len(host) > 253 || strings.HasSuffix(host, ".localhost") || net.ParseIP(host) != nil {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !localAuthorityLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func (c localCDNConfig) valid(site string) bool {
	if c.Site != site || !cdnHost(c.Host) || !cdnKey.MatchString(c.Key) || c.Provider != "oss" && c.Provider != "qiniu" || len(c.Assets) > 10000 {
		return false
	}
	for route, digests := range c.Assets {
		if !CDNAssetPath(route) || len(digests) == 0 || len(digests) > 16 {
			return false
		}
		for _, digest := range digests {
			if !hashPattern.MatchString(digest) {
				return false
			}
		}
	}
	return true
}

func cdnRootOwned(st os.FileInfo) bool {
	if st == nil {
		return false
	}
	meta, ok := st.Sys().(*syscall.Stat_t)
	return ok && meta.Uid == 0
}

func (c *localCDN) load(directory, site, binding string) (localCDNConfig, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var empty localCDNConfig
	if !idPattern.MatchString(site) || binding != "" && !hashPattern.MatchString(binding) {
		return empty, errors.New("invalid site CDN scope")
	}
	// A site account cannot create or replace any ancestor of this
	// credential. Do not follow symlinks, even to an otherwise valid file.
	for _, dir := range []string{filepath.Dir(directory), directory} {
		st, err := os.Lstat(dir)
		if errors.Is(err, os.ErrNotExist) {
			return empty, nil
		}
		if err != nil || !cdnRootOwned(st) || !st.IsDir() || st.Mode().Perm()&0022 != 0 {
			return empty, errors.New("unprotected site CDN credential directory")
		}
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return empty, err
	}
	defer root.Close()
	file := site + ".json"
	if binding != "" {
		file = site + "-" + binding + ".json"
	}
	st, err := root.Lstat(file)
	if errors.Is(err, os.ErrNotExist) {
		return empty, nil
	}
	if err != nil || !cdnRootOwned(st) || !st.Mode().IsRegular() || st.Mode().Perm() != 0640 || (os.Geteuid() != 0 && int(st.Sys().(*syscall.Stat_t).Gid) != os.Getegid()) {
		return empty, errors.New("unprotected site CDN credential")
	}
	if prior, ok := c.cache[file]; ok && os.SameFile(st, prior.stamp) && st.ModTime().Equal(prior.stamp.ModTime()) && st.Size() == prior.stamp.Size() {
		return prior.config, nil
	}
	raw, err := readLocalFile(root, file, 2<<20, true)
	var config localCDNConfig
	if err != nil || strictLocalJSON(raw, &config) != nil || !config.valid(site) || config.Binding != binding {
		return empty, errors.New("invalid site CDN credential")
	}
	actual, err := root.Lstat(file)
	if err != nil || !os.SameFile(st, actual) || !st.ModTime().Equal(actual.ModTime()) || st.Size() != actual.Size() {
		return empty, errors.New("site CDN credential changed")
	}
	if len(c.cache) >= 32 || c.cache == nil {
		c.cache = make(map[string]cachedCDN)
	}
	c.cache[file] = cachedCDN{st, config}
	return config, nil
}

func cdnObjectPath(site, route, digest string) string {
	return "/saas-delivery/v1/" + site + "/" + hash([]byte(route)) + "/" + digest + "/" + path.Base(route)
}

func (c localCDNConfig) signed(route, digest string, now, latest time.Time) (string, error) {
	end := min(now.Unix()+localCDNSeconds, latest.Unix()) - 1
	if end <= now.Unix() {
		return "", errors.New("site CDN link would already be expired")
	}
	u := url.URL{Scheme: "https", Host: c.Host, Path: cdnObjectPath(c.Site, route, digest)}
	p := u.EscapedPath()
	query := url.Values{}
	switch c.Provider {
	case "oss":
		start := strconv.FormatInt(end-localCDNSeconds, 10)
		var nonce [12]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return "", err
		}
		n := hex.EncodeToString(nonce[:])
		sum := md5.Sum([]byte(p + "-" + start + "-" + n + "-0-" + c.Key))
		query.Set("auth_key", fmt.Sprintf("%s-%s-0-%x", start, n, sum))
	case "qiniu":
		stamp := strconv.FormatInt(end, 16)
		sum := md5.Sum([]byte(c.Key + p + stamp))
		query.Set("t", stamp)
		query.Set("sign", hex.EncodeToString(sum[:]))
	default:
		return "", errors.New("unsupported site CDN protocol")
	}
	u.RawQuery = query.Encode()
	return u.String(), nil
}

// VerifiedCDNRedirect is used only by the node's authenticated live probe.
// It never follows an external redirect, and the file digest comes from the
// release selected for that probe, not from the redirected URL.
func VerifiedCDNRedirect(res *http.Response, site, route, digest string) bool {
	return verifiedCDNRedirectAt(res, site, route, digest, time.Now())
}

func verifiedCDNRedirectAt(res *http.Response, site, route, digest string, now time.Time) bool {
	if !idPattern.MatchString(site) || res.StatusCode != http.StatusFound || !CDNAssetPath(route) || !hashPattern.MatchString(digest) ||
		len(res.Header.Values("X-OpsView-Asset-SHA256")) != 1 || res.Header.Get("X-OpsView-Asset-SHA256") != digest ||
		len(res.Header.Values("Location")) != 1 || res.Header.Get("Cache-Control") != "no-store" {
		return false
	}
	u, err := url.Parse(res.Header.Get("Location"))
	if err != nil || u.Scheme != "https" || !cdnHost(u.Host) || u.User != nil || u.Fragment != "" || u.RawPath != "" ||
		u.Path != cdnObjectPath(site, route, digest) {
		return false
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return false
	}
	var end int64
	switch {
	case len(q) == 1 && len(q["auth_key"]) == 1:
		parts := strings.Split(q.Get("auth_key"), "-")
		if len(parts) != 4 || !cdnNonce.MatchString(parts[1]) || parts[2] != "0" || !idPattern.MatchString(parts[3]) {
			return false
		}
		start, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil || parts[0] != strconv.FormatInt(start, 10) {
			return false
		}
		end = start + localCDNSeconds
	case len(q) == 2 && len(q["t"]) == 1 && len(q["sign"]) == 1 && idPattern.MatchString(q.Get("sign")):
		end, err = strconv.ParseInt(q.Get("t"), 16, 64)
		if err != nil || q.Get("t") != strconv.FormatInt(end, 16) {
			return false
		}
	default:
		return false
	}
	return end > now.Unix() && end <= now.Unix()+localCDNSeconds
}

// A release reference can only use the node operator's site-scoped profile.
// It never supplies a CDN host, credentials, or provider-specific URL.
func (c *localCDN) reference(site, route, digest, binding string, now, expiry time.Time) (string, error) {
	if !CDNAssetPath(route) || !hashPattern.MatchString(digest) {
		return "", errors.New("invalid site CDN reference")
	}
	cfg, err := c.load(localCDNDirectory, site, binding)
	if err != nil || cfg.Site != site || (!cfg.ReleaseReferences && !slices.Contains(cfg.Assets[route], digest)) {
		return "", errors.New("site CDN reference is not configured")
	}
	return cfg.signed(route, digest, now, expiry)
}

func (c *localCDN) redirect(w http.ResponseWriter, req *http.Request, site, route, digest, binding string, expiry time.Time) error {
	link, err := c.reference(site, route, digest, binding, time.Now(), expiry)
	if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-OpsView-Asset-SHA256", digest)
	http.Redirect(w, req, link, http.StatusFound)
	return nil
}

// NewCDNRedirector lets the private candidate runtime check the same selected
// routes and signer as the live site, without borrowing the live site's state.
func NewCDNRedirector() func(http.ResponseWriter, *http.Request, string, string, string, string, time.Time) error {
	return new(localCDN).redirect
}

type CDNReference struct {
	Route, Digest, Binding string
	Size                   int64
}

// CheckCDNReferences verifies exact bytes via the configured edge before
// switching a version. The client does not follow redirects or use an env proxy.
func CheckCDNReferences(ctx context.Context, site string, files []CDNReference) error {
	if len(files) == 0 {
		return nil
	}
	transport := &http.Transport{DisableCompression: true, TLSHandshakeTimeout: 5 * time.Second, MaxConnsPerHost: 8}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	return checkCDNReferences(ctx, client, new(localCDN).reference, site, files)
}

func checkCDNReferences(ctx context.Context, client *http.Client, link func(string, string, string, string, time.Time, time.Time) (string, error), site string, files []CDNReference) error {
	parent := ctx
	g, ctx := errgroup.WithContext(parent)
	g.SetLimit(8)
	for _, f := range files {
		if ctx.Err() != nil {
			break
		}
		g.Go(func() error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !CDNAssetPath(f.Route) || !hashPattern.MatchString(f.Digest) || f.Size < 1 || f.Size > 8<<20 {
				return errors.New("invalid site CDN reference")
			}
			now := time.Now()
			target, err := link(site, f.Route, f.Digest, f.Binding, now, now.Add(time.Minute))
			if err != nil {
				return err
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
			if err != nil {
				return errors.New("invalid site CDN request")
			}
			res, err := client.Do(req)
			if err != nil {
				return errors.New("site CDN request failed") // never log a signed URL
			}
			defer res.Body.Close()
			if res.StatusCode != http.StatusOK {
				return errors.New("site CDN resource unavailable")
			}
			sum := sha256.New()
			n, err := io.Copy(sum, io.LimitReader(res.Body, f.Size+1))
			if err != nil || n != f.Size || hex.EncodeToString(sum.Sum(nil)) != f.Digest {
				return errors.New("site CDN resource digest mismatch")
			}
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return err
	}
	return parent.Err()
}
