package saasruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const maxSiteProjection = (96 << 20) + (1 << 20) + 8192
const maxSiteResult = 16 << 20
const maxCachedHomeProjection = 2 << 20
const maxCachedHomeAgeSeconds = 15 * 60

type siteRenderer struct {
	socket *http.Client
	homeMu sync.Mutex
	home   [2]homeProjection
	next   int
}

type homeProjection struct {
	platform             *platformPublic
	host, userAgent      string
	contentType, version string
	number               int
	body                 []byte
	expires              time.Time
}

func (s *siteRenderer) cachedHome(r *http.Request, ip string, platform *platformPublic) homeProjection {
	s.homeMu.Lock()
	var cached homeProjection
	for _, entry := range s.home {
		if entry.platform == platform && entry.host == r.Host && entry.userAgent == r.UserAgent() {
			cached = entry
			break
		}
	}
	s.homeMu.Unlock()
	if cached.body == nil || !time.Now().Before(cached.expires) {
		return homeProjection{}
	}
	// This is the same authenticated release, host, and content-version
	// check used after a render. An unavailable or stale entry uses GET.
	ctx, cancel := context.WithTimeout(r.Context(), 350*time.Millisecond)
	defer cancel()
	fence, err := platform.projectionRequest(r.WithContext(ctx), http.MethodHead, ip, cached.version)
	if err != nil {
		return homeProjection{}
	}
	fence.Body.Close()
	if fence.StatusCode != http.StatusNoContent {
		return homeProjection{}
	}
	return cached
}

func (s *siteRenderer) rememberHome(entry homeProjection) {
	s.homeMu.Lock()
	defer s.homeMu.Unlock()
	for i := range s.home {
		old := s.home[i]
		if old.platform == entry.platform && old.host == entry.host && old.userAgent == entry.userAgent {
			s.home[i] = entry
			return
		}
	}
	s.home[s.next] = entry
	s.next = (s.next + 1) % len(s.home)
}

func openSiteRenderer(path string) (*siteRenderer, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(path) >= 108 {
		return nil, errors.New("invalid site renderer socket")
	}
	dialer := net.Dialer{Timeout: time.Second}
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "unix", path)
	}, MaxConnsPerHost: 4, IdleConnTimeout: 15 * time.Second}
	return &siteRenderer{socket: &http.Client{Transport: transport, Timeout: 25 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (p *platformPublic) projectionRequest(r *http.Request, method, ip, version string) (*http.Response, error) {
	visitor, err := netip.ParseAddr(ip)
	if err != nil || visitor.Zone() != "" || !validLocalDomain(r.Host) || !validCatalogURL(r.URL.Path) || r.URL.RawPath != "" {
		return nil, errors.New("invalid render projection request")
	}
	upstream := p.origin
	upstream.Path += r.URL.Path
	upstream.RawQuery = r.URL.RawQuery
	request, err := http.NewRequestWithContext(r.Context(), method, upstream.String(), nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("X-OpsView-Render-Projection", "1")
	request.Header.Set("X-OpsView-Site-Host", r.Host)
	request.Header.Set("X-OpsView-Visitor-IP", visitor.Unmap().String())
	request.Header.Set("User-Agent", r.UserAgent())
	if version != "" {
		request.Header.Set("X-SaaS-Content-Version", version)
	}
	return p.projection.Do(request)
}

// serve renders a platform-authorized projection over a private Unix socket.
// It rechecks the version and local access policy before returning the page.
func (s *siteRenderer) serve(w http.ResponseWriter, r *http.Request, ip string, platform *platformPublic, permitted func() bool) {
	start := time.Now()
	fail := func(stage string, status int) {
		log.Printf("site projection render host=%s stage=%s status=%d elapsed=%s", r.Host, stage, status, time.Since(start).Round(time.Millisecond))
		http.Error(w, "SITE_RENDER_UNAVAILABLE", http.StatusServiceUnavailable)
	}
	cacheable := r.URL.Path == "/" && r.URL.RawPath == "" && r.URL.RawQuery == "" && !r.URL.ForceQuery && len(r.UserAgent()) <= 512
	var data homeProjection
	if cacheable {
		// The platform resolves the home projection by the desktop/mobile
		// classification. Send that same canonical agent on the wire so
		// different browser versions cannot evict a device's projection.
		agent := strings.ToLower(r.UserAgent())
		device := "desktop"
		if strings.Contains(agent, "mobile") || strings.Contains(agent, "android") || strings.Contains(agent, "iphone") {
			device = "mobile"
		}
		r = r.Clone(r.Context())
		r.Header.Set("User-Agent", device)
		data = s.cachedHome(r, ip, platform)
	}
	cacheHit := data.body != nil
	projected := time.Now()
	var input io.Reader
	var dialElapsed atomic.Int64
	if cacheHit {
		input = bytes.NewReader(data.body)
	} else {
		requested := time.Now()
		trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) {
			dialElapsed.Store(int64(time.Since(requested)))
		}}
		projectRequest := r.WithContext(httptrace.WithClientTrace(r.Context(), trace))
		projection, err := platform.projectionRequest(projectRequest, http.MethodGet, ip, "")
		if err != nil {
			fail("upstream_transport", 0)
			return
		}
		defer projection.Body.Close()
		if status := projection.StatusCode; status != http.StatusOK {
			switch status {
			case http.StatusNotFound:
				http.NotFound(w, r)
			case http.StatusForbidden, http.StatusGone, http.StatusLocked, http.StatusMisdirectedRequest:
				http.Error(w, "SITE_ACCESS_DENIED", status)
			default:
				fail("upstream_response", status)
			}
			return
		}
		projected = time.Now()
		data = homeProjection{platform: platform, host: r.Host, userAgent: r.UserAgent(),
			contentType: projection.Header.Get("Content-Type"), version: projection.Header.Get("X-SaaS-Content-Version")}
		kind, params, typeErr := mime.ParseMediaType(data.contentType)
		sequence, versionErr := strconv.ParseUint(data.version, 10, 64)
		number, numberErr := strconv.Atoi(projection.Header.Get("X-SaaS-Page-Number"))
		if typeErr != nil || kind != "multipart/form-data" || params["boundary"] == "" ||
			versionErr != nil || sequence == 0 || numberErr != nil || number < 1 ||
			projection.Header.Get("Content-Encoding") != "" || projection.ContentLength > maxSiteProjection {
			fail("upstream_payload", projection.StatusCode)
			return
		}
		data.number = number
		input = projection.Body
		age, ageErr := strconv.Atoi(projection.Header.Get("X-SaaS-Projection-Max-Age"))
		if cacheable && ageErr == nil && age > 0 && age <= maxCachedHomeAgeSeconds && projection.ContentLength <= maxCachedHomeProjection {
			// Start the lifetime before the request so time spent receiving the
			// response cannot extend the platform's snapshot deadline.
			data.expires = requested.Add(time.Duration(age) * time.Second)
			prefix, err := io.ReadAll(io.LimitReader(input, maxCachedHomeProjection+1))
			if err != nil {
				fail("upstream_payload", projection.StatusCode)
				return
			}
			if len(prefix) <= maxCachedHomeProjection {
				data.body = prefix
				input = bytes.NewReader(prefix)
			} else {
				input = io.MultiReader(bytes.NewReader(prefix), input)
			}
		}
	}
	transferred := time.Now()
	child, err := http.NewRequestWithContext(r.Context(), http.MethodPost, "http://site-runtime/render",
		io.LimitReader(input, maxSiteProjection+1))
	if err != nil {
		fail("render_request", 0)
		return
	}
	child.Header.Set("Content-Type", data.contentType)
	rendered, err := s.socket.Do(child)
	if err != nil {
		fail("renderer_transport", 0)
		return
	}
	defer rendered.Body.Close()
	if rendered.StatusCode != http.StatusOK {
		fail("renderer_response", rendered.StatusCode)
		return
	}
	body, err := io.ReadAll(io.LimitReader(rendered.Body, maxSiteResult+1))
	var page struct {
		OK       bool   `json:"ok"`
		HTML     string `json:"html"`
		Error    string `json:"error"`
		LastPage int    `json:"last_page"`
	}
	if err != nil || len(body) > maxSiteResult || json.Unmarshal(body, &page) != nil {
		fail("renderer_payload", rendered.StatusCode)
		return
	}
	if !page.OK {
		if strings.Contains(page.Error, "template entry unavailable") {
			http.NotFound(w, r)
		} else {
			fail("template", rendered.StatusCode)
		}
		return
	}
	if data.number > page.LastPage {
		http.NotFound(w, r)
		return
	}
	renderComplete := time.Now()
	fence, err := platform.projectionRequest(r, http.MethodHead, ip, data.version)
	if err != nil {
		fail("upstream_fence_transport", 0)
		return
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		log.Printf("slow site render host=%s total=%s projection_cache_hit=%t platform_headers=%s platform_connection=%s platform_body_buffer=%s renderer=%s platform_fence=%s",
			r.Host, elapsed.Round(time.Millisecond), cacheHit, projected.Sub(start).Round(time.Millisecond),
			time.Duration(dialElapsed.Load()).Round(time.Millisecond), transferred.Sub(projected).Round(time.Millisecond),
			renderComplete.Sub(transferred).Round(time.Millisecond), time.Since(renderComplete).Round(time.Millisecond))
	}
	fence.Body.Close()
	if fence.StatusCode != http.StatusNoContent || cacheHit && !time.Now().Before(data.expires) || !permitted() {
		w.Header().Set("Retry-After", "1")
		fail("access_fence", fence.StatusCode)
		return
	}
	if !cacheHit && data.body != nil {
		s.rememberHome(data)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(page.HTML)))
	w.Header().Set("Vary", "User-Agent")
	if r.Method == http.MethodGet {
		_, _ = io.WriteString(w, page.HTML)
	} else {
		w.WriteHeader(http.StatusOK)
	}
}
