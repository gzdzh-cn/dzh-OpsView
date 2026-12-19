package saasruntime

import (
	"errors"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// AccessPolicy is the last locally installed site policy, independent of a
// content revision and usable even when the control processes are offline.
type AccessPolicy struct {
	Site           string    `json:"site_id"`
	Name           string    `json:"name"`
	Authorities    []string  `json:"authorities"`
	Expires        time.Time `json:"expires_at"`
	Enabled        bool      `json:"enabled"`
	ContentEnabled bool      `json:"content_enabled"`
	FormsEnabled   bool      `json:"forms_enabled"`
	Closed         bool      `json:"closed"`
	ClosedText     string    `json:"closed_text,omitempty"`
}

// Runtime is one coherent snapshot for request dispatch. A future installer
// swaps this with its static revision as one unit. No visitor can select a
// site, revision, or storage path with headers or query parameters.
type Runtime struct {
	policy             AccessPolicy
	hosts              map[string]bool
	forms              *Forms
	platform           *platformPublic
	livePage           func(http.ResponseWriter, *http.Request, string) bool
	offlineSearch      bool
	counters           *Counters
	search             *Search
	static             http.Handler
	now                func() time.Time
	localPolicyVersion uint64
	localPolicyDigest  string
	localAliasDigest   string
}

func NewRuntime(policy AccessPolicy, forms *Forms, counters *Counters, search *Search, static http.Handler) (*Runtime, error) {
	if !idPattern.MatchString(policy.Site) || policy.Expires.IsZero() || len(policy.Name) > 1020 || len(policy.ClosedText) > 8192 ||
		len(policy.Authorities) == 0 || len(policy.Authorities) > 128 || forms != nil && forms.store.site != policy.Site ||
		counters != nil && counters.store.site != policy.Site || search != nil && search.store.site != policy.Site {
		return nil, errors.New("invalid site runtime policy")
	}
	hosts := make(map[string]bool, len(policy.Authorities))
	for _, authority := range policy.Authorities {
		u, err := url.Parse("https://" + authority)
		if err != nil || authority == "" || u.Host != authority || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
			forms != nil && !forms.hosts[authority] {
			return nil, errors.New("invalid site runtime authority")
		}
		hosts[authority] = true
	}
	if forms != nil && len(hosts) != len(forms.hosts) {
		return nil, errors.New("site form authority does not match runtime")
	}
	return &Runtime{policy: policy, hosts: hosts, forms: forms, counters: counters, search: search, static: static, now: time.Now}, nil
}

func (s *Runtime) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Only a trusted local adapter may pass a verified different IP to Serve.
	// Forwarded and X-Forwarded-For are deliberately ignored here.
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	s.Serve(w, r, ip)
}

func (s *Runtime) Serve(w http.ResponseWriter, r *http.Request, clientIP string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !s.hosts[r.Host] {
		http.Error(w, "SITE_HOST_UNREGISTERED", 421)
		return
	}
	if !s.policy.Enabled {
		http.Error(w, "SITE_DISABLED", 403)
		return
	}
	// Do not route ambiguous encoded paths to a different handler than Nginx.
	if r.URL.RawPath != "" || len(r.URL.Path) > 2048 || len(r.URL.RawQuery) > 8192 {
		http.NotFound(w, r)
		return
	}
	// Keep private site files out of both the live renderer and the static handler.
	route := r.URL.Path
	if strings.Contains(route, "/.") || route == "/cms" || strings.HasPrefix(route, "/cms/") ||
		route == "/runtime" || strings.HasPrefix(route, "/runtime/") {
		http.NotFound(w, r)
		return
	}
	isRead := r.Method == http.MethodGet || r.Method == http.MethodHead
	isForm := strings.HasPrefix(r.URL.Path, "/__site/forms/")
	isCounter := counterRoute(r.URL)
	if r.URL.Path == "/__site/expired" {
		if !isRead {
			http.Error(w, "SITE_METHOD", 405)
			return
		}
		s.statusPage(w, r, "网站访问期限", s.policy.Name+" · "+s.policy.Expires.Format("2006-01-02"), 200)
		return
	}
	if !s.policy.Expires.After(s.now()) {
		if !isRead || isForm || isCounter || strings.HasPrefix(r.URL.Path, "/api/") {
			http.Error(w, "SITE_EXPIRED", 403)
			return
		}
		http.Redirect(w, r, "/__site/expired", http.StatusMovedPermanently)
		return
	}
	if !s.policy.ContentEnabled {
		http.Error(w, "SITE_CONTENT_WITHDRAWN", 403)
		return
	}
	if s.policy.Closed {
		if !isRead || isForm || isCounter {
			http.Error(w, "SITE_CLOSED", http.StatusLocked)
			return
		}
		text := s.policy.ClosedText
		if text == "" {
			text = "网站暂时关闭，维护中……"
		}
		s.statusPage(w, r, "网站暂时关闭", text, 200)
		return
	}
	if isRead && !isForm && !isCounter && s.livePage != nil && s.livePage(w, r, clientIP) {
		return
	}
	if isRead && s.search != nil {
		device := requestDevice(r)
		if s.platform != nil && !s.offlineSearch {
			if catalog, _ := s.search.lookup(r.URL); catalog != nil {
				s.platform.serve(w, r, clientIP)
				return
			}
		}
		if s.search.serve(w, r, device, clientIP) {
			return
		}
		if landing := s.search.landing(r.URL, device); landing != "" && s.static != nil {
			req := r.Clone(r.Context())
			req.URL.Path, req.URL.RawQuery, req.URL.ForceQuery = landing, "", false
			s.static.ServeHTTP(w, req)
			return
		}
	}
	switch {
	case isForm:
		if !s.policy.FormsEnabled || s.forms == nil {
			writeForm(w, 403, "FORM_WITHDRAWN", "表单暂不可用", nil)
			return
		}
		if s.platform != nil {
			s.platform.serve(w, r, clientIP)
			return
		}
		s.forms.Serve(w, r, clientIP)
	case isCounter:
		if s.counters == nil {
			http.NotFound(w, r)
			return
		}
		if s.platform != nil && isRead {
			s.platform.serve(w, r, clientIP)
			return
		}
		s.counters.serve(w, r)
	case strings.HasPrefix(r.URL.Path, "/__site/") || r.URL.Path == "/index.php":
		http.NotFound(w, r)
	case !isRead:
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "SITE_METHOD", http.StatusMethodNotAllowed)
	case s.static != nil:
		s.static.ServeHTTP(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *Runtime) statusPage(w http.ResponseWriter, r *http.Request, title, text string, status int) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, "<!doctype html><meta charset=utf-8><title>"+html.EscapeString(title)+"</title><h1>"+html.EscapeString(title)+"</h1><p>"+html.EscapeString(text)+"</p>")
	}
}
