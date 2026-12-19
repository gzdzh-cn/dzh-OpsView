package saasruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

type platformPublic struct {
	origin     url.URL
	client     *http.Client
	projection *http.Client
}

// The mTLS destination comes from the node's protected site credentials,
// independently of the release and of all visitor-supplied headers.
func newPlatformPublic(cfg MessageRelayConfig, site, release string) (*platformPublic, error) {
	if cfg.Site != site || !idPattern.MatchString(release) {
		return nil, errors.New("platform public relay identity does not match the installed site")
	}
	origin, client, err := siteRelayClient(cfg)
	if err != nil {
		return nil, err
	}
	origin.Path = messageSyncPath + site + "/public/" + release
	transport := client.Transport.(*http.Transport).Clone()
	transport.MaxConnsPerHost = 4
	transport.MaxIdleConnsPerHost = 4
	transport.IdleConnTimeout = 2 * time.Minute
	transport.ResponseHeaderTimeout = 24 * time.Second
	transport.DisableCompression = false
	projection := *client
	projection.Transport, projection.Timeout = transport, 27*time.Second
	return &platformPublic{origin: *origin, client: client, projection: &projection}, nil
}

// CheckPlatformPublic verifies the configured origin and the platform's
// acceptance of this site's client certificate without a visitor request.
func CheckPlatformPublic(ctx context.Context, cfg MessageRelayConfig) error {
	origin, client, err := siteRelayClient(cfg)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	origin.Path = messageSyncPath + cfg.Site + "/ready"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.String(), nil)
	if err != nil {
		return err
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		return errors.New("platform did not accept this site's client identity")
	}
	return nil
}

func (p *platformPublic) serve(w http.ResponseWriter, r *http.Request, ip string) {
	fail := func(status int, code string) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"code": code, "msg": "平台服务暂不可用，请稍后重试"})
	}
	visitor, err := netip.ParseAddr(ip)
	if err != nil || visitor.Zone() != "" || !validLocalDomain(r.Host) || !strings.HasPrefix(r.URL.Path, "/") || r.URL.RawPath != "" {
		fail(400, "SITE_RELAY_INVALID")
		return
	}
	var body io.Reader
	if r.Method == http.MethodPost {
		const maxBody = 96 << 10
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
		if err != nil {
			fail(400, "FORM_ENCODING")
			return
		}
		body = bytes.NewReader(data)
	}
	upstream := p.origin
	upstream.Path += r.URL.Path
	upstream.RawQuery = r.URL.RawQuery
	request, err := http.NewRequestWithContext(r.Context(), r.Method, upstream.String(), body)
	if err != nil {
		fail(400, "SITE_RELAY_INVALID")
		return
	}
	for _, key := range []string{"Content-Type", "Origin", "Sec-Fetch-Site", "User-Agent", "Range", "If-Range"} {
		for _, value := range r.Header.Values(key) {
			request.Header.Add(key, value)
		}
	}
	for _, cookie := range r.Cookies() {
		if cookie.Name == "saas_form_visitor" {
			request.AddCookie(cookie)
		}
	}
	request.Header.Set("X-OpsView-Site-Host", r.Host)
	request.Header.Set("X-OpsView-Visitor-IP", visitor.Unmap().String())
	response, err := p.client.Do(request)
	if err != nil {
		fail(503, "SITE_RELAY_UNAVAILABLE")
		return
	}
	defer response.Body.Close()
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		fail(503, "SITE_RELAY_UNAVAILABLE")
		return
	}
	const maxResponse = 8 << 20
	result, err := io.ReadAll(io.LimitReader(response.Body, maxResponse+1))
	if err != nil || len(result) > maxResponse {
		fail(503, "SITE_RELAY_UNAVAILABLE")
		return
	}
	for _, key := range []string{"Content-Type", "Retry-After", "ETag", "Accept-Ranges", "Content-Range"} {
		if value := response.Header.Get(key); value != "" {
			w.Header().Set(key, value)
		}
	}
	for _, cookie := range response.Cookies() {
		if cookie.Name == "saas_form_visitor" && cookie.Domain == "" && cookie.Path == "/__site/forms/" && cookie.Secure && cookie.HttpOnly {
			http.SetCookie(w, cookie)
		}
	}
	w.WriteHeader(response.StatusCode)
	_, _ = w.Write(result)
}
