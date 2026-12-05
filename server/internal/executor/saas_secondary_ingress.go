package executor

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"time"

	"opsview/internal/saasruntime"
)

// saasProbeSecondaryIngress verifies both protocols on the addresses the
// node has already approved. A healthy primary or a passed nginx -t cannot
// substitute for the secondary host's real certificate and published bytes.
func saasProbeSecondaryIngress(ctx context.Context, site, primary, host string, addresses []netip.Addr,
	certificate string, roots *x509.CertPool, current saasActivated, layout saasLayout, redirect bool) error {
	return saasProbeSecondaryIngressAt(ctx, site, primary, host, addresses, certificate, roots, current, layout, redirect, time.Time{})
}

func saasProbeSecondaryIngressAt(ctx context.Context, site, primary, host string, addresses []netip.Addr,
	certificate string, roots *x509.CertPool, current saasActivated, layout saasLayout, redirect bool, at time.Time) error {
	binding := saasruntime.LocalAliases{Schema: 1, Site: site, Primary: primary, Domains: []string{host}}
	if !binding.Valid() || len(addresses) == 0 || len(addresses) > 16 {
		return errors.New("invalid secondary ingress registration")
	}
	for _, addr := range addresses {
		if !addr.IsValid() || addr.Zone() != "" {
			return errors.New("invalid secondary ingress address")
		}
	}
	if err := saasProbeManagedHTTPSAt(ctx, site, host, 443, addresses, certificate, roots, current, layout, at); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan error, len(addresses))
	for _, ip := range addresses {
		go func() { results <- saasProbeSecondaryHTTP(ctx, host, ip, redirect) }()
	}
	var failed error
	for range addresses {
		if err := <-results; err != nil && failed == nil {
			failed = err
			cancel()
		}
	}
	return failed
}

func saasProbeSecondaryHTTP(ctx context.Context, host string, ip netip.Addr, redirect bool) error {
	addr := net.JoinHostPort(ip.String(), "80")
	registered := net.JoinHostPort(host, "80")
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, target string) (net.Conn, error) {
			if target != registered {
				return nil, errors.New("secondary HTTP probe target changed")
			}
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, addr)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	const route = "/?opsview_http_check=1"
	wantStatus, wantLocation := http.StatusNotFound, ""
	if redirect {
		wantStatus, wantLocation = http.StatusPermanentRedirect, "https://"+host+route
	}
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+host+route, nil)
		if err != nil {
			return err
		}
		res, err := client.Do(req)
		if err == nil {
			res.Body.Close()
			locations := res.Header.Values("Location")
			if res.StatusCode == wantStatus && (wantLocation == "" && len(locations) == 0 ||
				wantLocation != "" && len(locations) == 1 && locations[0] == wantLocation) {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return errors.Join(errors.New("secondary HTTP entry does not match its policy"), ctx.Err())
		case <-time.After(80 * time.Millisecond):
		}
	}
}
