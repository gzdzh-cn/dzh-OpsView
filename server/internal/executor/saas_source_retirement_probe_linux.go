//go:build linux

package executor

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"syscall"
	"time"
)

// Offline configuration and running workers do not suffice: an operator may
// have loaded a vhost and then removed its file without reloading Nginx.
// Verify at the original node addresses, without consulting migrated DNS.
func saasCheckRetiredSourceSockets(ctx context.Context, endpoints []saasManagedTarget, resource, recycle string) error {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	marker := saasHash([]byte("site-recycled:" + resource + ":" + recycle))
	results := make(chan error, len(endpoints))
	for _, endpoint := range endpoints {
		go func() { results <- saasCheckRetiredSourceEndpoint(ctx, endpoint, marker) }()
	}
	for range endpoints {
		if err := <-results; err != nil {
			return err
		}
	}
	return ctx.Err()
}

func saasCheckRetiredSourceEndpoint(ctx context.Context, t saasManagedTarget, marker string) error {
	d := &net.Dialer{}
	for _, ip := range t.Addresses {
		httpAddress := net.JoinHostPort(ip.String(), "80")
		transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, httpAddress)
		}}
		client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+t.Domain+"/", nil)
		if err != nil {
			return err
		}
		response, err := client.Do(request)
		if err == nil {
			_ = response.Body.Close()
			if response.Header.Get("X-OpsView-Recycle") == marker {
				return errSaaSConflict
			}
		} else if !errors.Is(err, syscall.ECONNREFUSED) {
			return errors.Join(errSaaSConflict, err)
		}
		// Observe the exact certificate served for this SNI. This is a local
		// negative check against the old fingerprint; no HTTP, credentials or
		// application data are sent on this connection.
		probe := tls.Dialer{NetDialer: d, Config: &tls.Config{ServerName: t.Domain, MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}}
		conn, err := probe.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), "443"))
		if err != nil {
			var alert *net.OpError
			// crypto/tls wraps TCP peer alerts with an unexported type.
			rejected := errors.As(err, &alert) && alert.Op == "remote error" && alert.Err.Error() == tls.AlertError(112).Error()
			if errors.Is(err, syscall.ECONNREFUSED) || rejected {
				continue
			}
			return errors.Join(errSaaSConflict, err)
		}
		state := conn.(*tls.Conn).ConnectionState()
		_ = conn.Close()
		if len(state.PeerCertificates) == 0 || saasHash(state.PeerCertificates[0].Raw) == t.Certificate {
			return errSaaSConflict
		}
	}
	return ctx.Err()
}
