package executor

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"opsview/internal/logic"
	"opsview/internal/model"
	"opsview/internal/saasruntime"
)

type saasManagedIngress struct {
	authority, certDir string
	ipv6Port           int
	cdnRoutes          bool
	http2              bool
}

// The HTTP variant is reserved for isolated validation. A public switch uses
// the TLS variant and separately proves DNS, certificate and live ingress.
func (l saasLayout) managedHTTPConfig(base, host string, port int, revision, runtimeSocket string, def saasruntime.Definition) ([]byte, error) {
	return l.managedConfig(base, host, port, 80, revision, runtimeSocket, def, "", false, false)
}

func (l saasLayout) managedWebHTTPSConfig(inst model.Resource, base, host string, httpPort, tlsPort int, revision, runtimeSocket string, def saasruntime.Definition, certDir string, redirect, ipv6 bool) ([]byte, error) {
	if inst.Config.String("software") == "caddy" {
		config, err := l.managedCaddyHTTPSConfig(host, httpPort, tlsPort, revision, runtimeSocket, def, certDir, redirect)
		return saasCaddyMirrorTLS(config, filepath.Join(certDir, "cert")), err
	}
	// The per-server directive is available from Nginx 1.25.1. Older
	// instances keep their current listener protocol settings.
	var major, minor, patch int
	_, _ = fmt.Sscanf(inst.Config.String("version"), "%d.%d.%d", &major, &minor, &patch)
	http2 := inst.Config.String("software") == "nginx" && (major > 1 || major == 1 && (minor > 25 || minor == 25 && patch >= 1))
	return l.managedHTTPSConfig(base, host, httpPort, tlsPort, revision, runtimeSocket, def, certDir, redirect, ipv6, http2)
}

// certDir is the executor-owned base for the site resource. HTTP-01 uses only
// the dedicated challenge directory, and never exposes private versions.
func (l saasLayout) managedHTTPSConfig(base, host string, httpPort, tlsPort int, revision, runtimeSocket string, def saasruntime.Definition, certDir string, redirect, ipv6, http2 bool) ([]byte, error) {
	if httpPort < 1 || httpPort > 65535 || httpPort == tlsPort || !saasConfigRoot.MatchString(certDir) || filepath.Clean(certDir) != certDir {
		return nil, errors.New("invalid managed TLS configuration")
	}
	config, err := l.managedConfig(base, host, tlsPort, 443, revision, runtimeSocket, def, certDir, ipv6, http2)
	if err != nil {
		return nil, err
	}
	httpAuthority, _ := saasIngressAuthority(host, httpPort, 80)
	_, httpsHost := saasIngressAuthority(host, tlsPort, 443)
	fallback := "return 404;"
	if redirect {
		fallback = "return 308 https://" + httpsHost + "$request_uri;"
	}
	var extra string
	if ipv6 {
		extra = fmt.Sprintf("listen [::]:%d; ", httpPort)
	}
	return fmt.Appendf(config, `server { listen %d; %sserver_name %s;
if ($http_host !~* "^%s$") { return 404; }
if ($host != %s) { return 404; }
location ~ "^/[.]well-known/acme-challenge/([A-Za-z0-9_-]{1,128})$" { alias %s/acme/.well-known/acme-challenge/$1; default_type text/plain; limit_except GET { deny all; } }
location / { %s }
}
`, httpPort, extra, host, httpAuthority, host, certDir, fallback), nil
}

func (l saasLayout) managedConfig(base, host string, port, defaultPort int, revision, runtimeSocket string, def saasruntime.Definition, certDir string, ipv6, http2 bool) ([]byte, error) {
	binding, err := logic.SiteBindingValue(host, port)
	if err != nil || binding.Host != host || !logic.Domain.MatchString(host) || net.ParseIP(host) != nil || !strings.Contains(host, ".") ||
		!saasConfigRoot.MatchString(base) || filepath.Clean(base) != base || !saasID.MatchString(revision) || port < 1 || port > 65535 ||
		!saasConfigRoot.MatchString(runtimeSocket) || filepath.Clean(runtimeSocket) != runtimeSocket || len(runtimeSocket) >= 108 ||
		l.Runtime == nil || def.Release != l.Release || !validateSaaSLayout(l) {
		return nil, errors.New("invalid managed ingress")
	}
	authority, hostHeader := saasIngressAuthority(host, port, defaultPort)
	listen := strconv.Itoa(port)
	if certDir != "" {
		listen += " ssl"
	}
	var ipv6Port int
	if ipv6 {
		ipv6Port = port
	}
	return l.staticIngress(base, host, listen, authority, revision, runtimeSocket, saasRuntimeRoutes(def), &saasManagedIngress{authority: hostHeader, certDir: certDir, ipv6Port: ipv6Port, cdnRoutes: true, http2: http2})
}

func saasIngressAuthority(host string, port, defaultPort int) (string, string) {
	pattern := strings.ReplaceAll(host, ".", "[.]")
	if port != defaultPort {
		return pattern + fmt.Sprintf(":%d", port), net.JoinHostPort(host, strconv.Itoa(port))
	}
	return pattern + fmt.Sprintf("(:%d)?", port), host
}

func saasRuntimeRoutes(def saasruntime.Definition) []string {
	routes := []string{"/index.php"}
	if def.Search != nil {
		routes = append(routes, "/search", "/search.html")
		for _, mark := range slices.Sorted(maps.Keys(def.Search.Languages)) {
			home := def.Search.Homes[mark]
			routes = append(routes, home+"search", home+"search.html")
		}
	}
	return routes
}

// managedSecondaryHTTPSConfig renders a secondary authority from the same
// sealed routes and runtime socket as the canonical ingress. Its certificate
// and HTTP redirect policy are independent of the primary host.
func (l saasLayout) managedSecondaryHTTPSConfig(base, primary, host string, revision, runtimeSocket string, def saasruntime.Definition, certDir string, redirect, ipv6 bool) ([]byte, error) {
	proof := saasruntime.LocalAliases{Schema: 1, Site: def.Site, Primary: primary, Domains: []string{host}}
	if !proof.Valid() {
		return nil, errors.New("invalid managed secondary authority")
	}
	return l.managedHTTPSConfig(base, host, 80, 443, revision, runtimeSocket, def, certDir, redirect, ipv6, false)
}
