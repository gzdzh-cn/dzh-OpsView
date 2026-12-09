package executor

import (
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"

	"opsview/internal/logic"
	"opsview/internal/saasruntime"
)

func (l saasLayout) managedCaddyHTTPSConfig(host string, httpPort, tlsPort int, revision, runtimeSocket string, def saasruntime.Definition, certDir string, redirect bool) ([]byte, error) {
	binding, err := logic.SiteBindingValue(host, httpPort)
	if err != nil || binding.Host != host || !logic.Domain.MatchString(host) || net.ParseIP(host) != nil || !strings.Contains(host, ".") ||
		httpPort < 1 || httpPort > 65535 || tlsPort < 1 || tlsPort > 65535 || httpPort == tlsPort ||
		!saasConfigRoot.MatchString(runtimeSocket) || filepath.Clean(runtimeSocket) != runtimeSocket || len(runtimeSocket) >= 108 ||
		!saasConfigRoot.MatchString(certDir) || filepath.Clean(certDir) != certDir || !saasID.MatchString(revision) ||
		l.Runtime == nil || def.Release != l.Release || !validateSaaSLayout(l) {
		return nil, errSaaSConflict
	}
	_, tlsAuthority := saasIngressAuthority(host, tlsPort, 443)
	var out strings.Builder
	fmt.Fprintf(&out, "https://%s {\n tls %q %q\n route {\n", net.JoinHostPort(host, strconv.Itoa(tlsPort)),
		certDir+"/cert/fullchain.pem", certDir+"/cert/key.pem")
	saasCaddyCheckAuthority(&out, host, tlsPort, 443)
	fmt.Fprintf(&out, "  @wrongSNI expression {http.request.tls.server_name}.lowerAscii() != '%s'\n  respond @wrongSNI 421\n", host)
	// Filter the original URI before Caddy can normalize it or forward it
	// to a privileged path on the private runtime socket.
	out.WriteString("  @ambiguous expression {http.request.orig_uri}.matches('^[^?]*(%|//|/[.][.]?(/|[?]|$))')\n  respond @ambiguous 404\n")
	out.WriteString("  @private expression {path} == '/__opsview' || {path}.startsWith('/__opsview/')\n  respond @private 404\n")
	out.WriteString("  @upgrade header Upgrade *\n  respond @upgrade 400\n")
	out.WriteString("  request_body {\n   max_size 98304\n  }\n")
	// Response markers are generated locally. The ingress probe checks them
	// together with the body digest and the certificate on every address.
	fmt.Fprintf(&out, "  header {\n   >X-OpsView-Revision %s\n   >Cache-Control no-store\n   >Vary User-Agent\n   >X-Content-Type-Options nosniff\n  }\n", revision)
	// The runtime only permits sealed public paths and applies policy before
	// serving bytes or returning a CDN redirect. The route selector cannot
	// be set by a client, and the runtime further checks CDNAssetPath.
	out.WriteString("  @uploads expression {path}.startsWith('/uploads/')\n")
	saasCaddyRuntimeProxy(&out, "@uploads", runtimeSocket, tlsAuthority, true)
	saasCaddyRuntimeProxy(&out, "", runtimeSocket, tlsAuthority, false)
	fmt.Fprintf(&out, " }\n}\nhttp://%s {\n route {\n", net.JoinHostPort(host, strconv.Itoa(httpPort)))
	saasCaddyCheckAuthority(&out, host, httpPort, 80)
	saasCaddyChallengeRoute(&out, certDir+"/acme")
	if redirect {
		fmt.Fprintf(&out, "  redir %q 308\n", "https://"+tlsAuthority+"{uri}")
	} else {
		out.WriteString("  respond 404\n")
	}
	out.WriteString(" }\n}\n")
	return []byte(out.String()), nil
}

func saasCaddyCheckAuthority(out *strings.Builder, host string, port, defaultPort int) {
	withPort := net.JoinHostPort(host, strconv.Itoa(port))
	fmt.Fprintf(out, "  @wrongHost expression {http.request.hostport}.lowerAscii() != '%s'", withPort)
	if port == defaultPort {
		fmt.Fprintf(out, " && {http.request.hostport}.lowerAscii() != '%s'", host)
	}
	out.WriteString("\n  respond @wrongHost 404\n")
}

func saasCaddyChallengeRoute(out *strings.Builder, webroot string) {
	out.WriteString("  @challenge {\n   method GET HEAD\n   expression {http.request.orig_uri}.matches('^/[.]well-known/acme-challenge/[A-Za-z0-9_-]{1,128}([?]|$)')\n  }\n")
	out.WriteString("  handle @challenge {\n   header Content-Type text/plain\n")
	caddyFiles(out, webroot, nil)
	out.WriteString("  }\n")
}

func saasCaddyRuntimeProxy(out *strings.Builder, matcher, socket, authority string, cdn bool) {
	fmt.Fprintf(out, "  reverse_proxy %s unix/%s {\n   header_up Host %s\n   header_up X-OpsView-Visitor-IP {http.request.remote.host}\n", matcher, socket, authority)
	if cdn {
		out.WriteString("   header_up X-OpsView-CDN-Route inline\n")
	} else {
		out.WriteString("   header_up -X-OpsView-CDN-Route\n")
	}
	out.WriteString("  }\n")
}

func saasCaddyStoppedIngress(domain, certDir, challengeRoot, header, marker string, status int) []byte {
	var out strings.Builder
	for _, protocol := range []string{"http", "https"} {
		port := 80
		if protocol == "https" {
			port = 443
		}
		fmt.Fprintf(&out, "%s://%s {\n", protocol, net.JoinHostPort(domain, strconv.Itoa(port)))
		if protocol == "https" {
			out.WriteString(saasCaddyTLSLine(certDir))
		}
		out.WriteString(" route {\n")
		saasCaddyCheckAuthority(&out, domain, port, port)
		if protocol == "http" && challengeRoot != "" {
			saasCaddyChallengeRoute(&out, challengeRoot)
		}
		fmt.Fprintf(&out, "  header Cache-Control no-store\n  header %s %s\n  respond %d\n }\n}\n", header, marker, status)
	}
	return []byte(out.String())
}
