//go:build linux

package executor

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
)

func saasCaddyCandidateConfig(layout saasLayout, base, host, scratch, revision, runtimeSocket string, routes []string, https *saasCandidateTLS) ([]byte, error) {
	var out strings.Builder
	out.WriteString("{\n admin off\n auto_https off\n persist_config off\n filesystem opsview opsview_root\n}\n")
	scheme := "http"
	if https != nil {
		scheme = "https"
	}
	fmt.Fprintf(&out, "%s://%s {\n bind unix/%s/http.sock\n", scheme, host, scratch)
	if https != nil {
		fmt.Fprintf(&out, " tls %q %q\n", https.Directory+"/cert/fullchain.pem", https.Directory+"/cert/key.pem")
	}
	fmt.Fprintf(&out, " route {\n  header X-OpsView-Revision %s\n  header Cache-Control no-store\n  header Vary User-Agent\n  header X-Content-Type-Options nosniff\n", revision)
	fmt.Fprintf(&out, "  @wrongHost expression {http.request.hostport}.lowerAscii() != '%s'\n  respond @wrongHost 404\n", host)
	// Match the original URI before Caddy normalizes a path. Release routes
	// are literal, case-sensitive manifest entries.
	out.WriteString("  @ambiguous expression {http.request.orig_uri}.matches('^[^?]*(%|//|/[.][.]?(/|[?]|$))')\n  respond @ambiguous 404\n")
	if runtimeSocket != "" {
		if !saasConfigRoot.MatchString(runtimeSocket) || len(routes) == 0 || len(routes) > 20 {
			return nil, errSaaSConflict
		}
		for i, route := range routes {
			if !saasRoute.MatchString(route) {
				return nil, errSaaSConflict
			}
			fmt.Fprintf(&out, "  @dynamic%d expression {path} == '%s'\n", i, route)
			saasCaddyCandidateProxy(&out, fmt.Sprintf("@dynamic%d", i), runtimeSocket, host, false)
		}
		out.WriteString("  @forms expression {path}.startsWith('/__site/forms/')\n")
		saasCaddyCandidateProxy(&out, "@forms", runtimeSocket, host, false)
	}

	for i, file := range layout.Files {
		if slices.Contains(routes, file.URL) {
			continue
		}
		matcher := "@entry" + strconv.Itoa(i)
		fmt.Fprintf(&out, "  %s expression {path} == '%s'", matcher, file.URL)
		switch file.Device {
		case "pc":
			out.WriteString(" && !{http.request.header.User-Agent}.matches('(?i)(mobile|android|iphone)')")
		case "mobile":
			out.WriteString(" && {http.request.header.User-Agent}.matches('(?i)(mobile|android|iphone)')")
		}
		fmt.Fprintln(&out)
		fmt.Fprintf(&out, "  handle %s {\n   route {\n    @invalidMethod not method GET HEAD\n    respond @invalidMethod 405\n", matcher)
		if file.CDN {
			if runtimeSocket == "" || !saasruntime.CDNAssetPath(file.URL) {
				return nil, errSaaSConflict
			}
			saasCaddyCandidateProxy(&out, "", runtimeSocket, host, true)
		} else {
			saasCaddyCandidateFile(&out, base, file)
		}
		out.WriteString("   }\n  }\n")
	}
	out.WriteString("  respond 404\n }\n}\n")
	return []byte(out.String()), nil
}

func saasCaddyCandidateFile(out *strings.Builder, base string, file saasintegration.StaticFile) {
	kind, _ := saasContentType(file)
	fmt.Fprintf(out, "    header Content-Type %q\n    rewrite * /%s\n", kind, file.SHA256)
	caddyFiles(out, base, nil)
}

func saasCaddyCandidateProxy(out *strings.Builder, matcher, socket, authority string, cdn bool) {
	fmt.Fprintf(out, "  reverse_proxy %s unix/%s {\n   header_up Host %s\n   header_up X-OpsView-Visitor-IP 127.0.0.1\n", matcher, socket, authority)
	if cdn {
		out.WriteString("   header_up X-OpsView-CDN-Route 1\n")
	} else {
		out.WriteString("   header_up -X-OpsView-CDN-Route\n")
	}
	out.WriteString("  }\n")
}
