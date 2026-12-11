package executor

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"opsview/internal/logic"
	"opsview/internal/model"
	"opsview/internal/security"
)

const siteReloadTimeout = 30 * time.Second

func verifyCaddySite(settings model.Config) error {
	if settings.String("advanced") != "" {
		return errors.New("请清除 Nginx 高级指令后应用 Caddy 站点")
	}
	return nil
}

func caddyFiles(builder *strings.Builder, directory string, documents []string) {
	fmt.Fprintln(builder, "file_server {")
	fmt.Fprintln(builder, " fs opsview")
	fmt.Fprintf(builder, " root %s\n", base64.RawURLEncoding.EncodeToString([]byte(directory)))
	if len(documents) > 0 {
		fmt.Fprintln(builder, " index "+strings.Join(documents, " "))
	}
	fmt.Fprintln(builder, "}")
}

func caddyCertificateDisabledDomains(config model.Config) []string {
	return strings.Fields(config.String("certificateDisabledDomains"))
}

func caddyTLSForHost(config model.Config, host string) bool {
	return config.Bool("tls") && !slices.Contains(caddyCertificateDisabledDomains(config), host)
}

func writeCaddySite(r, inst model.Resource, base string) string {
	c := r.Config
	bindings, _ := logic.SiteBindings(c, inst.Config.Int("port"))
	var out strings.Builder
	tlsHosts := map[string]bool{}
	for _, binding := range bindings {
		writeCaddyListener(&out, r, binding, base, false)
		if caddyTLSForHost(c, binding.Host) && !tlsHosts[binding.Host] {
			tlsHosts[binding.Host] = true
			writeCaddyListener(&out, r, binding, base, true)
		}
	}
	return out.String()
}

func writeCaddyListener(out *strings.Builder, r model.Resource, binding logic.SiteBinding, base string, https bool) {
	c := r.Config
	proto, port := "http", binding.Port
	if https {
		proto, port = "https", 443
	}
	fmt.Fprintf(out, "%s://%s {\n", proto, net.JoinHostPort(binding.Host, strconv.Itoa(port)))
	prepared := c.String("saasPrepareProof") != ""
	if !prepared && !c.Bool("accessLogDisabled") {
		fmt.Fprintf(out, " log {\n  output file %s {\n   roll_disabled\n  }\n  format json\n }\n", strconv.Quote(base+"/web-logs/access.json"))
	}
	if https {
		if prepared {
			out.WriteString(saasCaddyTLSLine(filepath.Join(base, "cert")))
		} else if c.String("tlsMode") == "caddy-auto" {
			fmt.Fprintf(out, " tls %s {\n", strconv.Quote(c.String("email")))
		} else {
			fmt.Fprintf(out, " tls %s %s {\n", strconv.Quote(base+"/cert/fullchain.pem"), strconv.Quote(base+"/cert/key.pem"))
		}
		if c.Bool("clientAuthEnabled") {
			fmt.Fprintf(out, "  client_auth {\n   mode verify_if_given\n   trust_pool file %s\n  }\n",
				strconv.Quote(filepath.Join(base, "auth", c.String("probeToken"), "client-ca.pem")))
		}
		if !prepared {
			fmt.Fprintln(out, " }")
		}
	}
	fmt.Fprintln(out, " route {")
	if token := c.String("probeToken"); token != "" {
		fmt.Fprintf(out, "  handle /.opsview-health-%s {\n   header X-OpsView-Revision %s\n   respond 204\n  }\n", token, token)
	}
	if prepared {
		saasCaddyChallengeRoute(out, base+"/acme")
	} else {
		fmt.Fprintln(out, "  handle /.well-known/acme-challenge/* {")
		caddyFiles(out, base+"/acme", nil)
		fmt.Fprintln(out, "  }")
	}
	switch {
	case siteUnavailable(r):
		fmt.Fprintln(out, "  respond 403")
	case !https && caddyTLSForHost(c, binding.Host) && c.Bool("redirectHTTPS"):
		fmt.Fprintf(out, "  redir %s 301\n", strconv.Quote("https://"+net.JoinHostPort(binding.Host, "443")+"{uri}"))
	default:
		writeCaddyPolicies(out, r, https)
		writeCaddyApplication(out, r, binding, base)
	}
	fmt.Fprintln(out, " }")
	if target := c.String("redirect404Target"); target != "" && !siteUnavailable(r) {
		fmt.Fprintf(out, " handle_errors 404 {\n  redir %s 302\n }\n", caddyQuoteLiteral(target))
	}
	fmt.Fprintln(out, "}")
}

func caddyQuoteLiteral(value string) string {
	// Reserve braces and dollar signs for generated placeholders.
	return strconv.Quote(strings.NewReplacer("{", "%7B", "}", "%7D", "$", "%24").Replace(value))
}

func caddyPath(path string) string {
	if path == "/" {
		return "/*"
	}
	return path + " " + strings.TrimSuffix(path, "/") + "/*"
}

func writeCaddyPolicies(out *strings.Builder, r model.Resource, https bool) {
	c := r.Config
	if c.Bool("limitEnabled") {
		fmt.Fprintf(out, "  opsview_site_limits %s %d %d %d\n", r.ID, c.Int("maxConnections"), c.Int("perIPConnections"), c.Int("rateKB"))
	}
	if c.Bool("clientAuthEnabled") {
		if https {
			fmt.Fprintln(out, "  @noClientCert expression {http.request.tls.client.fingerprint} == ''\n  respond @noClientCert 403")
		} else {
			fmt.Fprintln(out, "  respond 403")
		}
	}
	if value := c.String("denyAddresses"); value != "" {
		fmt.Fprintln(out, "  @blockedIP remote_ip "+strings.Join(strings.Fields(value), " ")+"\n  respond @blockedIP 403")
	}
	if value := c.String("allowAddresses"); value != "" {
		fmt.Fprintln(out, "  @outsideIP not remote_ip "+strings.Join(strings.Fields(value), " ")+"\n  respond @outsideIP 403")
	}
	if paths := strings.Fields(c.String("denyPaths")); len(paths) > 0 {
		for i := range paths {
			paths[i] = caddyPath(paths[i])
		}
		fmt.Fprintln(out, "  @blockedPath path "+strings.Join(paths, " ")+"\n  respond @blockedPath 403")
	}
	if extensions := staticExtensions(c, "denyExtensions"); extensions != "" {
		fmt.Fprintf(out, "  @blockedExt path_regexp (?i)\\.(?:%s)$\n  respond @blockedExt 403\n", extensions)
	}
	rules, _ := logic.SiteAccessRules(c)
	ids := logic.SortedSiteAccess(c)
	sort.SliceStable(ids, func(i, j int) bool { return len(rules[ids[i]].Path) > len(rules[ids[j]].Path) })
	for i, id := range ids {
		rule := rules[id]
		fmt.Fprintf(out, "  @auth%d {\n   path %s\n", i, caddyPath(rule.Path))
		for _, earlier := range ids[:i] {
			path := rules[earlier].Path
			if strings.HasPrefix(path, strings.TrimSuffix(rule.Path, "/")+"/") {
				fmt.Fprintf(out, "   not path %s\n", caddyPath(path))
			}
		}
		fmt.Fprintf(out, "  }\n  basic_auth @auth%d {\n   %s %s\n  }\n", i, rule.Username, rule.Password)
	}
	headers := map[string]string{}
	raw, _ := json.Marshal(c["responseHeaders"])
	_ = json.Unmarshal(raw, &headers)
	if headers == nil {
		headers = map[string]string{}
	}
	if c.Bool("securityHeaders") {
		if headers["X-Content-Type-Options"] == "" {
			headers["X-Content-Type-Options"] = "nosniff"
		}
		if headers["Referrer-Policy"] == "" {
			headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
		}
	}
	if c.Bool("denyFrames") && headers["X-Frame-Options"] == "" {
		headers["X-Frame-Options"] = "SAMEORIGIN"
	}
	if c.Bool("corsEnabled") {
		headers["Access-Control-Allow-Origin"] = c.String("corsOrigin")
		headers["+Vary"] = "Origin"
		methods := strings.Fields(strings.ReplaceAll(c.String("corsMethods"), ",", " "))
		if len(methods) == 0 {
			methods = []string{"GET", "HEAD", "POST", "OPTIONS"}
		}
		headers["Access-Control-Allow-Methods"] = strings.Join(methods, ", ")
		if value := strings.Fields(strings.ReplaceAll(c.String("corsHeaders"), ",", " ")); len(value) > 0 {
			headers["Access-Control-Allow-Headers"] = strings.Join(value, ", ")
		}
		if c.Bool("corsCredentials") {
			headers["Access-Control-Allow-Credentials"] = "true"
		}
	}
	keys := make([]string, 0, len(headers))
	for key := range headers {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if headers[key] != "" {
			fmt.Fprintf(out, "  header %s %s\n", key, caddyQuoteLiteral(headers[key]))
		}
	}
	if c.Bool("corsEnabled") {
		fmt.Fprintln(out, "  @options method OPTIONS\n  respond @options 204")
	}
	if c.Bool("gzipEnabled") {
		fmt.Fprintf(out, "  encode gzip {\n   minimum_length 1024\n  }\n")
	}
	if c.Bool("cacheEnabled") {
		fmt.Fprintf(out, "  @cache path_regexp (?i)\\.(?:%s)$\n  header @cache Cache-Control \"public, max-age=%d\"\n", staticExtensions(c, "cacheExtensions"), c.Int("cacheSeconds"))
	}
	if c.Bool("hotlinkEnabled") {
		patterns := []string{}
		for _, host := range strings.Fields(c.String("hotlinkDomains")) {
			pattern := regexp.QuoteMeta(strings.TrimPrefix(host, "*."))
			if strings.HasPrefix(host, "*.") {
				pattern = "[^/:]+\\." + pattern
			}
			patterns = append(patterns, pattern)
		}

		fmt.Fprintln(out, "  @hotlink {")
		fmt.Fprintf(out, "   path_regexp (?i)\\.(?:%s)$\n", staticExtensions(c, "hotlinkExtensions"))
		allowed := "(?i)^https?://(?:" + strings.Join(patterns, "|") + ")(?::[0-9]+)?(?:/|$)"
		if c.Bool("hotlinkAllowEmpty") {
			allowed += "|^$"
		}
		if len(patterns) > 0 {
			fmt.Fprintln(out, "   not header_regexp Referer "+strconv.Quote(allowed))
		}
		fmt.Fprintln(out, "  }")
		status := c.Int("hotlinkStatus")
		if status == 0 {
			status = 403
		}
		fmt.Fprintf(out, "  respond @hotlink %d\n", status)
	}
}

func writeCaddyApplication(out *strings.Builder, r model.Resource, binding logic.SiteBinding, base string) {
	c := r.Config
	kind := c.String("type")
	local := kind == "php" || kind == "static"
	if local {
		fmt.Fprintln(out, "  @sensitive path_regexp (?i)(?:^|/)\\.|\\.(?:sql|bak|old|orig|ini|log)$\n  respond @sensitive 403")
		fmt.Fprintln(out, "  @privateExecutable path_regexp (?i)\\.(?:php[0-9]+|phtml|phar)(?:/|$)\n  respond @privateExecutable 403")
		if kind == "static" {
			fmt.Fprintln(out, "  @php path_regexp (?i)\\.php(?:/|$)\n  respond @php 403")
		} else if c.Bool("denyUploadPHP") {
			fmt.Fprintln(out, "  @uploadPHP path_regexp (?i)^/(?:uploads?|storage)/.*\\.php(?:/|$)\n  respond @uploadPHP 403")
		}
	}
	redirects, _ := logic.SiteRedirects(c)
	slices.SortStableFunc(redirects, func(a, b logic.SiteRedirect) int { return len(b.Path) - len(a.Path) })
	for i, rule := range redirects {
		path := rule.Path
		if !rule.Exact {
			path = caddyPath(path)
		}
		fmt.Fprintf(out, "  @redirect%d path %s\n  redir @redirect%d %s %d\n", i, path, i, caddyQuoteLiteral(rule.Target), rule.Code)
	}
	routes, _ := logic.SiteProxyRoutes(c)
	slices.SortStableFunc(routes, func(a, b logic.ProxyRoute) int { return len(b.Path) - len(a.Path) })
	for i, route := range routes {
		fmt.Fprintf(out, "  @proxy%d path %s\n", i, caddyPath(route.Path))
		writeCaddyProxy(out, fmt.Sprintf("@proxy%d", i), route)
	}
	if !local {
		if len(routes) == 0 {
			writeCaddyProxy(out, "", logic.ProxyRoute{Targets: []string{siteUpstream(r)}, Host: siteProxyHost(r), Websocket: true, ConnectTimeout: 60, ReadTimeout: 60, SendTimeout: 60})
		}
		return
	}
	if binding.Directory != "" {
		r.Config = cloneConfig(c)
		r.Config["runningDirectory"] = binding.Directory
	}
	root := siteRunningRoot(r, base)
	virtual := base64.RawURLEncoding.EncodeToString([]byte(root))
	fmt.Fprintf(out, "  vars fs opsview\n  root * %s\n", virtual)
	if kind == "php" {
		// Resolve the script inside the confined document root before handing it to FPM.
		scripts := "{path} {path}/index.php"
		if template := c.String("rewriteTemplate"); template != "none" {
			scripts += " /index.php"
		}
		fmt.Fprintf(out, "  try_files %s\n", scripts)
		fmt.Fprintln(out, "  @phpFile {\n   path *.php\n   file {path}\n  }")
		fmt.Fprintf(out, "  reverse_proxy @phpFile unix/%s/run/php.sock {\n   transport fastcgi {\n    root %s\n    split .php\n   }\n  }\n", base, strconv.Quote(root))
		fmt.Fprintln(out, "  @unhandledPHP path_regexp (?i)\\.php(?:/|$)\n  respond @unhandledPHP 404")
	} else if c.String("rewriteTemplate") == "spa" {
		fmt.Fprintln(out, "  try_files {path} {path}/ /index.html")
	}
	caddyFiles(out, root, strings.Fields(siteIndex(r)))
}

func writeCaddyProxy(out *strings.Builder, matcher string, route logic.ProxyRoute) {
	fmt.Fprintf(out, "  reverse_proxy %s %s {\n", matcher, strings.Join(route.Targets, " "))
	switch route.Host {
	case "$host":
		fmt.Fprintln(out, "   header_up Host {host}")
	case "$proxy_host":
		fmt.Fprintln(out, "   header_up Host {upstream_hostport}")
	default:
		fmt.Fprintln(out, "   header_up Host "+route.Host)
	}
	if !route.Websocket {
		fmt.Fprintln(out, "   header_up -Upgrade\n   header_up -Connection")
	}
	fmt.Fprintf(out, "   transport http {\n    dial_timeout %ds\n    response_header_timeout %ds\n    read_timeout %ds\n    write_timeout %ds\n   }\n  }\n",
		route.ConnectTimeout, route.ReadTimeout, route.ReadTimeout, route.SendTimeout)
}

func (e *Engine) prepareCaddySite(ctx context.Context, r, inst model.Resource, base string, log func(string)) error {
	user := webServiceUser(inst)
	certDir := base + "/cert"
	if err := run(ctx, log, "", nil, nil, "setfacl", "-m", "u:"+user+":--x", certDir); err != nil {
		return err
	}
	for _, path := range []string{certDir + "/key.pem", certDir + "/fullchain.pem"} {
		if _, err := os.Stat(path); err == nil {
			if err := run(ctx, log, "", nil, nil, "setfacl", "-m", "u:"+user+":r--", path); err != nil {
				return err
			}
		}
	}
	if r.Config.Bool("accessLogDisabled") {
		return nil
	}
	directory := base + "/web-logs"
	if err := os.MkdirAll(directory, 0755); err != nil {
		return err
	}
	if err := os.Chmod(directory, 0755); err != nil {
		return err
	}
	path := directory + "/access.json"
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		if err := security.WriteAtomic(path, nil, 0600); err != nil {
			return err
		}
	}
	if err := regularManagedLimit(path, directory, 1<<42); err != nil {
		return err
	}
	return run(ctx, log, "", nil, nil, "setfacl", "-m", "u:"+user+":rw-", path)
}

func probeCaddySite(ctx context.Context, r, inst model.Resource) error {
	bindings, err := logic.SiteBindings(r.Config, inst.Config.Int("port"))
	if err != nil {
		return err
	}
	deadline, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for _, binding := range bindings {
		protocol, port := "http", binding.Port
		if caddyTLSForHost(r.Config, binding.Host) && r.Config.String("tlsMode") != "caddy-auto" {
			protocol, port = "https", 443
		}
		host := strings.Replace(binding.Host, "*.", "opsview-health.", 1)
		token := r.Config.String("probeToken")
		transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		}}
		req, err := http.NewRequestWithContext(deadline, http.MethodGet, protocol+"://"+net.JoinHostPort(host, strconv.Itoa(port))+"/.opsview-health-"+token, nil)
		if err != nil {
			return err
		}
		response, err := (&http.Client{Transport: transport, Timeout: 3 * time.Second}).Do(req)
		transport.CloseIdleConnections()
		if err != nil {
			return fmt.Errorf("Caddy 未确认 %s 的入口修订：%w", binding.Host, err)
		}
		_ = response.Body.Close()
		if response.StatusCode != 204 || response.Header.Get("X-OpsView-Revision") != token {
			return fmt.Errorf("Caddy 未确认 %s 的入口修订", binding.Host)
		}
	}
	return nil
}

func (e *Engine) applySiteWebConfig(ctx context.Context, r, inst model.Resource, path string, next, old []byte, log func(string)) error {
	if inst.Config.String("software") == "caddy" {
		return e.applyCaddy(ctx, inst, path, next, old, log, func() error { return probeCaddySite(ctx, r, inst) })
	}
	return e.applyNginx(ctx, inst, path, next, old, log)
}

var caddyPasswordHash = regexp.MustCompile(`(?m)([ \t]+[A-Za-z0-9_.-]+[ \t]+)\$2[aby]\$[0-9]{2}\$[A-Za-z0-9./]{53}`)

func maskCaddyCredentials(config string) string {
	return caddyPasswordHash.ReplaceAllString(config, "${1}[OpsView:凭据已隐藏]")
}
