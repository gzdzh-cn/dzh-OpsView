//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"opsview/internal/logic"
	"opsview/internal/model"
	"opsview/internal/saasruntime"
)

type saasCandidateTLS struct {
	Host, Directory, Fingerprint string
}

func (e *Engine) saasPrivateWebServer(ctx context.Context, inst model.Resource, base string, revision saasActivated, layout saasLayout, definition *saasruntime.Definition) error {
	return e.saasPrivateWebServerProbe(ctx, inst, base, revision, layout, definition, nil)
}

func (e *Engine) saasPrivateDomainHandoffCandidate(ctx context.Context, root *os.Root, q SaaSTargetHandoffBinding, site, inst model.Resource,
	base string, revision saasActivated, layout saasLayout, definition *saasruntime.Definition) error {
	binding, directory, err := e.readStoppedDomainBinding(q, site, root)
	if err != nil || definition == nil {
		return errors.Join(err, errSaaSConflict)
	}
	for _, m := range binding.Set.Members {
		dir, err := filepath.Rel(e.Root, filepath.Join(directory, saasHash([]byte(m.Domain))))
		if err != nil {
			return err
		}
		cert, err := safePath(e.Root, dir)
		if err != nil {
			return err
		}
		tls := saasCandidateTLS{Host: m.Domain, Directory: cert, Fingerprint: m.Leaf}
		if err := e.saasPrivateWebServerProbe(ctx, inst, base, revision, layout, definition, &tls); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (e *Engine) saasPrivateWebServerProbe(ctx context.Context, inst model.Resource, base string, revision saasActivated, layout saasLayout, definition *saasruntime.Definition, https *saasCandidateTLS) error {
	if !saasConfigRoot.MatchString(base) || !saasID.MatchString(revision.Revision) || !validateSaaSLayout(layout) {
		return errors.New("invalid private static ingress")
	}
	scratch, err := os.MkdirTemp("/tmp", "opsview-candidate-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(scratch)
	socket := filepath.Join(scratch, "http.sock")
	host, scheme := "candidate.invalid", "http"
	listen, authority := "unix:"+socket, "candidate[.]invalid"
	var managed *saasManagedIngress
	var tlsConfig *tls.Config
	if https != nil {
		if !saasConfigRoot.MatchString(https.Directory) || filepath.Clean(https.Directory) != https.Directory ||
			!saasDigest.MatchString(https.Fingerprint) || !logic.Domain.MatchString(https.Host) || !strings.Contains(https.Host, ".") ||
			net.ParseIP(https.Host) != nil || definition == nil {
			return errSaaSConflict
		}
		host, scheme = https.Host, "https"
		listen += " ssl"
		authority, _ = saasIngressAuthority(host, 443, 443)
		managed = &saasManagedIngress{authority: host, certDir: https.Directory}
		tlsConfig = &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, VerifyConnection: saasVerifyPeerFingerprint(https.Fingerprint)}
	}
	var runtimeSocket string
	var routeNames []string
	if definition != nil {
		runtimeSocket = filepath.Join(scratch, "dynamic.sock")
		routeNames = saasRuntimeRoutes(*definition)
		closeService, err := saasCandidateRuntime(ctx, scratch, runtimeSocket, base, host, scheme, *definition, layout)
		if err != nil {
			return err
		}
		defer closeService()
	}
	var config []byte
	var binary, configPath string
	var args []string
	caddy := inst.Config.String("software") == "caddy"
	if caddy {
		config, err = saasCaddyCandidateConfig(layout, base, host, scratch, revision.Revision, runtimeSocket, routeNames, https)
		binary = filepath.Join(e.Root, "instances", inst.ID, "runtime/bin/caddy")
		configPath = filepath.Join(scratch, "Caddyfile")
		args = []string{"run", "--config", configPath, "--adapter", "caddyfile"}
	} else {
		var server []byte
		server, err = layout.staticIngress(base, host, listen, authority, revision.Revision, runtimeSocket, routeNames, managed)
		config = []byte("daemon off; master_process off; error_log stderr crit; pid " + scratch + "/nginx.pid; events { worker_connections 32; }\nhttp { access_log off; server_tokens off; client_body_temp_path body; proxy_temp_path proxy; fastcgi_temp_path fastcgi; uwsgi_temp_path uwsgi; scgi_temp_path scgi;\n")
		config = append(append(config, server...), '}')
		binary = filepath.Join(e.Root, "instances", inst.ID, "runtime/sbin/nginx")
		configPath = filepath.Join(scratch, "nginx.conf")
		args = []string{"-p", scratch + "/", "-c", configPath}
	}
	if err != nil {
		return err
	}
	if err := os.WriteFile(configPath, config, 0600); err != nil {
		return err
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// The socket is inside the private scratch directory. The verifier
	// does not hold an admin or public listener and stops on executor exit.
	command := exec.CommandContext(probeCtx, binary, args...)
	if caddy {
		command.Env = append(os.Environ(), caddyEnvironment(scratch)...)
	}
	command.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := command.Start(); err != nil {
		return err
	}
	defer command.Wait()
	defer command.Process.Kill()
	transport := &http.Transport{DisableCompression: true, TLSClientConfig: tlsConfig, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	origin := scheme + "://" + host
	site := ""
	if definition != nil {
		site = definition.Site
	}
	if err := saasProbeStatic(probeCtx, client, origin, host, site, revision, layout); err != nil {
		return err
	}
	if definition != nil {
		return saasProbeCandidateRuntime(probeCtx, client, origin, revision.Revision, *definition)
	}
	return nil
}

// This is a disposable private candidate check. It uses a separate SQLite
// directory, so candidate probes cannot leave records in site visitor data.
func saasCandidateRuntime(ctx context.Context, scratch, socket, versionDir, host, scheme string, def saasruntime.Definition, layout saasLayout) (func(), error) {
	database := filepath.Join(scratch, "state")
	if err := os.Mkdir(database, 0700); err != nil {
		return nil, err
	}
	store, err := saasruntime.OpenMessages(ctx, database, def.Site)
	if err != nil {
		return nil, err
	}
	stop := func(err error) (func(), error) { _ = store.Close(); return nil, err }
	policy := saasruntime.AccessPolicy{Site: def.Site, Authorities: []string{host}, Expires: time.Now().Add(time.Hour), Enabled: true, ContentEnabled: true, FormsEnabled: true}
	cdnRedirect := saasruntime.NewCDNRedirector()
	fallback := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua := strings.ToLower(r.UserAgent())
		device := "pc"
		if strings.Contains(ua, "mobile") || strings.Contains(ua, "android") || strings.Contains(ua, "iphone") {
			device = "mobile"
		}
		for _, f := range layout.Files {
			if f.CDN && f.URL == r.URL.Path && r.Header.Get("X-OpsView-CDN-Route") == "1" {
				if err := cdnRedirect(w, r, def.Site, f.URL, f.SHA256, f.CDNBinding, policy.Expires); err != nil {
					http.Error(w, "SITE_CDN_UNAVAILABLE", http.StatusServiceUnavailable)
				}
				return
			}
			if f.URL != r.URL.Path || f.Device != device {
				continue
			}
			data, err := os.ReadFile(filepath.Join(versionDir, f.SHA256))
			if err != nil || int64(len(data)) != f.Size || saasHash(data) != f.SHA256 {
				http.Error(w, "candidate file changed", http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			http.ServeContent(w, r, "page.html", time.Time{}, bytes.NewReader(data))
			return
		}
		http.NotFound(w, r)
	})
	runtime, err := def.Runtime(store, policy, scheme, fallback)
	if err != nil {
		return stop(err)
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return stop(err)
	}
	if err := os.Chmod(socket, 0600); err != nil {
		_ = listener.Close()
		return stop(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/__opsview/permit" && r.Host == host {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		runtime.Serve(w, r, "127.0.0.1")
	}), ReadHeaderTimeout: time.Second, ReadTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second, MaxHeaderBytes: 8 << 10}
	done := make(chan struct{})
	go func() { defer close(done); _ = server.Serve(listener) }()
	return func() { _ = listener.Close(); _ = server.Close(); <-done; _ = store.Close() }, nil
}

func saasProbeCandidateRuntime(ctx context.Context, client *http.Client, origin, revision string, definition saasruntime.Definition) error {
	request := func(method, route, device string, status int, mime string) ([]byte, error) {
		var payload io.Reader
		if method == http.MethodPost {
			payload = strings.NewReader("{}")
		}
		r, err := http.NewRequestWithContext(ctx, method, origin+route, payload)
		if err != nil {
			return nil, err
		}
		r.Header.Set("User-Agent", "OpsView "+device)
		if payload != nil {
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", origin)
		}
		response, err := client.Do(r)
		if err != nil {
			return nil, err
		}
		defer response.Body.Close()
		body, err := io.ReadAll(io.LimitReader(response.Body, 8<<20+1))
		if err != nil || len(body) > 8<<20 || response.StatusCode != status || (status == 200 && response.Header.Get("X-OpsView-Revision") != revision) ||
			(mime != "" && !strings.HasPrefix(response.Header.Get("Content-Type"), mime)) {
			return nil, errors.New("candidate dynamic route did not confirm expected revision")
		}
		return body, nil
	}
	for _, key := range slices.Sorted(maps.Keys(definition.Forms)) {
		out, err := request(http.MethodPost, "/__site/forms/"+strings.ReplaceAll(key, ":", "/")+"/challenge", "pc", 200, "application/json")
		var result struct {
			Code string
			Data saasruntime.FormChallenge
		}
		if err != nil || json.Unmarshal(out, &result) != nil || result.Code != "OK" || !saasDigest.MatchString(result.Data.Token) {
			return errors.New("candidate form challenge unavailable")
		}
		captchaRequired := !definition.Forms[key].CaptchaOptional
		if result.Data.CaptchaRequired != captchaRequired ||
			captchaRequired && !strings.HasPrefix(result.Data.Captcha, "data:image/png;base64,") ||
			!captchaRequired && result.Data.Captcha != "" {
			return errors.New("candidate form challenge unavailable")
		}
		// Every definition has already been validated against the bundle.
		// Probe one real challenge, avoiding the visitor throttle and sample writes.
		break
	}
	for _, key := range slices.Sorted(maps.Keys(definition.Counters)) {
		path := "/index.php?m=api&c=Ajax&a=arcclick&type=lists&_ajax=1&aid=" + key
		out, err := request(http.MethodGet, path, "pc", 200, "text/plain")
		if err != nil || string(out) != strconv.FormatUint(uint64(definition.Counters[key].Baseline), 10) {
			return errors.New("candidate counter unavailable")
		}
		break
	}
	if def := definition.Search; def != nil {
		checkSearch := func(route string, catalog *saasruntime.SearchCatalog) error {
			if catalog == nil {
				return nil
			}
			const keyword = "检测123"
			code, content := 200, "text/html"
			for _, prohibited := range catalog.Options.Tabu {
				if prohibited != "" && strings.Contains(keyword, strings.ToLower(prohibited)) && catalog.Options.Contract == 1 {
					code, content = 400, "text/plain"
					break
				}
			}
			for _, device := range []string{"pc", "mobile"} {
				raw, err := request(http.MethodGet, route+"?"+url.Values{"keywords": {keyword}}.Encode(), device, code, content)
				if err != nil || (code == 400 && string(raw) != "SEARCH_KEYWORD_FORBIDDEN\n") {
					return errors.New("candidate search unavailable")
				}
			}
			return nil
		}
		if err := checkSearch("/search.html", def.Default); err != nil {
			return err
		}
		for mark, catalog := range def.Languages {
			if err := checkSearch(def.Homes[mark]+"search.html", catalog); err != nil {
				return err
			}
		}
	}
	return nil
}
