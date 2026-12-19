package executor

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"opsview/internal/logic"
	"opsview/internal/model"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func (e *Engine) saasNginxPreflight(ctx context.Context, ref model.Resource, host string, requireNativeHTTPS bool) (model.Config, error) {
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	bind, err := logic.SiteBindingValue(host, 80)
	if err != nil || host != bind.Host || strings.HasPrefix(host, "*.") {
		return nil, errors.New("invalid preflight authority")
	}
	status := func(blocker string) (model.Config, error) {
		return model.Config{"blocker": blocker}, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if runtime.GOOS != "linux" {
		return status("LINUX_REQUIRED")
	}
	inst, err := e.load(ref.ID)
	if err != nil || !sameSaaSNativeWebRuntime(ref, inst) {
		return status("NGINX_NOT_READY")
	}
	if requireNativeHTTPS {
		if inst.Config.Int("port") != 80 {
			return status("NGINX_NOT_READY")
		}
		if !saasDeploymentRuntimeAvailable(ctx) {
			return status("SITE_RUNTIME_NOT_READY")
		}
	}
	// Check executor state in addition to queued and registered panel bindings.
	for _, site := range e.states() {
		if site.Kind != "site" {
			continue
		}
		if hit, valid := logic.SaaSAuthorityTaken(site.Config, inst.Config.Int("port"), host); !valid {
			return status("SITE_INVENTORY_UNCERTAIN")
		} else if hit {
			return status("DOMAIN_CONFLICT")
		}
	}
	if inst.Config.String("software") == "caddy" {
		if err := e.caddy(ctx, inst, func(string) {}, "validate"); err != nil {
			return status("WEB_SERVER_CONFIG_INVALID")
		}
		if err := probeCaddyRuntime(ctx, inst); err != nil {
			return status("WEB_SERVER_NOT_READY")
		}
		return status("")
	}
	return status(e.saasNginxRuntimeBlocker(ctx, inst))
}

// The diagnostic has no authority argument and never probes a public route.
// Skip a busy node instead of competing with an in-progress site switch.
func (e *Engine) saasWebServerRuntime(ctx context.Context, ref model.Resource) (model.Config, error) {
	state := func(value string) (model.Config, error) { return model.Config{"state": value}, nil }
	if runtime.GOOS != "linux" {
		return state("unavailable")
	}
	if !e.siteMu.TryLock() {
		return state("busy")
	}
	defer e.siteMu.Unlock()
	inst, err := e.load(ref.ID)
	if err != nil || !sameSaaSNativeWebRuntime(ref, inst) {
		return state("unavailable")
	}
	check, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if inst.Config.String("software") == "caddy" {
		if err := e.webConfig(check, inst, func(string) {}, false); err != nil {
			if check.Err() != nil {
				return nil, check.Err()
			}
			return state("configuration_invalid")
		}
		if err := probeCaddyRuntime(check, inst); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return state("unavailable")
		}
		return state("ready")
	}
	blocker := e.saasNginxRuntimeBlocker(check, inst)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if check.Err() != nil && blocker != "NGINX_HEALTH_UNAVAILABLE" {
		return nil, check.Err()
	}
	switch blocker {
	case "":
		return state("ready")
	case "NGINX_CONFIG_INVALID":
		return state("configuration_invalid")
	case "NGINX_AUTH_REQUEST_REQUIRED":
		return state("module_missing")
	default:
		return state("unavailable")
	}
}

// The panel advances its row revision when recording a completed task. The
// executor saves runtime state before that commit, so the numbers can differ.
// Bind the diagnostic to the runtime fields and still probe the running config.
func sameSaaSNativeWebRuntime(ref, inst model.Resource) bool {
	return ref.ID == inst.ID && ref.Kind == "instance" && inst.Kind == "instance" &&
		model.IsWebServer(ref.Config.String("software")) && ref.Config.String("software") == inst.Config.String("software") &&
		ref.Config.String("mode") == "native" && inst.Config.String("mode") == "native" &&
		!ref.Config.Bool("installationIncomplete") && !inst.Config.Bool("installationIncomplete") &&
		ref.Config.String("catalogId") == inst.Config.String("catalogId") && ref.Config.String("version") == inst.Config.String("version") &&
		ref.Config.Int("port") == inst.Config.Int("port") && ref.Config.Int("statusPort") == inst.Config.Int("statusPort")
}

func (e *Engine) saasNginxRuntimeBlocker(ctx context.Context, inst model.Resource) string {
	if err := e.nginx(ctx, inst, func(string) {}, "-t"); err != nil {
		return "NGINX_CONFIG_INVALID"
	}
	if !e.saasNginxAuthRequest(ctx, inst) {
		return "NGINX_AUTH_REQUEST_REQUIRED"
	}
	// Verify the running loopback revision through the same probe used upon
	// Nginx reload. Never dial the proposed public hostname or trust DNS here.
	statusPort := inst.Config.Int("statusPort")
	if statusPort < 1024 || statusPort > 65535 {
		return "NGINX_HEALTH_UNAVAILABLE"
	}
	base := filepath.Join(e.Root, "instances", inst.ID)
	f, err := os.Open(filepath.Join(base, "conf", "status.conf"))
	if err != nil {
		return "NGINX_HEALTH_UNAVAILABLE"
	}
	config, err := io.ReadAll(io.LimitReader(f, 64<<10+1))
	f.Close()
	if err != nil || len(config) > 64<<10 || !strings.Contains(string(config), "server_name 127.0.0.1;") ||
		!strings.Contains(string(config), "listen 127.0.0.1:"+strconv.Itoa(statusPort)+";") {
		return "NGINX_HEALTH_UNAVAILABLE"
	}
	probe := inst
	probe.Config = model.Config{"port": statusPort}
	if err := probeNginx(ctx, probe, config); err != nil {
		return "NGINX_HEALTH_UNAVAILABLE"
	}
	return ""
}

// auth_request is compiled into native Nginx. Checking the installed binary
// also catches older packages that passed ordinary configuration validation.
func (e *Engine) saasNginxAuthRequest(ctx context.Context, inst model.Resource) bool {
	var supported bool
	err := e.nginx(ctx, inst, func(line string) {
		for _, flag := range strings.Fields(line) {
			if flag == "--with-http_auth_request_module" {
				supported = true
			}
		}
	}, "-V")
	return err == nil && supported
}

func probeCaddyRuntime(ctx context.Context, inst model.Resource) error {
	port := inst.Config.Int("statusPort")
	if port < 1024 || port > 65535 {
		return errors.New("managed Caddy status port is unavailable")
	}
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address+"/opsview-status", nil)
	if err != nil {
		return err
	}
	transport := &http.Transport{DisableKeepAlives: true}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 256))
	if err != nil || response.StatusCode != http.StatusOK || string(body) != inst.ID {
		return errors.New("managed Caddy runtime identity could not be confirmed")
	}
	return nil
}
