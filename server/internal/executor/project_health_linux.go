package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"opsview/internal/saasintegration"
)

type projectFailure struct {
	code  string
	cause error
}

func (e *projectFailure) Error() string { return fmt.Sprintf("%s: %v", e.code, e.cause) }
func (e *projectFailure) Unwrap() error { return e.cause }

// The journal status names the last completed checkpoint. Failures occur
// while preparing the next one, except for the legacy startup probe marker.
func failedInstallStage(status string) string {
	switch status {
	case "reserved":
		return "directory"
	case "directory", "probe_failed":
		return "program"
	case "program":
		return "files"
	case "files":
		return "service"
	case "service":
		return "runtime_ready"
	case "runtime_ready":
		return "homepage_ready"
	case "homepage_ready":
		return "web_ready"
	case "web_ready":
		return "https_ready"
	case "https_ready":
		return "ready"
	default:
		return "reserved"
	}
}

// Only send allowlisted codes over the paired connection. The executor journal
// retains the system error, never the HTTP body returned by a website.
func (e *Engine) recordInstallFailure(call saasintegration.ProjectCall, cause error, started time.Time) {
	item, err := e.load("project-task-" + call.Request)
	if err != nil || item.Kind != "project-task" || item.Config.String("node") != call.Node || item.Config.String("resource") != call.Site || item.Config.String("owner") != call.Principal || item.Config.String("code") != call.Code || item.Status == "ready" || item.Status == "removed" || item.Status == "removing" {
		return
	}
	code := "SITE_IDENTITY_CONFLICT"
	var failure *projectFailure
	switch {
	case errors.As(cause, &failure):
		code = failure.code
	case errors.Is(cause, errProjectStartupProbe):
		code = "SITE_PROGRAM_START_FAILED"
	case errors.Is(cause, os.ErrPermission):
		code = "SITE_DIRECTORY_PERMISSION"
	case strings.Contains(cause.Error(), "invalid initial database"), strings.Contains(cause.Error(), "installed snapshot mismatch"):
		code = "SITE_SNAPSHOT_INVALID"
	}
	failed := "reserved"
	since, _ := strconv.ParseInt(item.Config.String("started_ms"), 10, 64)
	elapsed := time.Since(started).Milliseconds()
	if since >= started.UnixMilli() {
		failed = failedInstallStage(item.Status)
		elapsed = max(0, time.Now().UnixMilli()-since)
		if item.Status == "probe_failed" {
			elapsed = int64(item.Config.Int("elapsed_ms"))
		}
	}
	durations, _ := item.Config["stage_ms"].(map[string]any)
	if durations == nil || failed == "reserved" {
		durations = make(map[string]any)
	}
	durations[failed] = elapsed
	item.Config["stage_ms"] = durations
	item.Config["failed_stage"] = failed
	item.Config["error_code"] = code
	item.Config["elapsed_ms"] = time.Since(started).Milliseconds()
	item.Config["retryable"] = code != "SITE_IDENTITY_CONFLICT"
	if err = e.save(item); err != nil {
		return
	}
}

func runtimeStatus(ctx context.Context, p projectRecord, action string) error {
	req, err := http.NewRequestWithContext(ctx, "POST", "http://site/", nil)
	if err != nil {
		return err
	}
	resp, err := projectControl(req, p, action, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// Earlier runtimes expose only the visitor health check.
	if resp.StatusCode == 404 || resp.StatusCode == 400 {
		return nil
	}
	var status struct {
		Site string `json:"site_id"`
		Code string
	}
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&status) != nil || status.Site != p.Site {
		return &projectFailure{"SITE_IDENTITY_CONFLICT", errSaaSConflict}
	}
	switch status.Code {
	case "":
		return nil
	case "SITE_ENGINE_INIT_FAILED", "SITE_ENGINE_INIT_TIMEOUT", "SITE_TEMPLATE_COMPILE_FAILED", "SITE_TEMPLATE_RENDER_FAILED", "SITE_HOMEPAGE_TIMEOUT":
		return &projectFailure{status.Code, errors.New("site runtime reported a failure")}
	default:
		return &projectFailure{"SITE_IDENTITY_CONFLICT", errSaaSConflict}
	}
}

func waitRuntime(ctx context.Context, p projectRecord, disabled bool) error {
	if !p.standalone() && !disabled {
		start, stop := context.WithTimeout(ctx, 68*time.Second)
		defer stop()
		for {
			err := runtimeStatus(start, p, "runtime-ready")
			if err == nil {
				break
			}
			var failure *projectFailure
			if errors.As(err, &failure) {
				return failure
			}
			select {
			case <-start.Done():
				return &projectFailure{"SITE_SOCKET_UNAVAILABLE", err}
			case <-time.After(300 * time.Millisecond):
			}
		}
	}
	return nil
}

func (web projectWeb) checkInstalledHome(ctx context.Context, p projectRecord, disabled bool) error {
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	if err := waitRuntime(ctx, p, disabled); err != nil {
		return err
	}
	if err := web.engine.projectStage(p, "runtime_ready"); err != nil {
		return err
	}
	if err := projectHealth(ctx, projectClient(p.socket()), "http://"+p.Domain+"/", p, disabled); err != nil {
		return err
	}
	return web.engine.projectStage(p, "homepage_ready")
}

func projectHealth(ctx context.Context, client *http.Client, url string, p projectRecord, disabled bool) error {
	tlsProbe := strings.HasPrefix(url, "https://")
	limit, attempt := 120*time.Second, 50*time.Second
	code := "SITE_HOMEPAGE_TIMEOUT"
	if tlsProbe {
		limit, attempt = 30*time.Second, 25*time.Second
		code = "SITE_HTTPS_FAILED"
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	var last error
	for ctx.Err() == nil {
		run, stop := context.WithTimeout(ctx, attempt)
		req, err := http.NewRequestWithContext(run, "GET", url, nil)
		if err != nil {
			stop()
			return err
		}
		resp, err := client.Do(req)
		if err == nil {
			data, readErr := io.ReadAll(io.LimitReader(resp.Body, (8<<20)+1))
			resp.Body.Close()
			stop()
			valid := resp.StatusCode == 200 && strings.Contains(strings.ToLower(string(data)), strings.ToLower(p.application().Healthy))
			if disabled {
				valid = resp.StatusCode == 503 && strings.Contains(string(data), p.application().Suspended)
			}
			if valid && readErr == nil && len(data) <= 8<<20 {
				return nil
			}
			last = fmt.Errorf("site health HTTP %d, bytes=%d, read=%v", resp.StatusCode, len(data), readErr)
			if !tlsProbe && !p.standalone() && !disabled && resp.StatusCode == 503 {
				probe, done := context.WithTimeout(ctx, 2*time.Second)
				diagnostic := runtimeStatus(probe, p, "render-status")
				done()
				var failure *projectFailure
				if errors.As(diagnostic, &failure) {
					return failure
				}
			}
		} else {
			stop()
			if last == nil {
				last = err
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(500 * time.Millisecond):
		}
	}
	if last == nil {
		last = ctx.Err()
	}
	return &projectFailure{code, last}
}

// A partial project may not have a unit, a running control socket or an nginx
// entry. Every existing resource must still match the original installation.
func (web projectWeb) partialOwned(p projectRecord, code string) error {
	if filepath.Base(p.Root) != code {
		return errSaaSConflict
	}
	for name, line := range map[string]string{"/etc/systemd/system/opsview-saas-" + code + ".service": "\nExecStart=" + p.command() + "\n", web.config(code): "proxy_pass http://unix:" + p.socket() + ":;"} {
		if _, err := os.Lstat(name); errors.Is(err, os.ErrNotExist) {
			continue
		}
		if !saasProtectedFile(name, false) {
			return errSaaSConflict
		}
		raw, err := os.ReadFile(name)
		if err != nil || !strings.Contains(string(raw), line) {
			return errSaaSConflict
		}
		if name == web.config(code) {
			if !strings.Contains(string(raw), "server_name "+p.Domain+";") {
				return errSaaSConflict
			}
		} else if !strings.Contains(string(raw), "\nUser=cms-"+code+"\n") || !strings.Contains(string(raw), "\nWorkingDirectory="+p.Root+"\n") {
			return errSaaSConflict
		}
	}
	u, lookupErr := user.Lookup("cms-" + code)
	if _, err := os.Lstat(p.Root); errors.Is(err, os.ErrNotExist) {
		if _, missing := lookupErr.(user.UnknownUserError); !missing {
			return errSaaSConflict
		}
		return nil
	}
	if lookupErr != nil {
		return errSaaSConflict
	}
	for _, path := range []string{p.Root, p.Root + "/site-state"} {
		st, err := os.Lstat(path)
		if path != p.Root && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !st.IsDir() {
			return errSaaSConflict
		}
		owner := st.Sys().(*syscall.Stat_t)
		if owner.Uid != 0 || strconv.Itoa(int(owner.Gid)) != u.Gid || (path == p.Root && st.Mode()&os.ModeSticky == 0) {
			return errSaaSConflict
		}
	}
	if real, err := filepath.EvalSymlinks(p.Root); err != nil || real != p.Root {
		return errSaaSConflict
	}
	owner := filepath.Join(p.Root, managedDirectoryOwner)
	if !saasProtectedFile(owner, false) {
		return errSaaSConflict
	}
	return writeProjectOwner(p)
}
