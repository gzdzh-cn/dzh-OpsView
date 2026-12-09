//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"opsview/internal/model"
)

func (e *Engine) saasCaddyProcess(ctx context.Context, inst model.Resource) (saasNginxProcess, error) {
	var process saasNginxProcess
	unit := serviceName(inst)
	unitFile := filepath.Join("/etc/systemd/system", unit)
	current, err := output(ctx, "systemctl", "show", "--property=FragmentPath,DropInPaths,ActiveState,MainPID", "--", unit)
	if err != nil || !saasProtectedFile(unitFile, false) {
		return process, errSaaSConflict
	}
	fields := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(current), "\n") {
		if key, value, ok := strings.Cut(line, "="); ok {
			fields[key] = value
		}
	}
	pid, err := strconv.Atoi(fields["MainPID"])
	if err != nil || pid <= 1 || fields["FragmentPath"] != unitFile || fields["ActiveState"] != "active" || fields["DropInPaths"] != "" {
		return process, errSaaSConflict
	}
	base := filepath.Join(e.Root, "instances", inst.ID)
	executable := filepath.Join(base, "runtime/bin/caddy")
	proc := filepath.Join("/proc", strconv.Itoa(pid))
	binary, err := os.Stat(executable)
	if err != nil || !saasProtectedFile(executable, true) {
		return process, errSaaSConflict
	}
	exe, err := os.Stat(filepath.Join(proc, "exe"))
	if err != nil || !os.SameFile(binary, exe) {
		return process, errSaaSConflict
	}
	cmd, err := os.ReadFile(filepath.Join(proc, "cmdline"))
	expected := []byte(executable + "\x00run\x00--config\x00" + filepath.Join(base, "conf/Caddyfile") + "\x00--adapter\x00caddyfile\x00")
	if err != nil || !bytes.Equal(cmd, expected) {
		return process, errSaaSConflict
	}
	raw, err := os.ReadFile(filepath.Join(proc, "stat"))
	if err != nil {
		return process, err
	}
	process, err = saasProcessStat(string(raw))
	if err != nil || process.pid != pid || process.state == 'Z' || process.state == 'X' {
		return saasNginxProcess{}, errSaaSConflict
	}
	return process, nil
}

func (e *Engine) saasRestartCaddy(ctx context.Context, inst model.Resource, log func(string)) error {
	before, err := e.saasCaddyProcess(ctx, inst)
	if err != nil {
		return err
	}
	if err := e.webConfig(ctx, inst, log, false); err != nil {
		return err
	}
	// Explicit drains may follow several legitimate cutovers in quick
	// succession. Reset the start counter only after identifying a live
	// managed process and validating its replacement configuration.
	if err := systemctl(ctx, log, "reset-failed", serviceName(inst)); err != nil {
		return err
	}
	if err := systemctl(ctx, log, "restart", serviceName(inst)); err != nil {
		return err
	}
	after, err := e.saasCaddyProcess(ctx, inst)
	if err != nil || after.pid == before.pid && after.start == before.start {
		return errSaaSConflict
	}
	old, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(before.pid), "stat"))
	if err == nil {
		live, parseErr := saasProcessStat(string(old))
		if parseErr != nil || live.start == before.start && live.state != 'Z' && live.state != 'X' {
			return errSaaSConflict
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return probeCaddyRuntime(ctx, inst)
}

// Inspect the running Caddy configuration over its private admin socket. The
// caller separately checks disk ownership and the actual site's HTTP and TLS.
func (e *Engine) saasCaddyReclaimSafe(ctx context.Context, inst model.Resource, blocked []string) error {
	if _, err := e.saasCaddyProcess(ctx, inst); err != nil {
		return err
	}
	base := filepath.Join(e.Root, "instances", inst.ID)
	socket := filepath.Join(base, "data/admin/caddy.sock")
	admin, err := os.Lstat(filepath.Dir(socket))
	if err != nil || !admin.IsDir() || admin.Mode().Perm()&0077 != 0 {
		return errSaaSConflict
	}
	info, err := os.Lstat(socket)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return errSaaSConflict
	}
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/config/", nil)
	if err != nil {
		return err
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return errSaaSConflict
	}
	defer resp.Body.Close()
	const limit = 32 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(raw) > limit || resp.StatusCode != http.StatusOK || !json.Valid(raw) || !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
		return errSaaSConflict
	}
	for _, ref := range blocked {
		if ref == "" || bytes.Contains(raw, []byte(ref)) {
			return errors.New("运行中的 Caddy 入口仍引用待退役资源")
		}
	}
	return ctx.Err()
}
