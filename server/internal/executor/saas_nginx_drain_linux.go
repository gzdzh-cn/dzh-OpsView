//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"opsview/internal/model"
)

type saasNginxProcess struct {
	pid, parent int
	start       uint64
	state       byte
}

type saasNginxGeneration struct {
	master  saasNginxProcess
	workers map[int]uint64
}

// proc start time distinguishes a reused PID from an existing worker.
// The command name may itself contain parentheses and spaces.
func saasProcessStat(raw string) (saasNginxProcess, error) {
	var p saasNginxProcess
	nameAt, endAt := strings.Index(raw, " ("), strings.LastIndex(raw, ") ")
	if nameAt <= 0 || endAt <= nameAt {
		return p, errSaaSConflict
	}
	tail := strings.Fields(raw[endAt+2:])
	if len(tail) < 20 || len(tail[0]) != 1 {
		return p, errSaaSConflict
	}
	var err error
	if p.pid, err = strconv.Atoi(raw[:nameAt]); err != nil || p.pid <= 0 {
		return p, errSaaSConflict
	}
	if p.parent, err = strconv.Atoi(tail[1]); err != nil || p.parent < 0 {
		return p, errSaaSConflict
	}
	if p.start, err = strconv.ParseUint(tail[19], 10, 64); err != nil || p.start == 0 {
		return p, errSaaSConflict
	}
	p.state = tail[0][0]
	return p, nil
}

func saasNginxProcesses(ctx context.Context, base string) (saasNginxGeneration, error) {
	return saasNginxProcessGeneration(ctx, base, true)
}

func saasNginxProcessGeneration(ctx context.Context, base string, exclusive bool) (saasNginxGeneration, error) {
	out := saasNginxGeneration{workers: map[int]uint64{}}
	baseConf := filepath.Join(base, "conf/nginx.conf")
	pidPath := filepath.Join(base, "logs/nginx.pid")
	if !saasProtectedFile(pidPath, false) {
		return out, errSaaSConflict
	}
	data, err := os.ReadFile(pidPath)
	if err != nil || len(data) > 32 {
		return out, errSaaSConflict
	}
	master, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || master <= 1 {
		return out, errSaaSConflict
	}
	binaryPath := filepath.Join(base, "runtime/sbin/nginx")
	binary, err := os.Stat(binaryPath)
	if err != nil || !binary.Mode().IsRegular() {
		return out, errSaaSConflict
	}
	proc, err := os.ReadDir("/proc")
	if err != nil {
		return out, err
	}
	for _, d := range proc {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		path := filepath.Join("/proc", d.Name())
		cmd, err := os.ReadFile(filepath.Join(path, "cmdline"))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return out, err
		}
		title := string(bytes.SplitN(cmd, []byte{0}, 2)[0])
		translated := false
		if title == binaryPath && translatedProgram(path, binaryPath, "opsview-instance-"+filepath.Base(base)) {
			translated = true
			if pid == master {
				title = "nginx: master process " + strings.ReplaceAll(string(cmd), "\x00", " ")
			} else {
				title = "nginx: worker process"
			}
		}
		if pid != master && !strings.HasPrefix(title, "nginx: ") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(path, "stat"))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return out, err
		}
		info, err := saasProcessStat(string(raw))
		if err != nil || info.pid != pid {
			return out, errSaaSConflict
		}
		if info.state == 'Z' || info.state == 'X' {
			continue
		}
		if pid == master {
			exe, err := os.Stat(filepath.Join(path, "exe"))
			if err != nil || (!translated && !os.SameFile(binary, exe)) || !strings.HasPrefix(title, "nginx: master process ") ||
				!strings.Contains(" "+title+" ", " -c "+baseConf+" ") {
				return out, errSaaSConflict
			}
			out.master = info
			continue
		}
		// A second master or an unrecognized live process cannot attest to
		// the absence of old views of this host's release directory.
		if info.parent != master {
			if exclusive || strings.Contains(" "+title+" ", " -c "+baseConf+" ") {
				return out, errSaaSConflict
			}
			continue
		}
		switch {
		case title == "nginx: worker process" || title == "nginx: worker process is shutting down":
			out.workers[pid] = info.start
		case title == "nginx: cache manager process", title == "nginx: cache loader process":
			// These are not request serving workers.
		default:
			return out, errSaaSConflict
		}
	}
	if out.master.pid != master || len(out.workers) == 0 {
		return out, errSaaSConflict
	}
	return out, nil
}

func waitSaaSNginxDrain(ctx context.Context, base string, before saasNginxGeneration, exclusive bool) error {
	drain := time.NewTicker(100 * time.Millisecond)
	defer drain.Stop()
	for {
		next, err := saasNginxProcessGeneration(ctx, base, exclusive)
		if err == nil && before.drained(next) {
			return ctx.Err()
		}
		select {
		case <-ctx.Done():
			return errors.Join(ctx.Err(), errors.New("older Nginx workers have not all exited"))
		case <-drain.C:
		}
	}
}

func (g saasNginxGeneration) drained(next saasNginxGeneration) bool {
	if g.master.pid == 0 || g.master.pid != next.master.pid || g.master.start != next.master.start || len(next.workers) == 0 {
		return false
	}
	for pid, start := range g.workers {
		if next.workers[pid] == start {
			return false
		}
	}
	return true
}

// Dump only inside the executor. An included vhost can contain unrelated
// secrets. Never emit the dump (or its parser diagnostics) as task logs.
func (e *Engine) saasWebReclaimSafe(ctx context.Context, instance model.Resource, blocked []string) error {
	if instance.Config.String("software") == "caddy" {
		return e.saasCaddyReclaimSafe(ctx, instance, blocked)
	}
	base := filepath.Join(e.Root, "instances", instance.ID)
	cmd := exec.CommandContext(ctx, filepath.Join(base, "runtime/sbin/nginx"),
		"-p", base+"/runtime/", "-c", filepath.Join(base, "conf/nginx.conf"), "-T")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	const capBytes = 32 << 20
	data, readErr := io.ReadAll(io.LimitReader(stdout, capBytes+1))
	if len(data) > capBytes || readErr != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return errSaaSConflict
	}
	if err := cmd.Wait(); err != nil || !bytes.HasPrefix(data, []byte("# configuration file ")) {
		return errSaaSConflict
	}
	for _, value := range blocked {
		if value == "" || bytes.Contains(data, []byte(value)) {
			return errors.New("an ingress configuration still references the retired release")
		}
	}
	return ctx.Err()
}

// Reload unchanged configuration without stopping the ingress. A successful
// new probe alone is insufficient: an older worker may still hold a request.
func (e *Engine) saasDrainReclaimWeb(ctx context.Context, inst model.Resource, blocked []string) error {
	return e.saasDrainReclaimWebWithin(ctx, inst, blocked, 10*time.Second)
}

func (e *Engine) saasDrainReclaimWebWithin(ctx context.Context, inst model.Resource, blocked []string, nginxTimeout time.Duration) error {
	if inst.Config.String("software") == "caddy" {
		check, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if err := e.saasRestartCaddy(check, inst, func(string) {}); err != nil {
			return err
		}
		return e.saasCaddyReclaimSafe(check, inst, blocked)
	}
	check, cancel := context.WithTimeout(ctx, nginxTimeout)
	defer cancel()
	base := filepath.Join(e.Root, "instances", inst.ID)
	if err := e.saasWebReclaimSafe(check, inst, blocked); err != nil {
		return err
	}
	before, err := saasNginxProcesses(check, base)
	if err != nil {
		return fmt.Errorf("Nginx workers could not be attributed to the managed ingress: %w", err)
	}
	if err := e.nginx(check, inst, func(string) {}, "-s", "reload"); err != nil {
		return errSaaSConflict
	}
	if err := waitSaaSNginxDrain(check, base, before, true); err != nil {
		return err
	}
	return e.saasWebReclaimSafe(check, inst, blocked)
}
