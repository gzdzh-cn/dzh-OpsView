package controller

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasruntime"
)

// Observe systemd as the unprivileged panel user. A stored project record
// alone cannot confirm a live process after a crash or service stop.
func observeProject(ctx context.Context, site *model.Resource) {
	cfg := site.Config
	cfg["runtimeStatus"] = "unknown"
	delete(cfg, "projectPID")
	root := cfg.String("saasProjectRoot")
	unit := "opsview-site-process-web-" + site.ID + ".service"
	code := filepath.Base(root)
	if root != "" {
		if !saasruntime.ValidSiteProjectRoot(root) {
			return
		}
		unit = "opsview-saas-" + code + ".service"
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	raw, err := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", "--property=MainPID,User,WorkingDirectory,ActiveState,ExecStart,UnitFileState,MemoryCurrent,CPUUsageNSec,ActiveEnterTimestamp,ActiveEnterTimestampMonotonic", unit).Output()
	if err != nil {
		return
	}
	fields := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok {
			fields[key] = value
		}
	}
	if root != "" {
		executable := cfg.String("executable")
		if executable == "" {
			executable = root + "/site-state/bin/current/cms-site"
			cfg["executable"], cfg["arguments"], cfg["socketPath"] = executable, `["serve"]`, root+"/site-state/socket/site.sock"
		}
		if filepath.Dir(executable) != root+"/site-state/bin/current" || fields["User"] != "cms-"+code || fields["WorkingDirectory"] != root || !strings.Contains(fields["ExecStart"], "path="+executable+" ;") {
			return
		}
		cfg["user"] = fields["User"]
		cfg["autoStart"] = fields["UnitFileState"] == "enabled"
		observeProjectTLS(ctx, site)
	}
	cfg["projectStarted"] = fields["ActiveEnterTimestamp"]
	cfg["projectMemory"], _ = strconv.ParseUint(fields["MemoryCurrent"], 10, 64)
	cfg["projectCPU"], _ = strconv.ParseUint(fields["CPUUsageNSec"], 10, 64)
	pid, err := strconv.Atoi(fields["MainPID"])
	if fields["ActiveState"] == "active" && err == nil && pid > 1 {
		cfg["runtimeStatus"] = "ready"
		cfg["projectPID"] = pid
		uptime, err := os.ReadFile("/proc/uptime")
		if err == nil {
			first, _, _ := strings.Cut(string(uptime), " ")
			seconds, _ := strconv.ParseFloat(first, 64)
			start, _ := strconv.ParseUint(fields["ActiveEnterTimestampMonotonic"], 10, 64)
			if start > 0 && seconds >= float64(start)/1e6 {
				cfg["projectUptime"] = int64(seconds - float64(start)/1e6)
			}
		}
	} else {
		cfg["runtimeStatus"] = "stopped"
	}
}

// Read the actual local endpoint, including private-CA installations. Report
// the presented leaf and its lifetime, without asserting public chain trust.
func observeProjectTLS(ctx context.Context, site *model.Resource) {
	host := site.Name
	if !site.Config.Bool("tls") || host == "" || site.Config.String("domains") != host {
		return
	}
	dial := tls.Dialer{Config: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}}
	conn, err := dial.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", "443"))
	if err != nil {
		return
	}
	defer conn.Close()
	chain := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(chain) == 0 || chain[0].VerifyHostname(host) != nil {
		return
	}
	hash := sha256.Sum256(chain[0].Raw)
	site.Config["certificateFingerprint"] = hex.EncodeToString(hash[:])
	site.Config["certificateExpires"] = chain[0].NotAfter.UTC().Format(time.RFC3339)
	site.Config["certificateNotBefore"] = chain[0].NotBefore.UTC().Format(time.RFC3339)
}
