package executor

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"opsview/internal/saasintegration"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type nodeSample struct {
	BudgetState                                                    string `json:"node_budget_state,omitempty"`
	ColdLimit, ColdLeases, ExtraSlots                              int
	Time                                                           int64
	Arch, OS, Host                                                 string
	Cores                                                          int
	Memory, Available, Disk, Free, RxBPS, TxBPS, ReadBPS, WriteBPS uint64
	CPUUsage, MemoryUsage                                          float64
}

var nodeCounters struct {
	sync.Mutex
	idle, total, rx, tx, read, write uint64
	previous                         time.Time
	last                             nodeSample
}

func metricValue(s string) uint64 { v, _ := strconv.ParseUint(s, 10, 64); return v }
func nodeSnapshot() nodeSample {
	nodeCounters.Lock()
	defer nodeCounters.Unlock()
	now := time.Now()
	elapsed := now.Sub(nodeCounters.previous).Seconds()
	if elapsed < 1 {
		return nodeCounters.last
	}
	m := nodeSample{Time: now.Unix(), Arch: runtime.GOARCH, OS: runtime.GOOS, Cores: runtime.NumCPU()}
	m.Host, _ = os.Hostname()
	raw, _ := os.ReadFile("/proc/meminfo")
	for line := range strings.SplitSeq(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			m.Memory = metricValue(f[1]) * 1024
		case "MemAvailable:":
			m.Available = metricValue(f[1]) * 1024
		}
	}
	if m.Memory > 0 {
		m.MemoryUsage = 100 * (1 - float64(m.Available)/float64(m.Memory))
	}
	var disk syscall.Statfs_t
	if syscall.Statfs("/www/wwwroot", &disk) == nil {
		unit := disk.Frsize
		if unit <= 0 {
			unit = disk.Bsize
		}
		m.Disk = disk.Blocks * uint64(unit)
		m.Free = disk.Bavail * uint64(unit)
	}
	raw, _ = os.ReadFile("/proc/stat")
	f := strings.Fields(strings.SplitN(string(raw), "\n", 2)[0])
	if len(f) >= 9 {
		var total uint64
		for _, v := range f[1:9] {
			total += metricValue(v)
		}
		idle := metricValue(f[4]) + metricValue(f[5])
		if total > nodeCounters.total && idle >= nodeCounters.idle {
			m.CPUUsage = 100 * (1 - float64(idle-nodeCounters.idle)/float64(total-nodeCounters.total))
		}
		nodeCounters.idle, nodeCounters.total = idle, total
	}
	raw, _ = os.ReadFile("/proc/net/dev")
	var rx, tx uint64
	for line := range strings.SplitSeq(string(raw), "\n") {
		p := strings.Fields(line)
		if len(p) > 9 && p[0] != "lo:" {
			rx += metricValue(p[1])
			tx += metricValue(p[9])
		}
	}
	// Report physical disk counters once. Skip partitions and virtual devices
	// to avoid counting the same I/O at multiple layers.
	raw, _ = os.ReadFile("/proc/diskstats")
	var read, write uint64
	for line := range strings.SplitSeq(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		if _, err := os.Stat(filepath.Join("/sys/block", fields[2], "device")); err != nil {
			continue
		}
		read += metricValue(fields[5]) * 512
		write += metricValue(fields[9]) * 512
	}
	if !nodeCounters.previous.IsZero() {
		m.ReadBPS = uint64(float64(read-min(read, nodeCounters.read)) / elapsed)
		m.WriteBPS = uint64(float64(write-min(write, nodeCounters.write)) / elapsed)
		m.RxBPS = uint64(float64(rx-min(rx, nodeCounters.rx)) / elapsed)
		m.TxBPS = uint64(float64(tx-min(tx, nodeCounters.tx)) / elapsed)
	}
	nodeCounters.rx, nodeCounters.tx = rx, tx
	nodeCounters.read, nodeCounters.write = read, write
	nodeCounters.previous = now
	nodeCounters.last = m
	return m
}

type siteMetric struct {
	Runtime                     *renderSample `json:",omitempty"`
	MemoryCurrent, PSS          uint64
	Site, Code, Request, State  string
	PID, RSS, CPUTime, Restarts uint64
	CertificateExpires          int64          `json:",omitempty"`
	Traffic                     *siteCounters  `json:",omitempty"`
	Ingress                     *ingressSample `json:",omitempty"`
}
type siteCounters struct {
	Requests, HTML, Hits, Templates, Rendered, Throttled, Active, Millis, Started int64
	QueueMicros, WasmMicros                                                       int64
	Codes                                                                         [6]int64
	Buckets                                                                       [26]int64
	Pages                                                                         [6]int64
	ContentVersion, PublishedVersion                                              uint64
	Version                                                                       string
	Slots                                                                         int
}

var metricVersion = regexp.MustCompile(`^v[0-9]{1,8}\.[0-9]{1,8}\.[0-9]{1,8}$`)

// Count completed Nginx access records separately from application requests.
// Only a bounded suffix is read, and no log text crosses the machine API.
type ingressSample struct {
	Requests, Since int64
	Partial         bool
}
type logCursor struct {
	inode  uint64
	offset int64
	ingressSample
}

var ingressLogs = struct {
	sync.Mutex
	cursors map[string]logCursor
}{cursors: make(map[string]logCursor)}

func (e *Engine) ingressMetrics(code, request string) *ingressSample {
	path := filepath.Join(e.Root, "sites", "project-"+code, "logs", "access.log")
	if real, err := filepath.EvalSymlinks(path); err != nil || real != path {
		return nil
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Sys().(*syscall.Stat_t).Nlink != 1 {
		return nil
	}
	inode := st.Sys().(*syscall.Stat_t).Ino
	ingressLogs.Lock()
	defer ingressLogs.Unlock()
	key := code + "/" + request
	cursor, ok := ingressLogs.cursors[key]
	if !ok || inode != cursor.inode || st.Size() < cursor.offset {
		if !ok && len(ingressLogs.cursors) >= 4096 {
			clear(ingressLogs.cursors)
		}
		cursor = logCursor{inode: inode, offset: st.Size(), ingressSample: ingressSample{Since: time.Now().Unix()}}
	}
	const maxBytes = 1 << 20
	size := st.Size() - cursor.offset
	if size > maxBytes {
		cursor.Partial = true
		cursor.offset = st.Size() - maxBytes
		size = maxBytes
	}
	if size > 0 {
		data := make([]byte, size)
		if _, err := f.ReadAt(data, cursor.offset); err != nil {
			return nil
		}
		cursor.Requests += int64(bytes.Count(data, []byte{'\n'}))
		cursor.offset += size
	}
	ingressLogs.cursors[key] = cursor
	return &cursor.ingressSample
}

// Inspect only the certificate served by the local project listener. A private
// CA or expired certificate can fail trust validation and still have a useful
// expiry date. Never send application data or report another virtual host.
func projectExpiry(parent context.Context, domain string) int64 {
	ctx, cancel := context.WithTimeout(parent, 250*time.Millisecond)
	defer cancel()
	dialer := tls.Dialer{Config: &tls.Config{ServerName: domain}}
	conn, err := dialer.DialContext(ctx, "tcp", "127.0.0.1:443")
	if err == nil {
		defer conn.Close()
		return conn.(*tls.Conn).ConnectionState().PeerCertificates[0].NotAfter.Unix()
	}
	var invalid *tls.CertificateVerificationError
	if errors.As(err, &invalid) && len(invalid.UnverifiedCertificates) > 0 {
		leaf := invalid.UnverifiedCertificates[0]
		if leaf.VerifyHostname(domain) == nil {
			return leaf.NotAfter.Unix()
		}
	}
	return 0
}

func (e *Engine) projectMetrics(w http.ResponseWriter, r *http.Request, call saasintegration.ProjectCall) error {
	w.Header().Set("Content-Type", "application/json")
	if call.Action == "metrics-capabilities" {
		return json.NewEncoder(w).Encode(map[string]any{"protocol": 1, "batch": 32, "scope": "metrics.read", "metrics": []string{"system", "sites", "projects"}, "systemSeconds": 15, "siteSeconds": 60})
	}
	if call.Action == "metrics-system" {
		n := constrainedNode(nodeSnapshot())
		n.BudgetState = "disabled"
		if e.budgetUsage != nil {
			n.BudgetState = "managed"
			n.ColdLimit = wakeLimit(n)
			n.ColdLeases, n.ExtraSlots = e.budgetUsage()
			if n.MemoryUsage >= 85 {
				n.BudgetState = "reclaim"
			}
		}
		return json.NewEncoder(w).Encode(n)
	}
	var refs []struct{ Code, Site, Request string }
	if json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&refs) != nil || len(refs) > 32 {
		return errSaaSConflict
	}
	result := make([]siteMetric, 0, len(refs))
	for _, ref := range refs {
		if !projectCode.MatchString(ref.Code) {
			return errSaaSConflict
		}
		p, err := e.readProject("project-" + ref.Code)
		if err != nil || p.Site != ref.Site || p.Request != ref.Request || p.Principal != call.Principal || p.Node != call.Node || filepath.Base(p.Root) != ref.Code || !call.AllowsDomain(projectPolicy, p.Domain) {
			return errSaaSConflict
		}
		m := siteMetric{Site: p.Site, Code: ref.Code, Request: p.Request}
		ctx, cancel := context.WithTimeout(r.Context(), time.Second)
		raw, _ := output(ctx, "systemctl", "show", "opsview-saas-"+ref.Code+".service", "--property=ActiveState,MainPID,CPUUsageNSec,NRestarts,MemoryCurrent")
		for line := range strings.SplitSeq(raw, "\n") {
			key, val, _ := strings.Cut(line, "=")
			switch key {
			case "ActiveState":
				m.State = val
			case "MemoryCurrent":
				m.MemoryCurrent = metricValue(val)
			case "MainPID":
				m.PID = metricValue(val)
			case "CPUUsageNSec":
				m.CPUTime = metricValue(val)
			case "NRestarts":
				m.Restarts = metricValue(val)
			}
		}
		if m.PID > 0 {
			rollup, _ := os.ReadFile(filepath.Join("/proc", strconv.FormatUint(m.PID, 10), "smaps_rollup"))
			for line := range strings.SplitSeq(string(rollup), "\n") {
				if fields := strings.Fields(line); len(fields) > 1 && fields[0] == "Pss:" {
					m.PSS = metricValue(fields[1]) * 1024
					break
				}
			}
			// MemoryCurrent includes the unit's page cache. RSS belongs to the main process.
			status, _ := os.ReadFile(filepath.Join("/proc", strconv.FormatUint(m.PID, 10), "status"))
			for line := range strings.SplitSeq(string(status), "\n") {
				if fields := strings.Fields(line); len(fields) > 1 && fields[0] == "VmRSS:" {
					m.RSS = metricValue(fields[1]) * 1024
					break
				}
			}
		}
		if call.Action == "metrics-sites" {
			m.Ingress = e.ingressMetrics(ref.Code, ref.Request)
			m.CertificateExpires = projectExpiry(ctx, p.Domain)
			if res, err := projectControl(r.WithContext(ctx), p, "metrics", nil); err == nil {
				var data struct {
					siteCounters
					renderSample
				}
				if res.StatusCode == 200 && json.NewDecoder(io.LimitReader(res.Body, 8192)).Decode(&data) == nil {
					if !metricVersion.MatchString(data.Version) {
						data.Version = ""
					}
					if data.renderSample.valid() {
						m.Runtime = &data.renderSample
					}
					m.Traffic = &data.siteCounters
				}
				res.Body.Close()
			}
		}
		cancel()
		result = append(result, m)
	}
	if !call.Authorized(projectPolicy) {
		return errSaaSConflict
	}
	return json.NewEncoder(w).Encode(result)
}

type renderSample struct {
	Pressure   string `json:"resource_pressure,omitempty"`
	State      string `json:"wasm_state"`
	Active     int    `json:"wasm_active"`
	Standby    int    `json:"wasm_standby"`
	Starting   int    `json:"wasm_starting"`
	ColdStarts int64  `json:"wasm_cold_starts"`
	InitMS     int64  `json:"wasm_init_ms"`
	Reclaims   int64  `json:"wasm_reclaims"`
	Closes     int64  `json:"wasm_runtime_closes"`
	Memory     int64  `json:"wasm_memory_bytes"`
	Last       int64  `json:"last_render_at"`
	Queue      int    `json:"render_queue"`
	WaitMS     int64  `json:"render_wait_ms"`
	Cache      string `json:"compilation_cache"`
	Budget     string `json:"node_budget_state"`
	GoHeap     uint64 `json:"go_heap_bytes"`
}

// Project processes cannot use the metrics channel for arbitrary strings.
func (s renderSample) valid() bool {
	switch s.Pressure {
	case "", "normal", "busy", "high", "critical":
	default:
		return false
	}
	switch s.State {
	case "cold", "starting", "ready", "active", "warm", "idle", "draining", "backoff":
	default:
		return false
	}
	switch s.Budget {
	case "local", "managed", "busy", "reclaim", "denied":
	default:
		return false
	}
	switch s.Cache {
	case "", "disabled", "miss", "hit", "rebuilt", "unavailable", "failed", "uncached", "corrupt":
	default:
		return false
	}
	return s.Active >= 0 && s.Active <= 24 && s.Standby >= 0 && s.Standby <= 24 && s.Starting >= 0 && s.Starting <= 1 && s.ColdStarts >= 0 && s.Memory >= 0 && s.Queue >= 0 && s.Queue <= 128 && s.InitMS >= 0 && s.WaitMS >= 0 && s.Last >= 0 && s.Closes >= 0 && s.Reclaims >= 0
}
