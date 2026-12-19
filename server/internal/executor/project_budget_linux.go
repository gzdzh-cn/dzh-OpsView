package executor

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"opsview/internal/saasintegration"
)

// One local socket, one authenticated peer per request. The configured list
// is an upper bound: every request re-reads the protected project record.
const budgetSocket = "/run/opsview-cms-budget.sock"

type budgetRequest struct {
	Protocol                  int
	Site, Code, Action, Token string
}
type budgetReply struct {
	Protocol, Slots, TTL     int
	Token, State, Generation string
}
type nodeLease struct {
	token   string
	expires time.Time
}
type nodeBudget struct {
	mu         sync.Mutex
	leases     map[string]nodeLease
	generation string
	capacity   map[string]time.Time
}

func wakeLimit(n nodeSample) int {
	cores := min(n.Cores, int(n.Memory>>30)/2)
	limit := 1
	switch {
	case cores >= 32:
		limit = 6
	case cores >= 16:
		limit = 4
	case cores >= 8:
		limit = 3
	case cores >= 4:
		limit = 2
	}
	if n.MemoryUsage >= 92 || n.Available < 256<<20 {
		return 0
	}
	if n.CPUUsage > 85 || n.MemoryUsage > 85 {
		return 1
	}
	return min(limit, max(1, int(n.Available>>29)))
}

func (b *nodeBudget) issue(in budgetRequest, n nodeSample, now time.Time) budgetReply {
	b.mu.Lock()
	defer b.mu.Unlock()
	for site, l := range b.leases {
		if !now.Before(l.expires) {
			delete(b.leases, site)
		}
	}
	out := budgetReply{Protocol: 1, State: "denied"}
	if b.generation == "" {
		var id [16]byte
		if _, err := rand.Read(id[:]); err != nil {
			return out
		}
		b.generation = hex.EncodeToString(id[:])
		b.capacity = map[string]time.Time{}
	}
	out.Generation = b.generation
	for site, until := range b.capacity {
		if !now.Before(until) {
			delete(b.capacity, site)
		}
	}
	lease, ok := b.leases[in.Site]
	switch in.Action {
	case "release":
		if ok && in.Token == lease.token {
			delete(b.leases, in.Site)
			out.State = "released"
		}
		return out
	case "renew":
		if !ok || in.Token != lease.token {
			return out
		}
	case "acquire":
		if ok || len(b.leases) >= wakeLimit(n) {
			out.State = "busy"
			return out
		}
		var id [24]byte
		if _, err := rand.Read(id[:]); err != nil {
			return out
		}
		lease.token = hex.EncodeToString(id[:])
	case "idle":
		delete(b.capacity, in.Site)
		out.State = "released"
		return out
	case "budget":
	default:
		return out
	}
	if in.Action != "budget" {
		lease.expires = now.Add(35 * time.Second)
		b.leases[in.Site] = lease
		out.Token = lease.token
	}
	out.State = "managed"
	// Every site has one conservative local visitor slot. Only allocate
	// additional slots while CPU and available memory still cover the reserve.
	out.Slots = 1
	delete(b.capacity, in.Site)
	extra := min(n.Cores/2, int(n.Available>>29))
	if len(b.capacity) < extra && n.MemoryUsage < 75 && n.CPUUsage < 70 {
		out.Slots = 2
		b.capacity[in.Site] = now.Add(35 * time.Second)
	}
	out.TTL = 35
	if n.MemoryUsage >= 85 {
		out.Slots = 1
		out.State = "reclaim"
	}
	return out
}

// Read enclosing cgroup limits without double-counting other processes.
func constrainedNode(n nodeSample) nodeSample {
	path := "/sys/fs/cgroup"
	raw, _ := os.ReadFile("/proc/self/cgroup")
	for line := range strings.SplitSeq(string(raw), "\n") {
		if rel, ok := strings.CutPrefix(line, "0::/"); ok && filepath.IsLocal(rel) {
			path = filepath.Join(path, rel)
		}
	}
	for {
		read := func(name string) string {
			v, _ := os.ReadFile(filepath.Join(path, name))
			return strings.TrimSpace(string(v))
		}
		if limit := metricValue(read("memory.max")); limit > 0 {
			n.Memory = min(n.Memory, limit)
			used := metricValue(read("memory.current"))
			for line := range strings.SplitSeq(read("memory.stat"), "\n") {
				if value, ok := strings.CutPrefix(line, "inactive_file "); ok {
					used -= min(used, metricValue(value))
					break
				}
			}
			n.Available = min(n.Available, limit-min(used, limit))
		}
		if cpu := strings.Fields(read("cpu.max")); len(cpu) == 2 && metricValue(cpu[0]) > 0 && metricValue(cpu[1]) > 0 {
			n.Cores = min(n.Cores, max(1, int(metricValue(cpu[0])/metricValue(cpu[1]))))
		}
		if path == "/sys/fs/cgroup" {
			break
		}
		path = filepath.Dir(path)
	}
	if n.Memory > 0 {
		n.MemoryUsage = max(n.MemoryUsage, 100*(1-float64(n.Available)/float64(n.Memory)))
	}
	return n
}

func init() { projectBudget = (*Engine).ServeProjectBudget }

// Linux access ACL: owner rw, named site accounts rw, group/others none.
func protectBudgetSocket(projects map[string]projectRecord) error {
	ids := []int{}
	for code := range projects {
		account, err := user.Lookup("cms-" + code)
		if err != nil {
			return err
		}
		uid, err := strconv.Atoi(account.Uid)
		if err != nil || uid < 100 {
			return errSaaSConflict
		}
		ids = append(ids, uid)
	}
	sort.Ints(ids)
	data := binary.LittleEndian.AppendUint32(nil, 2)
	add := func(tag, mode uint16, id int) {
		data = binary.LittleEndian.AppendUint16(data, tag)
		data = binary.LittleEndian.AppendUint16(data, mode)
		data = binary.LittleEndian.AppendUint32(data, uint32(id))
	}
	add(1, 6, -1)
	for _, id := range ids {
		add(2, 6, id)
	}
	add(4, 0, -1)
	add(16, 6, -1)
	add(32, 0, -1)
	return syscall.Setxattr(budgetSocket, "system.posix_acl_access", data, 0)
}

func (e *Engine) ServeProjectBudget(ctx context.Context, enabled string) (func(), error) {
	allowed := map[string]projectRecord{}
	for _, code := range strings.Split(enabled, ",") {
		code = strings.TrimSpace(code)
		if code == "" {
			continue
		}
		if !projectCode.MatchString(code) {
			return nil, errors.New("invalid managed project code")
		}
		p, err := e.readProject("project-" + code)
		if err == nil && p.Node != "" && p.Principal != "" && p.Request != "" && filepath.Base(p.Root) == code && saasintegration.AllowsLocalBudget(projectPolicy, p.Node, p.Principal, p.Domain) {
			allowed[code] = p
		}
	}
	if len(allowed) == 0 {
		return func() {}, nil
	}
	if st, err := os.Lstat(budgetSocket); err == nil {
		if st.Mode()&os.ModeSocket == 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
			return nil, errSaaSConflict
		}
		c, err := net.DialTimeout("unix", budgetSocket, time.Second)
		if err == nil {
			c.Close()
			return nil, errSaaSConflict
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, err
		}
		if err = os.Remove(budgetSocket); err != nil {
			return nil, err
		}
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: budgetSocket, Net: "unix"})
	if err != nil {
		return nil, err
	}
	// Only these project UIDs are authorized via SO_PEERCRED below. This socket
	// accepts no commands acting on user paths, units or other processes.
	if err = protectBudgetSocket(allowed); err != nil {
		l.Close()
		return nil, err
	}
	b := nodeBudget{leases: make(map[string]nodeLease)}
	e.budgetUsage = func() (cold, extra int) {
		b.mu.Lock()
		defer b.mu.Unlock()
		now := time.Now()
		for _, l := range b.leases {
			if now.Before(l.expires) {
				cold++
			}
		}
		for _, expiry := range b.capacity {
			if now.Before(expiry) {
				extra++
			}
		}
		return
	}
	stop := context.AfterFunc(ctx, func() { l.Close() })
	slots := make(chan struct{}, 16)
	go func() {
		for {
			c, err := l.AcceptUnix()
			if err != nil {
				return
			}
			select {
			case slots <- struct{}{}:
			default:
				c.Close()
				continue
			}
			go func() {
				defer func() { c.Close(); <-slots }()
				c.SetDeadline(time.Now().Add(time.Second))
				raw, err := c.SyscallConn()
				if err != nil {
					return
				}
				var peer *syscall.Ucred
				if raw.Control(func(fd uintptr) { peer, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED) }) != nil || peer == nil {
					return
				}
				u, err := user.LookupId(strconv.Itoa(int(peer.Uid)))
				if err != nil {
					return
				}
				code := strings.TrimPrefix(u.Username, "cms-")
				p, ok := allowed[code]
				if !ok || u.Username != "cms-"+code {
					return
				}
				pid := strconv.Itoa(int(peer.Pid))
				group, err := os.ReadFile("/proc/" + pid + "/cgroup")
				if err != nil || !strings.Contains(string(group), "/opsview-saas-"+code+".service\n") {
					return
				}
				executable, err := os.Readlink("/proc/" + pid + "/exe")
				if err != nil || executable != filepath.Join(p.Root, "site-state/bin/current/cms-site") {
					return
				}
				cur, err := e.readProject("project-" + code)
				if err != nil || cur.Site != p.Site || cur.Request != p.Request || cur.Node != p.Node || cur.Principal != p.Principal || cur.Root != p.Root || cur.Domain != p.Domain || cur.Tenant != p.Tenant || !saasintegration.AllowsLocalBudget(projectPolicy, cur.Node, cur.Principal, cur.Domain) {
					return
				}
				var req budgetRequest
				if json.NewDecoder(io.LimitReader(c, 1024)).Decode(&req) != nil || req.Protocol != 1 || req.Site != p.Site || req.Code != code {
					return
				}
				json.NewEncoder(c).Encode(b.issue(req, constrainedNode(nodeSnapshot()), time.Now()))
			}()
		}
	}()
	return func() { stop(); l.Close() }, nil
}
