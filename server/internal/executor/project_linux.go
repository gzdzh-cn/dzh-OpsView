package executor

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"

	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"debug/elf"
	"opsview/internal/logic"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
	"runtime"
)

const projectPolicy = "/var/lib/opsview/panel/saas-integration/policy.json"

var projectCode = regexp.MustCompile(`^[a-z2-9]{6,20}$`)
var projectHost = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)+$`)
var projectLock sync.Mutex

type projectProfile struct {
	Digest     string
	Definition string
	Port       int
}
type projectRecord struct{ Root, Domain, Site, Principal, Node, Request, Tenant, Theme, Digest, Definition string }
type projectInstall struct {
	Tenant     string `json:"tenant_id"`
	TenantCode string `json:"tenant_code"`
	Site       string `json:"site_id"`
	Code       string `json:"site_code"`
	Host       string `json:"host"`
	Theme      string `json:"theme"`
	Version    uint64 `json:"version"`
	Digest     string `json:"sha256"`
}

func init() {
	restartProject = restartPanelProject
	projectHandler = serveManagedProject
	inspectSitePackage = projectEnvironment
}
func projectEnvironment(engine *Engine, ctx context.Context, ref model.Resource) model.Config {
	web, err := engine.projectWeb(ctx, ref.ID)
	ready := err == nil && ref.Installed() && sameSaaSNativeWebRuntime(ref, web.instance)
	return model.Config{"projectAPI": true, "projectPort": publicProjectPort(), "systemd": projectCommand(ctx, "systemctl", "is-active", "opsview-executor") == nil, "nginx": ready, "https": ready && publicProjectPort() > 0, "runtime": runtime.GOARCH == "arm64" || runtime.GOARCH == "amd64"}
}
func projectELF(data []byte) bool {
	binary, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return false
	}
	defer binary.Close()
	machine, ok := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}[runtime.GOARCH]
	return ok && binary.Machine == machine
}

func validProjectBinary(path, digest string) bool {
	if !saasProtectedFile(path, true) {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, siteEngineMaxBytes+1))
	if err != nil || n > siteEngineMaxBytes || hex.EncodeToString(h.Sum(nil)) != digest {
		return false
	}
	binary, err := elf.NewFile(f)
	if err != nil {
		return false
	}
	defer binary.Close()
	machine, supported := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}[runtime.GOARCH]
	return supported && binary.Machine == machine
}

func serveManagedProject(engine *Engine, w http.ResponseWriter, r *http.Request) {
	var call saasintegration.ProjectCall
	profile := projectProfile{Port: publicProjectPort()}
	if json.Unmarshal([]byte(r.Header.Get("SaaS-Project")), &call) != nil || !projectCode.MatchString(call.Code) || !call.Authorized(projectPolicy) || profile.Port == 0 {
		w.WriteHeader(403)
		return
	}
	if call.Action == "platform" || call.Action == "capabilities" {
		if err := engine.platformInfo(w, call.Node); err != nil {
			w.WriteHeader(503)
		}
		return
	}
	var err error
	switch call.Action {
	case "metrics-system", "metrics-projects", "metrics-sites", "metrics-capabilities":
		err = engine.projectMetrics(w, r, call)
	case "reserve", "reserve-restore":
		err = engine.reserveDefinition(w, r, call)
	case "task":
		err = engine.projectTask(w, call)
	default:
		err = engine.handleManagedProject(w, r, call, profile)
	}
	if err != nil {
		log.Printf("project %s %s: %v", call.Code, call.Action, err)
		w.WriteHeader(409)
	}
}
func projectCommand(ctx context.Context, name string, args ...string) error {
	if out, err := exec.CommandContext(ctx, name, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w (%s)", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}
func projectFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if errors.Is(err, os.ErrExist) && saasProtectedFile(path, false) {
		old, e := os.ReadFile(path)
		if e == nil && string(old) == string(data) {
			return nil
		}
	}
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Sync(), f.Close())
}
func projectClient(socket string) *http.Client {
	return &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func projectControl(r *http.Request, p projectRecord, action string, body io.Reader) (*http.Response, error) {
	if p.standalone() {
		return nil, errSaaSConflict
	}
	socket := p.Root + "/site-state/socket/control/" + p.application().Control
	if real, err := filepath.EvalSymlinks(socket); err != nil || real != socket {
		return nil, errSaaSConflict
	}
	req, err := http.NewRequestWithContext(r.Context(), "POST", "http://site/"+action, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Site-ID", p.Site)
	req.Header.Set("Content-Type", r.Header.Get("Content-Type"))
	return projectClient(socket).Do(req)
}
func (engine *Engine) handleManagedProject(w http.ResponseWriter, r *http.Request, call saasintegration.ProjectCall, cfg projectProfile) (result error) {
	ctx := r.Context()
	file := "project-" + call.Code
	w.Header().Set("Content-Type", "application/json")
	var web projectWeb
	if call.Action == "cancel-install" || call.Action == "upgrade" || call.Action == "preflight" || call.Action == "install" || call.Action == "repair-install" || call.Action == "restore" || call.Action == "remove" || call.Action == "restart" || call.Action == "start" || call.Action == "stop" || call.Action == "inspect" || call.Action == "certificate" || call.Action == "backup" || call.Action == "files" || call.Action == "directories" {
		projectLock.Lock()
		defer projectLock.Unlock()
		engine.siteMu.Lock()
		defer engine.siteMu.Unlock()
		var err error
		web, err = engine.projectWeb(ctx, r.Header.Get("OpsView-Web-Instance"))
		if err != nil {
			return err
		}
	}
	var source []byte
	var from string
	if call.Action == "install" || call.Action == "repair-install" || call.Action == "restore" || call.Action == "upgrade" || call.Action == "preflight" {
		_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil {
			return err
		}
		cfg.Digest = params["digest"]
		from = params["from"]
		cfg.Definition = params["definition"]
		if !saasDigest.MatchString(cfg.Digest) {
			return errSaaSConflict
		}
		if call.Action != "preflight" {
			source, err = readArtifact(r, params)
			if err != nil {
				return err
			}
			if !call.Authorized(projectPolicy) {
				return errSaaSConflict
			}
		}
	}
	if call.Action == "preflight" || call.Action == "install" || call.Action == "repair-install" || call.Action == "restore" {
		if err := engine.checkInstallation(call); err != nil {
			return err
		}
		var meta projectInstall
		tr := tar.NewReader(r.Body)
		var raw []byte
		var indexName string
		var err error
		if call.Action == "preflight" {
			raw, err = io.ReadAll(io.LimitReader(r.Body, 4096))
		} else {
			head, e := tr.Next()
			if e != nil || head.Size > 8<<20 || head.Typeflag != tar.TypeReg {
				return errSaaSConflict
			}
			indexName = head.Name
			raw, err = io.ReadAll(tr)
		}
		if err != nil || json.Unmarshal(raw, &meta) != nil || !saasID.MatchString(meta.Tenant) || meta.Site != call.Site || meta.Code != call.Code || !projectCode.MatchString(meta.TenantCode) || !projectHost.MatchString(meta.Host) || meta.Theme != "" && !regexp.MustCompile(`^[a-zA-Z0-9_-]{1,100}$`).MatchString(meta.Theme) {
			return errors.New("invalid installation identity")
		}
		p := projectRecord{Root: filepath.Join(saasruntime.SiteWebRoot, meta.TenantCode, meta.Code), Site: meta.Site, Domain: meta.Host, Principal: call.Principal, Node: call.Node, Request: call.Request, Tenant: meta.Tenant, Theme: meta.Theme, Digest: cfg.Digest}
		if !call.AllowsDomain(projectPolicy, p.Domain) || !saasruntime.ValidSiteProjectRoot(p.Root) {
			return errSaaSConflict
		}

		if err := engine.attachDefinition(&p, cfg.Definition); err != nil {
			return err
		}
		if call.Action != "preflight" && (indexName != p.application().Index || !p.standalone() && meta.Theme == "") {
			return errSaaSConflict
		}
		started := time.Now()
		defer func() {
			if result != nil && call.Action != "preflight" {
				engine.recordInstallFailure(call, result, started)
			}
		}()
		repairing := call.Action == "repair-install"
		var rollback func() error
		existing, err := engine.readProject(file)
		if err == nil {
			if call.Action == "preflight" || existing.Definition == "" && p.legacyApplication() {
				p.Definition = existing.Definition
			}
			if repairing && existing == p {
				original, readErr := engine.readProject("repair-" + p.Request)
				expected := p
				expected.Digest = from
				if readErr != nil || original != expected || from == p.Digest {
					return errSaaSConflict
				}
			}
			if row, e := engine.load("project-task-" + p.Request); e == nil && row.Status == "ready" {
				if existing != p {
					return errSaaSConflict
				}
				raw, _ := json.Marshal(p)
				w.Header().Set("OpsView-Registration", projectRegistration(raw))
				if call.Action != "preflight" {
					return web.verifyManagedProject(ctx, p, cfg, meta, w, call.Action == "restore" && !p.standalone())
				}
			}
			if !repairing && existing != p {
				return errSaaSConflict
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		} else {
			if repairing {
				return errSaaSConflict
			}
			for _, n := range []string{p.Root, web.config(call.Code), "/etc/systemd/system/opsview-saas-" + call.Code + ".service"} {
				if _, e := os.Lstat(n); !errors.Is(e, os.ErrNotExist) {
					return errors.New("existing project resource")
				}
			}
			if _, e := user.Lookup("cms-" + call.Code); e == nil {
				return errors.New("existing project user")
			}
		}
		for _, other := range engine.states() {
			if other.Kind == "project" && strings.HasPrefix(other.ID, "project-") && other.ID != file && other.Name == p.Domain {
				return errors.New("domain already registered")
			}
			if other.Kind == "site" && other.Config.String("instanceId") == web.instance.ID {
				for _, host := range logic.SiteDomainNames(other.Config) {
					if host == p.Domain {
						return errors.New("domain in use")
					}
				}
			}
		}
		if _, err = web.ensureProjectCertificate(ctx, p, call, r.Header.Get("OpsView-ACME-Contact"), call.Action == "preflight"); err != nil {
			return err
		}
		if call.Action == "preflight" {
			return json.NewEncoder(w).Encode(map[string]any{"site_id": p.Site, "node": p.Node, "port": cfg.Port, "digest": p.Digest})
		}
		if repairing && existing != p {
			rollback, err = web.repairInstall(ctx, existing, p, from, source)
			if err != nil {
				return err
			}
			defer func() {
				if result != nil && rollback != nil {
					result = errors.Join(result, rollback())
				}
			}()
		}
		if !repairing {
			if err := engine.saveProject(file, p); err != nil {
				return err
			}
		}
		if err := engine.writeProjectStage(p, "reserved", started.UnixMilli(), model.Resource{}); err != nil {
			return err
		}
		if err := web.installManagedProject(ctx, p, meta, cfg, raw, tr, call, source); err != nil {
			return err
		}
		info, _ := json.Marshal(p)
		w.Header().Set("OpsView-Registration", projectRegistration(info))
		var verified bytes.Buffer
		if err := web.verifyManagedProject(ctx, p, cfg, meta, &verified, call.Action == "restore" && !p.standalone()); err != nil {
			return err
		}
		if err := engine.projectStage(p, "https_ready"); err != nil {
			return err
		}
		if repairing {
			if err := engine.saveProject(file, p); err != nil {
				return err
			}
			rollback = nil
		}
		if err := engine.projectStage(p, "ready"); err != nil {
			return err
		}
		_, err = w.Write(verified.Bytes())
		return err
	}
	if call.Action == "remove" || call.Action == "cancel-install" {
		return web.removeProject(w, r, file, call)
	}
	p, err := engine.readProject(file)
	if err != nil || p.Site != call.Site || p.Principal != call.Principal || p.Node != call.Node || !saasruntime.ValidSiteProjectRoot(p.Root) || filepath.Base(p.Root) != call.Code {
		return errSaaSConflict
	}
	if !call.AllowsDomain(projectPolicy, p.Domain) {
		return errSaaSConflict
	}
	if call.Action == "backup" {
		return web.backupProject(w, r, p, call)
	}
	if call.Request != p.Request {
		return errSaaSConflict
	}
	if call.Action == "upgrade" {
		if err := engine.attachDefinition(&p, cfg.Definition); err != nil {
			return err
		}
		if err := web.upgradeManagedProject(w, r, p, cfg, file, call.Code, source); err != nil {
			return err
		}
		return nil
	}
	switch call.Action {
	case "certificate":
		return web.refreshProjectCertificate(w, r, p, call)
	case "restart", "start", "stop", "inspect":
		return web.projectService(ctx, w, p, call)
	case "directories":
		return web.directoryInfo(w, r, p, call)
	case "files":
		return web.changeProjectFile(w, r, p, call)
	case "checksum", "download":
		return projectAsset(w, r, p, call.Action == "download")
	case "logs":
		var spec struct {
			Kind string `json:"kind"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&spec) != nil {
			return errSaaSConflict
		}
		var text string
		switch spec.Kind {
		case "access", "error":
			text, err = tail(filepath.Join(engine.Root, "sites", "project-"+call.Code, "logs", spec.Kind+".log"), 200)
		case "process":
			text, err = output(ctx, "journalctl", "-u", "opsview-saas-"+call.Code+".service", "-n", "200", "--no-pager")
		default:
			return errSaaSConflict
		}
		if err != nil {
			return err
		}
		return json.NewEncoder(w).Encode(model.Config{"site_id": p.Site, "kind": spec.Kind, "content": projectSafeText(text)})
	}
	resp, err := projectControl(r, p, call.Action, r.Body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	w.WriteHeader(resp.StatusCode)
	_, err = io.Copy(w, resp.Body)
	return err
}

// The executor runs with UMask=0027. Both the site process and the web
// server need search access even when resuming a partially installed site.
func prepareProjectParent(ctx context.Context, parent string, uid int) error {
	if err := os.Mkdir(parent, 0750); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	real, err := filepath.EvalSymlinks(parent)
	if err != nil || real != parent || uid < 100 {
		return errSaaSConflict
	}
	st, err := os.Lstat(parent)
	if err != nil || !st.IsDir() || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode().Perm()&0022 != 0 {
		return errSaaSConflict
	}
	// Preserve the existing read mask and other sites' ACL entries. Grant
	// traversal only, never a directory listing or permission to create files.
	mask := "--x"
	if st.Mode().Perm()&0040 != 0 {
		mask = "r-x"
	}
	acl := fmt.Sprintf("u:%d:--x,u:www-data:--x,m::%s", uid, mask)
	return projectCommand(ctx, "setfacl", "-n", "-m", acl, parent)
}

func (web projectWeb) installManagedProject(ctx context.Context, p projectRecord, m projectInstall, cfg projectProfile, raw []byte, tr *tar.Reader, call saasintegration.ProjectCall, source []byte) error {
	account := "cms-" + m.Code
	state := p.Root + "/site-state"
	unit := "opsview-saas-" + m.Code
	if _, err := user.Lookup(account); err != nil {
		if err = projectCommand(ctx, "useradd", "-r", "-U", "-M", "-s", "/usr/sbin/nologin", account); err != nil {
			return err
		}
	}
	u, err := user.Lookup(account)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil || gid < 100 {
		return errSaaSConflict
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil || uid < 100 {
		return errSaaSConflict
	}
	parent := filepath.Dir(p.Root)
	if err := prepareProjectParent(ctx, parent, uid); err != nil {
		return err
	}
	if err := os.Mkdir(p.Root, 0700); err == nil {
		if err = os.Chown(p.Root, 0, gid); err != nil {
			return err
		}
		if err = os.Chmod(p.Root, os.ModeSticky|os.ModeSetgid|0770); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrExist) {
		return err
	}
	if real, err := filepath.EvalSymlinks(p.Root); err != nil || real != p.Root {
		return errSaaSConflict
	}
	if err := writeProjectOwner(p); err != nil {
		return err
	}
	if err := web.engine.projectStage(p, "directory"); err != nil {
		return err
	}
	config := state + "/config/site.json"
	if _, err := os.Lstat(config); errors.Is(err, os.ErrNotExist) {
		if err := installApplicationBytes(ctx, p, source, cfg.Digest); err != nil {
			if errors.Is(err, errProjectStartupProbe) {
				return errors.Join(err, web.engine.projectStage(p, "probe_failed"))
			}
			return err
		}
		if err := projectCommand(ctx, "install", "-d", "-m", "2750", "-o", account, "-g", "www-data", state+"/socket", state+"/socket/control"); err != nil {
			return err
		}
		if err := os.Chmod(state, os.ModeSticky|0770); err != nil {
			return err
		}
		if err := projectCommand(ctx, "setfacl", "-m", "u:www-data:--x", p.Root, state); err != nil {
			return err
		}
		for _, dir := range p.application().Writable {
			if dir == "uploads" {
				continue
			}
			path := filepath.Join(p.Root, dir)
			if err := os.Mkdir(path, 0700); err == nil {
				if err = os.Chown(path, uid, gid); err != nil {
					return err
				}
			} else if !errors.Is(err, os.ErrExist) {
				return err
			}
			st, err := os.Lstat(path)
			if err != nil || !st.IsDir() || st.Sys().(*syscall.Stat_t).Uid != uint32(uid) || st.Mode().Perm() != 0700 {
				return errSaaSConflict
			}
		}
		if err := web.engine.projectStage(p, "program"); err != nil {
			return err
		}
		if err := unpackProject(p, m, raw, tr, uid, gid, call.Action == "restore"); err != nil {
			return err
		}
		www, err := user.LookupGroup("www-data")
		if err != nil {
			return err
		}
		webgid, err := strconv.Atoi(www.Gid)
		if err != nil {
			return err
		}
		key := make([]byte, 32)
		if _, err = rand.Read(key); err != nil {
			return err
		}
		origin := "https://" + p.Domain
		if cfg.Port != 443 {
			origin += ":" + strconv.Itoa(cfg.Port)
		}
		conf, err := p.applicationConfig(origin, hex.EncodeToString(key), webgid)
		if err != nil {
			return err
		}
		if err := projectFile(config, conf, 0640); err != nil {
			return err
		}
		if err = os.Chown(config, 0, gid); err != nil {
			return err
		}
	} else if err != nil || !saasProtectedFile(config, false) {
		return errSaaSConflict
	}
	if !call.Authorized(projectPolicy) {
		return errSaaSConflict
	}
	// Reconcile a candidate left by an interrupted installation before rechecking it.
	privatePaths := []string{state + "/data", state + "/data/" + p.application().Payload, p.dataPath()}
	if call.Action == "restore" && !p.standalone() {
		privatePaths = append(privatePaths, state+"/outbox/messages.sqlite")
	}
	for _, name := range privatePaths {
		if real, e := filepath.EvalSymlinks(name); e != nil || real != name {
			return errSaaSConflict
		}
		f, e := os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			return e
		}
		st, e := f.Stat()
		if e != nil || st.Sys().(*syscall.Stat_t).Uid != uint32(uid) || (!st.IsDir() && (!st.Mode().IsRegular() || st.Sys().(*syscall.Stat_t).Nlink != 1)) {
			f.Close()
			return errSaaSConflict
		}
		mode := os.FileMode(0600)
		if st.IsDir() {
			mode = 0700
		}
		e = f.Chmod(mode)
		f.Close()
		if e != nil {
			return e
		}
	}
	if err := web.engine.projectStage(p, "files"); err != nil {
		return err
	}
	service := fmt.Sprintf(`[Unit]
Description=OpsView %s
After=local-fs.target
[Service]
User=%s
Group=%s
WorkingDirectory=%s
ExecStart=%s
Restart=on-failure
RestartSec=3s
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
RestrictAddressFamilies=AF_UNIX
ReadWritePaths=%s
[Install]
WantedBy=multi-user.target
`, p.Domain, account, account, p.Root, p.command(), p.Root)
	if err := projectFile("/etc/systemd/system/"+unit+".service", []byte(service), 0644); err != nil {
		return err
	}
	if err := projectCommand(ctx, "systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := projectCommand(ctx, "systemctl", "enable", "--now", unit); err != nil {
		return &projectFailure{"SITE_PROGRAM_START_FAILED", err}
	}
	if err := web.engine.projectStage(p, "service"); err != nil {
		return err
	}
	if err := web.checkInstalledHome(ctx, p, call.Action == "restore" && !p.standalone()); err != nil {
		return err
	}
	if !call.Authorized(projectPolicy) {
		return errSaaSConflict
	}
	if err := web.apply(ctx, p); err != nil {
		return &projectFailure{"SITE_NGINX_FAILED", err}
	}
	return web.engine.projectStage(p, "web_ready")
}
func unpackProject(p projectRecord, m projectInstall, raw []byte, tr *tar.Reader, uid, gid int, restore bool) error {
	stage, err := os.MkdirTemp(filepath.Dir(p.Root), ".install-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	app := p.application()
	dirs := []string{"template", "public", "uploads", "data"}
	if p.standalone() {
		dirs = []string{"public", "data"}
		for _, dir := range app.Writable {
			if !slices.Contains(dirs, dir) {
				dirs = append(dirs, dir)
			}
		}
	}
	for _, dir := range dirs {
		if err := os.MkdirAll(filepath.Join(stage, dir), 0750); err != nil {
			return err
		}
	}
	if err := os.WriteFile(stage+"/data/"+p.application().Index, raw, 0600); err != nil {
		return err
	}
	for count := 0; ; count++ {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		allowed := h.Name == "data/"+app.Payload || strings.HasPrefix(h.Name, "public/") || p.writablePath(h.Name)
		if !p.standalone() {
			allowed = allowed || strings.HasPrefix(h.Name, "template/"+p.Theme+"/") || restore && (strings.HasPrefix(h.Name, "receipts/") || strings.HasPrefix(h.Name, "releases/") || strings.HasPrefix(h.Name, "outbox/"))
		}
		if count >= 50000 || h.Typeflag != tar.TypeReg || !filepath.IsLocal(h.Name) || filepath.Clean(h.Name) != h.Name || h.Size > 128<<20 || !allowed {
			return errors.New("invalid project archive")
		}
		target := filepath.Join(stage, h.Name)
		if err = os.MkdirAll(filepath.Dir(target), 0750); err != nil {
			return err
		}
		mode := os.FileMode(0640)
		if !strings.HasPrefix(h.Name, "template/") && !strings.HasPrefix(h.Name, "public/") && !strings.HasPrefix(h.Name, "uploads/") {
			mode = 0600
		}
		f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return err
		}
		want := sha256.New()
		n, err := io.Copy(io.MultiWriter(f, want), tr)
		if err = errors.Join(err, f.Close()); err != nil {
			return err
		}
		if n != h.Size || !projectFileMatches(target, n, want.Sum(nil)) {
			return errors.New("project file verification failed")
		}
	}
	db, err := os.ReadFile(stage + "/data/" + p.application().Payload)
	if err != nil || saasHash(db) != m.Digest {
		return errors.New("invalid initial database")
	}
	if restore && !p.standalone() {
		disabled, e := os.ReadFile(stage + "/receipts/disabled")
		if e != nil || string(disabled) != p.Site {
			return errSaaSConflict
		}
		dirs = append(dirs, "receipts", "outbox")
		if _, e = os.Stat(stage + "/releases"); e == nil {
			dirs = append(dirs, "releases")
		}
	}
	for _, dir := range dirs {
		owner := uid
		if dir == "template" {
			owner = 0
		}
		if err := filepath.WalkDir(stage+"/"+dir, func(path string, d os.DirEntry, e error) error {
			if e != nil {
				return e
			}
			return os.Chown(path, owner, gid)
		}); err != nil {
			return err
		}
		if slices.Contains(app.Writable, dir) {
			if err = os.Chmod(stage+"/"+dir, 0700); err != nil {
				return err
			}
		}
		target := p.Root + "/" + dir
		if dir == "data" || dir == "receipts" || dir == "outbox" || dir == "releases" {
			target = p.Root + "/site-state/" + dir
			if err = os.Chmod(stage+"/"+dir, 0700); err != nil {
				return err
			}
		}
		// An interrupted install can leave a prefix of the verified trees in
		// place. Reuse only an exact match, and never remove a foreign entry.
		if existing, err := os.Lstat(target); err == nil {
			if !existing.IsDir() {
				return errSaaSConflict
			}
			entries, err := os.ReadDir(target)
			if err != nil {
				return err
			}
			if len(entries) != 0 {
				if err := verifyInstalledTree(stage+"/"+dir, target); err != nil {
					return err
				}
				continue
			}
			if err := os.Remove(target); err != nil {
				return err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err = os.Rename(stage+"/"+dir, target); err != nil {
			return err
		}
	}
	return nil
}
func projectFileMatches(path string, size int64, digest []byte) bool {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() != size || st.Sys().(*syscall.Stat_t).Nlink != 1 {
		return false
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, size+1))
	return err == nil && n == size && bytes.Equal(h.Sum(nil), digest)
}

func verifyInstalledTree(expected, actual string) error {
	want, err := os.ReadDir(expected)
	if err != nil {
		return err
	}
	have, err := os.ReadDir(actual)
	if err != nil || len(want) != len(have) {
		return errSaaSConflict
	}
	for i, item := range want {
		if item.Name() != have[i].Name() || item.Type() != have[i].Type() {
			return errSaaSConflict
		}
		src, dst := filepath.Join(expected, item.Name()), filepath.Join(actual, item.Name())
		if item.IsDir() {
			if err := verifyInstalledTree(src, dst); err != nil {
				return err
			}
			continue
		}
		f, err := os.Open(src)
		if err != nil {
			return err
		}
		h := sha256.New()
		n, err := io.Copy(h, f)
		f.Close()
		if err != nil || !projectFileMatches(dst, n, h.Sum(nil)) {
			return errSaaSConflict
		}
	}
	return nil
}

func (web projectWeb) verifyManagedProject(ctx context.Context, p projectRecord, cfg projectProfile, m projectInstall, w io.Writer, disabled bool) error {
	_, roots, err := web.engine.projectTLS(p)
	if err != nil {
		return err
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: p.Domain, MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", "127.0.0.1:443")
	}, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if err := projectHealth(ctx, client, "https://"+p.Domain+"/", p, disabled); err != nil {
		return err
	}
	actual, err := os.ReadFile(p.dataPath())
	var meta projectInstall
	if err != nil || json.Unmarshal(actual, &meta) != nil || meta != m {
		return errors.New("installed snapshot mismatch")
	}
	pid, err := exec.CommandContext(ctx, "systemctl", "show", "--value", "-p", "MainPID", "opsview-saas-"+m.Code).Output()
	if err != nil {
		return err
	}
	proc := "/proc/" + strings.TrimSpace(string(pid))
	account, err := user.Lookup("cms-" + m.Code)
	if err != nil {
		return err
	}
	info, err := os.Stat(proc)
	if err != nil || strconv.Itoa(int(info.Sys().(*syscall.Stat_t).Uid)) != account.Uid {
		return errSaaSConflict
	}
	cwd, err := os.Readlink(proc + "/cwd")
	if err != nil || cwd != p.Root {
		return errSaaSConflict
	}
	executable, err := os.Readlink(proc + "/exe")
	expected := p.executable()
	if err != nil || (executable != expected && !translatedProgram(proc, expected, "opsview-saas-"+m.Code)) || !validProjectBinary(expected, cfg.Digest) {
		return errSaaSConflict
	}
	return json.NewEncoder(w).Encode(map[string]any{"node": p.Node, "site_id": p.Site, "version": m.Version, "host": p.Domain, "digest": cfg.Digest, "sha256": m.Digest, "request": p.Request, "port": cfg.Port, "disabled": disabled})
}

func restartPanelProject(engine *Engine, ctx context.Context, resource model.Resource) (model.Config, error) {
	projectLock.Lock()
	defer projectLock.Unlock()
	root := resource.Config.String("saasProjectRoot")
	code := filepath.Base(root)
	if resource.Kind != "site" || !saasruntime.ValidSiteProjectRoot(root) || !projectCode.MatchString(code) {
		return nil, errSaaSConflict
	}
	p, err := engine.readProject("project-" + code)
	if err != nil || p.Root != root || p.Site != resource.Config.String("saasReplica") || p.Domain != resource.Name || !saasID.MatchString(p.Site) {
		return nil, errSaaSConflict
	}
	engine.siteMu.Lock()
	defer engine.siteMu.Unlock()
	web, err := engine.projectWeb(ctx, resource.Config.String("instanceId"))
	if err != nil {
		return nil, err
	}
	if err = web.projectOwned(p, code); err != nil {
		return nil, err
	}
	_, err = os.Lstat(root + "/site-state/receipts/disabled")
	disabled := err == nil
	if !disabled && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err = projectCommand(ctx, "systemctl", "restart", "opsview-saas-"+code); err != nil {
		return nil, err
	}
	if err = waitRuntime(ctx, p, disabled); err != nil {
		return nil, err
	}
	if err = projectHealth(ctx, projectClient(p.socket()), "http://"+p.Domain+"/", p, disabled); err != nil {
		return nil, err
	}
	return model.Config{"ok": true}, nil
}
