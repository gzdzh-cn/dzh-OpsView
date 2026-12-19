package saasruntime

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

const MaxSiteEngineArchive = 208 << 20
const SiteEngineKeyPath = "/etc/opsview/saas-site-engine.pub"

func ReadSiteEngineKey() (ed25519.PublicKey, error) {
	root, err := os.OpenRoot(filepath.Dir(SiteEngineKeyPath))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	name := filepath.Base(SiteEngineKeyPath)
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, errors.New("operator site engine verification key is unavailable")
	}
	data, err := readLocalFile(root, name, 128, false)
	if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("invalid operator site engine verification key")
	}
	return ed25519.PublicKey(key), nil
}

const SiteWebRoot = "/www/wwwroot"

type SiteDirectory struct {
	Version    int    `json:"version"`
	TenantCode string `json:"tenant_code"`
	SiteCode   string `json:"site_code"`
}

var siteShortCode = regexp.MustCompile(`^[a-hj-np-z2-9]{6,20}$`)

func (d *SiteDirectory) Valid() bool {
	if d == nil {
		return true
	}
	return d.Version == 1 && validShortCode(d.TenantCode) && validShortCode(d.SiteCode)
}

func validShortCode(code string) bool {
	return siteShortCode.MatchString(code) && strings.ContainsAny(code, "23456789") &&
		strings.ContainsAny(code, "abcdefghjklmnpqrstuvwxyz")
}

func (d *SiteDirectory) Root() string {
	if d == nil || !d.Valid() {
		return ""
	}
	return filepath.Join(SiteWebRoot, d.TenantCode, d.SiteCode)
}

func ValidSiteProjectRoot(value string) bool {
	rel, err := filepath.Rel(SiteWebRoot, value)
	tenant, site, ok := strings.Cut(rel, string(filepath.Separator))
	return err == nil && ok && validShortCode(tenant) && validShortCode(site) &&
		filepath.Join(SiteWebRoot, tenant, site) == value
}

type SiteEngineArchive struct {
	Directory     *SiteDirectory `json:"directory,omitempty"`
	Tenant        string         `json:"tenant_id"`
	Compiler      string         `json:"compiler_version"`
	ThemeSHA256   string         `json:"theme_sha256"`
	ArchiveSHA256 string         `json:"archive_sha256"`
	ArchiveBytes  int64          `json:"archive_bytes"`
	PageMode      string         `json:"page_mode"`
	Theme         string         `json:"theme"`
	TemplateMode  string         `json:"template_mode"`
	Responsive    bool           `json:"responsive,omitempty"`
}

var runtimeTheme = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,79}$`)

func ValidSiteBuildHost(host string) bool { return validLocalDomain(host) }

func (a SiteEngineArchive) Valid() bool {
	return a.Directory.Valid() && idPattern.MatchString(a.Tenant) && runtimeTheme.MatchString(a.Compiler) && hashPattern.MatchString(a.ThemeSHA256) && hashPattern.MatchString(a.ArchiveSHA256) && a.ArchiveBytes > 0 && a.ArchiveBytes <= MaxSiteEngineArchive &&
		(a.PageMode == "pseudostatic" || a.PageMode == "static") && runtimeTheme.MatchString(a.Theme) &&
		(a.TemplateMode == "webman" || a.TemplateMode == "eyou")
}

type siteEngine struct {
	ctx        context.Context
	cancel     context.CancelFunc
	executable string
	config     string
	control    string
	renderer   *siteRenderer
	mu         sync.Mutex
	exit       <-chan struct{}
}

func startSiteEngine(ctx context.Context, root *os.Root, registration LocalRegistration, scope SiteEngineArchive, authority string) (*siteEngine, error) {
	if !scope.Valid() || !validLocalDomain(authority) {
		return nil, errors.New("invalid site engine binding")
	}
	base := "versions/" + registration.Manifest
	raw, err := readLocalFile(root, base+"/site-engine.json", 4096, true)
	var receipt struct {
		Archive string `json:"archive_sha256"`
		Favicon string `json:"favicon_sha256"`
	}
	if err != nil || strictLocalJSON(raw, &receipt) != nil || receipt.Archive != scope.ArchiveSHA256 || !hashPattern.MatchString(receipt.Favicon) {
		return nil, errors.New("missing protected site engine receipt")
	}
	executable := filepath.Join(root.Name(), base, "site-engine", "cms-site")
	binary, err := os.Lstat(executable)
	if err != nil || !binary.Mode().IsRegular() || binary.Mode().Perm() != 0750 {
		return nil, errors.New("site engine executable is not protected")
	}
	temp, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		return nil, err
	}
	control, err := os.MkdirTemp(temp, "ov-render-")
	if err != nil {
		return nil, err
	}
	childCtx, cancel := context.WithCancel(ctx)
	s := &siteEngine{ctx: childCtx, cancel: cancel, executable: executable, control: control, config: filepath.Join(control, "config.json")}
	socket := filepath.Join(control, "render.sock")
	cfg := struct {
		Root           string   `json:"root"`
		ManagedVersion string   `json:"managed_version"`
		Tenant         string   `json:"tenant_id"`
		Site           string   `json:"site_id"`
		Release        string   `json:"release_id"`
		Theme          string   `json:"theme"`
		Mode           string   `json:"template_mode"`
		Compiler       string   `json:"compiler_version"`
		ThemeVersion   string   `json:"theme_version"`
		Responsive     bool     `json:"responsive,omitempty"`
		Hosts          []string `json:"hosts"`
		Socket         string   `json:"socket"`
		Favicon        string   `json:"favicon_sha256"`
		StorageRoot    string   `json:"storage_root,omitempty"`
	}{root.Name(), registration.Manifest, scope.Tenant, registration.Site, registration.Release, scope.Theme, scope.TemplateMode, scope.Compiler,
		"sha256-" + scope.ThemeSHA256, scope.Responsive, []string{authority}, socket, receipt.Favicon, scope.Directory.Root()}
	meta, err := json.Marshal(cfg)
	if err == nil {
		err = os.WriteFile(s.config, meta, 0600)
	}
	if err == nil {
		s.renderer, err = openSiteRenderer(socket)
	}
	if err == nil {
		err = s.ensure(ctx)
	}
	if err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

func (s *siteEngine) ensure(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.exit != nil {
		select {
		case <-s.exit:
			s.exit = nil
		default:
			return nil
		}
	}
	path := filepath.Join(s.control, "render.sock")
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	child, stop := context.WithCancel(s.ctx)
	cmd := exec.CommandContext(child, s.executable, "serve", s.config)
	cmd.Dir = s.control
	cmd.Stderr = os.Stderr
	cmd.Env = []string{"TZ=UTC", "LANG=C.UTF-8", "PHP_INI_SCAN_DIR=/nonexistent"}
	if err := cmd.Start(); err != nil {
		stop()
		return err
	}
	exit := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		stop()
		close(exit)
	}()
	s.exit = exit
	probe, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		req, _ := http.NewRequestWithContext(probe, http.MethodGet, "http://site-runtime/healthz", nil)
		res, err := s.renderer.socket.Do(req)
		if err == nil {
			res.Body.Close()
			if res.StatusCode == http.StatusNoContent {
				return nil
			}
		}
		select {
		case <-exit:
			return errors.New("site engine stopped before it became healthy")
		case <-probe.Done():
			stop()
			<-exit
			return errors.New("site engine health check did not complete")
		case <-tick.C:
		}
	}
}

func (s *siteEngine) close() {
	s.cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.exit != nil {
		<-s.exit
	}
	if s.renderer != nil {
		s.renderer.socket.CloseIdleConnections()
	}
	_ = os.RemoveAll(s.control)
}
