//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"opsview/internal/saasruntime"
	"opsview/siteservice"
)

const saasRuntimeExecutable = "/opt/opsview/bin/opsview-saas-site"

func saasDeploymentRuntimeAvailable(ctx context.Context) bool {
	if !saasProtectedFile(saasRuntimeExecutable, true) {
		return false
	}
	version, err := output(ctx, "systemctl", "show", "--property=Version", "--value")
	return err == nil && version != ""
}

type saasService struct {
	Resource, Manifest string
	MessageCredential  string
	Directory, SockDir string
	UID, GID, NginxGID int
}

func (s saasService) socket() string { return filepath.Join(s.SockDir, "site.sock") }
func (s saasService) unit() string {
	return "opsview-saas-" + s.Resource + "-" + s.Manifest + ".service"
}

func (s saasService) config(binary string, project ...string) ([]byte, error) {
	if !saasID.MatchString(s.Resource) || !saasDigest.MatchString(s.Manifest) ||
		!saasSafeAbs(s.Directory) || !saasSafeAbs(s.SockDir) || !saasSafeAbs(binary) || len(s.socket()) >= 108 ||
		s.UID < 100 || s.GID < 100 || s.NginxGID < 1 || s.GID == s.NginxGID {
		return nil, errors.New("invalid managed site service")
	}
	families, extra, flag := "AF_UNIX", "", ""
	if s.MessageCredential != "" {
		if !saasSafeAbs(s.MessageCredential) {
			return nil, errors.New("invalid managed site message credential")
		}
		families, flag = "AF_UNIX AF_INET AF_INET6", " --mysql-messages-config "+s.MessageCredential
		extra = "IPAddressDeny=any\nIPAddressAllow=localhost\n"
	}
	platform, err := s.platformPublic()
	if err != nil {
		return nil, err
	}
	if platform {
		if s.MessageCredential != "" {
			return nil, errors.New("platform site cannot use a local MySQL message store")
		}
		families = "AF_UNIX AF_INET AF_INET6"
	}
	working, writable := "", ""
	command := fmt.Sprintf("%s --site-directory %s --manifest %s --socket-directory %s --socket-group %d%s", binary, s.Directory, s.Manifest, s.SockDir, s.NginxGID, flag)
	if len(project) != 0 {
		if !saasSafeAbs(project[0]) || binary != filepath.Join(project[0], siteservice.Executable) {
			return nil, errors.New("invalid site project runtime path")
		}
		command = binary + " serve"
		working, writable = "WorkingDirectory="+project[0]+"\n", " "+project[0]
	}
	return fmt.Appendf(nil, `[Unit]
Description=OpsView managed website %s
After=local-fs.target

[Service]
Type=simple
User=%d
Group=%d
%sExecStart=%s
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=2s
UMask=0077
NoNewPrivileges=true
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=%s
%sReadWritePaths=%s/state %s%s

[Install]
WantedBy=multi-user.target
`, s.Resource, s.UID, s.GID, working, command, families, extra, s.Directory, s.SockDir, writable), nil
}

// The executor-owned registration binds the mode to the installed bytes,
// including when an old unit is later stopped, rolled back or reclaimed.
func (s saasService) platformPublic() (bool, error) {
	root, err := os.OpenRoot(s.Directory)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer root.Close()
	var registration saasruntime.LocalRegistration
	err = saasLoad(root, "registrations/"+s.Manifest+".json", &registration)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	raw, err := saasRead(root, "versions/"+s.Manifest+"/runtime.json", 8<<20)
	if err != nil || saasHash(raw) != registration.Definition {
		return false, errors.New("managed site runtime definition did not match its registration")
	}
	var mode struct {
		PlatformPublic bool `json:"platform_public"`
	}
	if err := json.Unmarshal(raw, &mode); err != nil {
		return false, err
	}
	return mode.PlatformPublic, nil
}

func saasSafeAbs(p string) bool {
	return saasConfigRoot.MatchString(p) && filepath.Clean(p) == p && filepath.IsAbs(p)
}

func (s saasService) registeredConfig() ([]byte, error) {
	root, err := os.OpenRoot(s.Directory)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	layout, err := saasLoadLayout(root, s.Manifest)
	if err != nil {
		return nil, err
	}
	if layout.SiteRuntime != nil && layout.SiteRuntime.Directory != nil {
		project := layout.SiteRuntime.Directory.Root()
		binary := filepath.Join(project, siteservice.Executable)
		if !saasProtectedFile(binary, true) {
			return nil, errors.New("managed site executable is missing")
		}
		return s.config(binary, project)
	}
	return s.config(saasRuntimeExecutable)
}

// Start a registered version independently of the executor. A repeated start
// never replaces a unit which has different bytes or belongs to someone else.
func (s saasService) start(ctx context.Context, def saasruntime.Definition, authority string) error {
	unit, err := s.registeredConfig()
	if err != nil {
		return err
	}
	root, err := os.OpenRoot("/etc/systemd/system")
	if err != nil {
		return err
	}
	defer root.Close()
	if err := saasRegisterUnit(root, s.unit(), unit); err != nil {
		return err
	}
	name := s.unit()
	if _, err := output(ctx, "systemctl", "daemon-reload"); err != nil {
		return err
	}
	// Reject local systemd overrides before launching a newly registered unit.
	properties, err := output(ctx, "systemctl", "show", "--property=FragmentPath,DropInPaths", "--", name)
	if err != nil || (properties != "FragmentPath=/etc/systemd/system/"+name+"\nDropInPaths=\n" && properties != "DropInPaths=\nFragmentPath=/etc/systemd/system/"+name+"\n") {
		return errors.New("managed site service configuration has drifted")
	}
	if _, err := output(ctx, "systemctl", "enable", "--now", "--", name); err != nil {
		return err
	}
	return s.probe(ctx, def, authority)
}

// Retained service files remain available for rollback. Stop the other
// registered versions once the ingress probe confirms the replacement.
func (s saasService) retireSiteVersions(ctx context.Context, workspace *os.Root, layout saasLayout, site string) error {
	if layout.SiteRuntime == nil {
		return nil
	}
	versions, err := workspace.Open("versions")
	if err != nil {
		return err
	}
	names, err := versions.Readdirnames(-1)
	versions.Close()
	if err != nil {
		return err
	}
	units, err := os.OpenRoot("/etc/systemd/system")
	if err != nil {
		return err
	}
	defer units.Close()
	for _, manifest := range names {
		if manifest == s.Manifest || !saasDigest.MatchString(manifest) {
			continue
		}
		prior := s
		prior.Manifest = manifest
		prior.SockDir = filepath.Join(filepath.Dir(s.SockDir), saasHash([]byte(s.Resource + ":" + manifest))[:32])
		name := prior.unit()
		actual, err := saasRead(units, name, 16<<10)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !saasProtectedFile(filepath.Join(units.Name(), name), false) {
			return errors.New("retained site service registration unavailable")
		}
		expected, err := prior.registeredConfig()
		if err != nil || !bytes.Equal(actual, expected) {
			return errors.New("retained site service configuration has drifted")
		}
		if _, err := saasUnitProperties(ctx, prior); err != nil {
			return err
		}
		if _, err := output(ctx, "systemctl", "disable", "--now", "--", name); err != nil {
			return err
		}
	}
	if layout.SiteRuntime.PageMode != "static" {
		return nil
	}
	if dir := layout.SiteRuntime.Directory; dir != nil {
		root, err := s.openSiteProject(dir.Root(), site)
		if err != nil {
			return err
		}
		defer root.Close()
		if err := root.RemoveAll("runtime"); err != nil {
			return err
		}
	}
	return workspace.RemoveAll("state/runtime")
}

func saasProtectedFile(p string, executable bool) bool {
	st, err := os.Lstat(p)
	return err == nil && st.Mode().IsRegular() && st.Sys().(*syscall.Stat_t).Uid == 0 && st.Mode().Perm()&0022 == 0 &&
		(!executable || st.Mode().Perm()&0100 != 0)
}

func saasRegisterUnit(root *os.Root, name string, unit []byte) error {
	prior, err := saasRead(root, name, 16<<10)
	if err == nil {
		if string(prior) != string(unit) || !saasProtectedFile(filepath.Join(root.Name(), name), false) {
			return errSaaSConflict
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// Atomic create without overwriting an operator-created unit.
	tmp, err := os.CreateTemp(root.Name(), ".opsview-saas-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(unit)
	if err == nil {
		err = tmp.Chmod(0644)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	if err := root.Link(filepath.Base(tmp.Name()), name); err != nil {
		return err
	}
	return saasSyncDir(root, ".")
}

func (s saasService) probe(ctx context.Context, def saasruntime.Definition, authority string) error {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", s.socket())
	}}
	defer transport.CloseIdleConnections()
	path := "http://localhost/__opsview/health"
	if s.MessageCredential != "" {
		path = "http://localhost/__opsview/diagnostics"
	}
	for {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, path, nil)
		if err != nil {
			return err
		}
		request.Host = authority
		if response, err := transport.RoundTrip(request); err == nil {
			var report struct {
				Site            string `json:"site_id"`
				Release         string `json:"release_id"`
				Manifest        string `json:"manifest_sha256"`
				PendingMessages *int   `json:"pending_messages"`
			}
			decode := json.NewDecoder(io.LimitReader(response.Body, 8192))
			err = decode.Decode(&report)
			response.Body.Close()
			if response.StatusCode == http.StatusOK && err == nil && report.Site == def.Site && report.Release == def.Release && report.Manifest == s.Manifest &&
				(s.MessageCredential == "" || report.PendingMessages != nil && *report.PendingMessages >= 0) {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return errors.New("managed runtime could not prove its release identity")
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func saasServiceFor(root, resource, manifest string, account *user.User, mysqlMessages bool) (saasService, error) {
	s := saasService{Resource: resource, Manifest: manifest, Directory: filepath.Join(root, "saas-managed", resource)}
	s.SockDir = saasManagedSocketDir(root, resource, manifest)
	nginx, err := user.LookupGroup("www-data")
	if err != nil {
		return s, err
	}
	s.UID, err = strconv.Atoi(account.Uid)
	if err != nil {
		return s, err
	}
	s.GID, err = strconv.Atoi(account.Gid)
	if err != nil {
		return s, err
	}
	if mysqlMessages {
		s.MessageCredential, err = saasMakeLiveMessageCredential(root, resource, s.GID)
		if err != nil {
			return s, err
		}
	}
	s.NginxGID, err = strconv.Atoi(nginx.Gid)
	if err != nil {
		return s, err
	}
	_, err = s.config(saasRuntimeExecutable)
	return s, err
}

func saasManagedSocketDir(root, resource, manifest string) string {
	return filepath.Join(root, "sr", saasHash([]byte(resource + ":" + manifest))[:32])
}
