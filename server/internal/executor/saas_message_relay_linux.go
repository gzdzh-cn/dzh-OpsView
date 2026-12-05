//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"opsview/internal/security"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

func managedSaaSRelayUnit(resource string) string {
	return "opsview-saas-relay-" + resource + ".service"
}

// SetSaaSMessageRelay is a node-local operation. The operator supplies a
// separate TLS identity in the protected per-site directory; no remote
// request can set an outbound address or send credentials to the executor.
func (e *Engine) SetSaaSMessageRelay(ctx context.Context, resource string, enabled bool) error {
	if os.Geteuid() != 0 || !saasID.MatchString(resource) || !saasSafeAbs(e.Root) || !saasProtectedFile(saasRuntimeExecutable, true) {
		return errSaaSConflict
	}
	control, unlock, err := e.lockSaaSHandoff(ctx, resource, true)
	if err != nil {
		return err
	}
	defer unlock()
	if enabled && !saasHandoffOpen(control) {
		return errSaaSConflict
	}
	if e.Vault == nil {
		key := filepath.Join(e.Root, "executor.key")
		if !saasProtectedFile(key, false) {
			return errSaaSConflict
		}
		vault, err := security.OpenVault(key)
		if err != nil {
			return err
		}
		e.Vault = vault
	}
	site, err := e.load(resource)
	if err != nil || site.Kind != "site" || site.Status != "ready" ||
		!saasID.MatchString(site.Config.String("saasManagedRevision")) {
		return errSaaSConflict
	}
	directory, err := safePath(e.Root, filepath.Join("saas-managed", resource))
	if err != nil || directory != filepath.Join(e.Root, "saas-managed", resource) {
		return errSaaSConflict
	}
	managed, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer managed.Close()
	var active saasManagedActive
	if err := saasLoad(managed, "active.json", &active); err != nil ||
		active.Owner.Resource != resource || !saasID.MatchString(active.Owner.Site) || !saasID.MatchString(active.Owner.Node) ||
		active.Version.Revision != site.Config.String("saasManagedRevision") || active.ConfigHash != site.Config.String("configHash") {
		return errSaaSConflict
	}
	e.siteUsersMu.Lock()
	registry, err := e.readSiteAccounts()
	e.siteUsersMu.Unlock()
	if err != nil {
		return err
	}
	account := registry.Accounts["ovs_"+resource[:12]]
	if account == nil || account.Site != resource || account.Phase != "active" {
		return errSaaSConflict
	}
	u, err := user.Lookup(account.Name)
	if err != nil || !siteAccountIdentity(u, account) {
		return errSaaSConflict
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil || uid < 100 || gid < 100 {
		return errSaaSConflict
	}
	mysql := ""
	if site.Config.Bool("saasMySQLMessages") {
		path, err := saasMakeLiveMessageCredential(e.Root, resource, gid)
		if err != nil || !saasSafeAbs(path) {
			return errSaaSConflict
		}
		mysql = " --mysql-messages-config " + path
	}
	if enabled {
		if err := saasCheckRelayIdentity(resource, active.Owner.Node, active.Owner.Site, gid); err != nil {
			return err
		}
	}
	unit := managedSaaSRelayUnit(resource)
	data := saasRelayUnitConfig(resource, directory, mysql, uid, gid)
	systemd, err := os.OpenRoot("/etc/systemd/system")
	if err != nil {
		return err
	}
	defer systemd.Close()
	if enabled {
		if err := saasRegisterUnit(systemd, unit, data); err != nil {
			return err
		}
		if _, err := output(ctx, "systemctl", "daemon-reload"); err != nil {
			return err
		}
	} else {
		current, err := saasRead(systemd, unit, 16<<10)
		if err != nil || string(current) != string(data) || !saasProtectedFile(filepath.Join(systemd.Name(), unit), false) {
			return errors.New("no verified site relay unit to disable")
		}
	}
	info, err := output(ctx, "systemctl", "show", "--property=FragmentPath,DropInPaths", "--", unit)
	lines := strings.Split(strings.TrimSpace(info), "\n")
	if err != nil || len(lines) != 2 || !slices.Contains(lines, "DropInPaths=") ||
		!slices.Contains(lines, "FragmentPath=/etc/systemd/system/"+unit) {
		return errors.New("site relay unit configuration has drifted")
	}
	action := "disable"
	if enabled {
		action = "enable"
	}
	_, err = output(ctx, "systemctl", action, "--now", "--", unit)
	return err
}

func saasRelayUnitConfig(resource, directory, mysql string, uid, gid int) []byte {
	return fmt.Appendf(nil, `[Unit]
Description=OpsView message relay for %s
After=network-online.target
Wants=network-online.target

[Service]
Type=exec
User=%d
Group=%d
ExecStart=%s --relay-messages --relay-local-credentials --site-directory %s%s
Restart=on-failure
RestartSec=15s
NoNewPrivileges=true
CapabilityBoundingSet=
UMask=0077
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
ReadWritePaths=%s/state

[Install]
WantedBy=multi-user.target
`, resource, uid, gid, saasRuntimeExecutable, directory, mysql, directory)
}

func saasCheckRelayIdentity(resource, node, site string, gid int) error {
	const base = "/etc/opsview/saas-relays"
	for _, p := range []string{"/etc", "/etc/opsview", base} {
		st, err := os.Lstat(p)
		if err != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
			return errors.New("site relay credentials are not operator protected")
		}
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return err
	}
	defer root.Close()
	if saasCheckManagedDir(root, resource, 0, gid, 0750) != nil {
		return errors.New("site relay credential directory does not belong to the dedicated site group")
	}
	for _, file := range []string{"relay.json", "relay-ca.pem", "relay-client.pem", "relay-client.key"} {
		name := filepath.Join(resource, file)
		st, err := root.Lstat(name)
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0440 || st.Size() < 1 || st.Size() > 64<<10 {
			return errors.New("site relay credential is missing or has invalid permissions")
		}
		owner := st.Sys().(*syscall.Stat_t)
		if owner.Uid != 0 || owner.Gid != uint32(gid) || owner.Nlink != 1 {
			return errors.New("site relay credential owner does not match the site")
		}
	}
	config, err := saasRead(root, filepath.Join(resource, "relay.json"), 4096)
	var owner struct {
		Node string `json:"node_id"`
		Site string `json:"site_id"`
	}
	if err != nil || json.Unmarshal(config, &owner) != nil || owner.Node != node || owner.Site != site {
		return errors.New("site relay credentials do not match the managed node and site")
	}
	return nil
}
