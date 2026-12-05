//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"

	"opsview/internal/saasruntime"
)

func (e *Engine) saasOwnedRuntimeServices(ctx context.Context, managed *os.Root, b saasSiteBackupBinding) ([]saasService, error) {
	e.siteUsersMu.Lock()
	defer e.siteUsersMu.Unlock()
	registry, err := e.readSiteAccounts()
	if err != nil {
		return nil, err
	}
	account := registry.Accounts["ovs_"+b.Owner.Resource[:12]]
	if account == nil || account.Site != b.Owner.Resource || account.Phase != "active" {
		return nil, errSaaSConflict
	}
	u, err := user.Lookup(account.Name)
	if err != nil || !siteAccountIdentity(u, account) {
		return nil, errSaaSConflict
	}
	site, err := e.load(b.Owner.Resource)
	if err != nil || site.Kind != "site" {
		return nil, errSaaSConflict
	}
	const unitDirectory = "/etc/systemd/system"
	units, err := os.OpenRoot(unitDirectory)
	if err != nil {
		return nil, err
	}
	defer units.Close()
	dir, err := units.Open(".")
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	var owned []saasService
	installed := false
	prefix := "opsview-saas-" + b.Owner.Resource + "-"
	for {
		entries, err := dir.ReadDir(128)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			name := entry.Name()
			if !strings.HasPrefix(name, prefix) {
				continue
			}
			manifest := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".service")
			if !strings.HasSuffix(name, ".service") || !saasDigest.MatchString(manifest) || len(owned) >= 768 {
				return nil, errSaaSConflict
			}
			service, err := saasServiceFor(e.Root, b.Owner.Resource, manifest, u, site.Config.Bool("saasMySQLMessages"))
			if err != nil {
				return nil, err
			}
			var registration saasruntime.LocalRegistration
			if err := saasLoad(managed, "registrations/"+manifest+".json", &registration); err != nil ||
				!saasManagedFile(managed, "registrations/"+manifest+".json", service.GID) ||
				registration.Schema != 1 || registration.Site != b.Owner.Site || registration.Manifest != manifest {
				return nil, errSaaSConflict
			}
			expected, err := service.config(saasRuntimeExecutable)
			if err != nil || !saasProtectedFile(filepath.Join(unitDirectory, name), false) {
				return nil, errSaaSConflict
			}
			current, err := saasRead(units, name, 16<<10)
			if err != nil || !bytes.Equal(current, expected) {
				return nil, errSaaSConflict
			}
			if _, err := saasUnitProperties(ctx, service); err != nil {
				return nil, err
			}
			owned = append(owned, service)
			installed = installed || manifest == b.Installed.Manifest
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}
	if !installed {
		return nil, errSaaSConflict
	}
	return owned, nil
}

func saasUnitProperties(ctx context.Context, service saasService) ([]string, error) {
	result, err := output(ctx, "systemctl", "show", "--property=FragmentPath,DropInPaths,ActiveState,UnitFileState", "--", service.unit())
	properties := strings.Split(strings.TrimSpace(result), "\n")
	if err != nil || len(properties) != 4 || !slices.Contains(properties, "FragmentPath=/etc/systemd/system/"+service.unit()) ||
		!slices.Contains(properties, "DropInPaths=") {
		return nil, errSaaSConflict
	}
	return properties, nil
}

func saasVerifySuspendedServices(ctx context.Context, services []saasService) error {
	for _, service := range services {
		props, err := saasUnitProperties(ctx, service)
		if err != nil || !slices.Contains(props, "ActiveState=inactive") || !slices.Contains(props, "UnitFileState=disabled") {
			return errSaaSConflict
		}
	}
	return ctx.Err()
}

func saasSuspendOwnedServices(ctx context.Context, services []saasService) error {
	for _, service := range services {
		if _, err := output(ctx, "systemctl", "disable", "--now", "--", service.unit()); err != nil {
			return err
		}
	}
	return saasVerifySuspendedServices(ctx, services)
}

func (e *Engine) resumeSaaSSiteService(ctx context.Context, managed *os.Root, services []saasService, b saasSiteBackupBinding, domain string) error {
	manifest := b.Installed.Manifest
	layout, err := saasLoadLayout(managed, manifest)
	if err != nil || layout.Runtime == nil {
		return errSaaSConflict
	}
	if err := saasCheckVersion(ctx, managed, manifest, layout); err != nil {
		return err
	}
	data, err := saasRead(managed, "versions/"+manifest+"/runtime.json", layout.Runtime.Size)
	if err != nil {
		return err
	}
	def, err := layout.decodeRuntime(data, b.Owner.Site)
	if err != nil {
		return err
	}
	// Starting a unit must not initialize a replacement for missing
	// visitor state. It must open the same owned state retained at recycle.
	for _, s := range services {
		if s.Manifest != manifest {
			continue
		}
		if err := saasCheckManagedDir(managed, "state", s.UID, s.GID, 0700); err != nil {
			return err
		}
		if st, err := managed.Lstat("state/messages.sqlite"); err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() == 0 {
			return errSaaSConflict
		} else {
			uid, gid, _ := fileOwner(st)
			if uid != s.UID || gid != s.GID {
				return errSaaSConflict
			}
		}
		return s.start(ctx, def, domain)
	}
	return errSaaSConflict
}
