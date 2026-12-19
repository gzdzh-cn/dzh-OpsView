//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"opsview/internal/saasruntime"
)

// Install only bytes already validated by the private candidate. No writable
// visitor state or policy is copied from the staging area.
func (s saasService) install(ctx context.Context, candidate *os.Root, layout saasLayout, siteID, scheme string, policy saasruntime.LocalPolicy) (saasruntime.Definition, error) {
	return s.installWithAuthority(ctx, candidate, layout, siteID, scheme, policy, nil)
}

// The transition is supplied only by the domain-change executor, after it
// has checked the original publication and the private HTTPS candidate.
func (s saasService) installWithAuthority(ctx context.Context, candidate *os.Root, layout saasLayout, siteID, scheme string, policy saasruntime.LocalPolicy, authority *saasruntime.LocalAuthorityTransition) (saasruntime.Definition, error) {
	var def saasruntime.Definition
	if _, err := s.config(saasRuntimeExecutable); err != nil {
		return def, err
	}
	if layout.Runtime == nil || !validateSaaSLayout(layout) || !saasID.MatchString(siteID) || (scheme != "http" && scheme != "https") || policy.Version < 1 || policy.Policy.Site != siteID {
		return def, errors.New("invalid managed runtime input")
	}
	if authority != nil && (scheme != "https" || !authority.Valid() || len(policy.Policy.Authorities) != 1 ||
		policy.Policy.Authorities[0] != authority.Previous && policy.Policy.Authorities[0] != authority.Current) {
		return def, errSaaSConflict
	}
	if err := saasCheckVersion(ctx, candidate, s.Manifest, layout); err != nil {
		return def, err
	}
	if err := saasCheckCDN(ctx, siteID, layout); err != nil {
		return def, err
	}
	staged := "versions/" + s.Manifest
	dynamic, err := saasRead(candidate, staged+"/runtime.json", layout.Runtime.Size)
	if err != nil || saasHash(dynamic) != layout.Runtime.SHA256 {
		return def, errors.New("managed runtime definition changed")
	}
	def, err = layout.decodeRuntime(dynamic, siteID)
	if err != nil {
		return def, err
	}
	if layout.SiteRuntime != nil && !def.PlatformPublic {
		return def, errors.New("site engine requires an authenticated platform site")
	}
	if _, err := saasruntime.NewRuntime(policy.Policy, nil, nil, nil, nil); err != nil {
		return def, err
	}
	base := filepath.Dir(filepath.Dir(s.Directory))
	if s.Directory != filepath.Join(base, "saas-managed", s.Resource) || s.SockDir != filepath.Join(base, "sr", saasHash([]byte(s.Resource + ":" + s.Manifest))[:32]) {
		return def, errors.New("managed runtime directory does not match registration")
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return def, err
	}
	defer root.Close()
	dir := "saas-managed/" + s.Resource
	for _, d := range []struct {
		path string
		gid  int
		mode os.FileMode
	}{
		{"saas-managed", 0, 0711}, {dir, s.GID, 0751}, {dir + "/versions", s.GID, 0751}, {"sr", 0, 0711},
	} {
		if err := saasManagedMkdir(root, d.path, 0, d.gid, d.mode); err != nil {
			return def, err
		}
	}
	workspace, err := root.OpenRoot(dir)
	if err != nil {
		return def, err
	}
	defer workspace.Close()
	if err := saasManagedMkdir(workspace, "state", s.UID, s.GID, 0700); err != nil {
		return def, err
	}
	if err := saasManagedMkdir(workspace, "registrations", 0, s.GID, 0750); err != nil {
		return def, err
	}
	if err := saasManagedMkdir(root, "sr/"+filepath.Base(s.SockDir), s.UID, s.NginxGID, os.ModeSetgid|0710); err != nil {
		return def, err
	}
	if err := saasRegisterRuntimePolicy(workspace, policy, s.GID); err != nil {
		return def, err
	}
	routes, err := json.Marshal(layout)
	if err != nil {
		return def, err
	}
	if err := s.installVersion(ctx, workspace, candidate, layout, routes, dynamic, siteID); err != nil {
		return def, err
	}
	registration := saasruntime.LocalRegistration{Schema: 1, Site: siteID, Release: layout.Release, Manifest: s.Manifest, Routes: saasHash(routes), Definition: layout.Runtime.SHA256, PublicScheme: scheme, Authority: authority}
	name := "registrations/" + s.Manifest + ".json"
	// A later normal rollback can reuse these exact installed bytes on the
	// same authority. It cannot reassign a sealed version to another domain.
	if authority == nil {
		var current saasruntime.LocalRegistration
		if err := saasLoad(workspace, name, &current); err == nil && current.Authority != nil {
			if scheme != "https" || !current.Authority.Valid() || len(policy.Policy.Authorities) != 1 || policy.Policy.Authorities[0] != current.Authority.Current {
				return def, errSaaSConflict
			}
			registration.Authority = current.Authority
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return def, err
		}
	}
	b, err := json.Marshal(registration)
	if err != nil {
		return def, err
	}
	if err := saasRegisterManagedFile(workspace, name, b, s.GID); err != nil {
		return def, err
	}
	return def, nil
}

func (s saasService) installVersion(ctx context.Context, workspace, candidate *os.Root, layout saasLayout, routes, dynamic []byte, siteID string) error {
	dir := "versions/" + s.Manifest
	if err := saasCheckManagedDir(workspace, dir, 0, s.GID, 0751); err == nil {
		current, err := saasRead(workspace, dir+"/routes.json", 8<<20)
		if err != nil || string(current) != string(routes) || !saasManagedFile(workspace, dir+"/routes.json", s.GID) || !saasManagedFile(workspace, dir+"/runtime.json", s.GID) {
			return errSaaSConflict
		}
		return saasCheckVersion(ctx, workspace, s.Manifest, layout)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	pending := dir + ".install"
	if err := workspace.RemoveAll(pending); err != nil {
		return err
	}
	if err := saasManagedMkdir(workspace, pending, 0, 0, 0700); err != nil {
		return err
	}
	defer workspace.RemoveAll(pending)
	copied := map[string]bool{}
	for _, f := range layout.Files {
		if f.CDN || copied[f.SHA256] {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		b, err := saasRead(candidate, dir+"/"+f.SHA256, f.Size)
		if err != nil || int64(len(b)) != f.Size || saasHash(b) != f.SHA256 {
			return errors.New("candidate asset changed during installation")
		}
		if err := saasWriteNew(workspace, pending+"/"+f.SHA256, 0444, func(w io.Writer) error { _, err := w.Write(b); return err }); err != nil {
			return err
		}
		copied[f.SHA256] = true
	}
	if layout.SiteRuntime != nil {
		if err := s.installSiteEngine(ctx, workspace, candidate, dir, pending, siteID, layout.Release, *layout.SiteRuntime); err != nil {
			return err
		}
	}
	if err := saasRegisterManagedFile(workspace, pending+"/routes.json", routes, s.GID); err != nil {
		return err
	}
	if err := saasRegisterManagedFile(workspace, pending+"/runtime.json", dynamic, s.GID); err != nil {
		return err
	}
	if err := workspace.Chown(pending, 0, s.GID); err != nil {
		return err
	}
	if err := workspace.Chmod(pending, 0751); err != nil {
		return err
	}
	if err := saasSyncDir(workspace, pending); err != nil {
		return err
	}
	if err := workspace.Rename(pending, dir); err != nil {
		return err
	}
	return saasSyncDir(workspace, "versions")
}

func saasRegisterRuntimePolicy(workspace *os.Root, expected saasruntime.LocalPolicy, gid int) error {
	b, err := json.Marshal(expected)
	if err != nil {
		return err
	}
	// Installation is not a policy editor. Only the first installation writes
	// policy; later releases have to observe the node's current policy.
	return saasRegisterManagedFile(workspace, "policy.json", b, gid)
}

func saasManagedFile(root *os.Root, file string, gid int) bool {
	st, err := root.Lstat(file)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0640 {
		return false
	}
	sys := st.Sys().(*syscall.Stat_t)
	return sys.Uid == 0 && sys.Gid == uint32(gid) && sys.Nlink == 1
}

func saasRegisterManagedFile(root *os.Root, file string, b []byte, gid int) error {
	if old, err := saasRead(root, file, 8<<20); err == nil {
		if string(old) != string(b) || !saasManagedFile(root, file, gid) {
			return errSaaSConflict
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return saasReplaceManagedFile(root, file, b, gid, "")
}

// The caller holds the managed site lock. An empty base means the file must not exist.
func saasReplaceManagedFile(root *os.Root, file string, b []byte, gid int, base string) error {
	tmp := file + ".next"
	if err := root.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(tmp)
	_, err = f.Write(b)
	if err == nil {
		err = f.Chown(0, gid)
	}
	if err == nil {
		err = f.Chmod(0640)
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	current, readErr := saasRead(root, file, 8<<20)
	if base == "" {
		if !errors.Is(readErr, os.ErrNotExist) {
			return errSaaSConflict
		}
	} else if readErr != nil || saasHash(current) != base || !saasManagedFile(root, file, gid) {
		return errSaaSConflict
	}
	if err := root.Rename(tmp, file); err != nil {
		return err
	}
	return saasSyncDir(root, filepath.Dir(file))
}

func saasCheckManagedDir(root *os.Root, name string, uid, gid int, mode os.FileMode) error {
	st, err := root.Lstat(name)
	if err != nil {
		return err
	}
	sys := st.Sys().(*syscall.Stat_t)
	if !st.IsDir() || sys.Uid != uint32(uid) || sys.Gid != uint32(gid) || st.Mode()&(os.ModeSetgid|0777) != mode {
		return errSaaSConflict
	}
	return nil
}

func saasManagedMkdir(root *os.Root, name string, uid, gid int, mode os.FileMode) error {
	if err := saasCheckManagedDir(root, name, uid, gid, mode); err == nil || !errors.Is(err, os.ErrNotExist) {
		return err
	}
	parent, err := root.Open(filepath.Dir(name))
	if err != nil {
		return err
	}
	defer parent.Close()
	tmp, err := os.MkdirTemp(filepath.Join(root.Name(), filepath.Dir(name)), ".saas-dir-")
	if err != nil {
		return err
	}
	tempName := filepath.Base(tmp)
	defer unix.Unlinkat(int(parent.Fd()), tempName, unix.AT_REMOVEDIR)
	f, err := root.Open(filepath.Join(filepath.Dir(name), tempName))
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Chown(uid, gid); err != nil {
		return err
	}
	if err := f.Chmod(mode); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := unix.Renameat2(int(parent.Fd()), tempName, int(parent.Fd()), filepath.Base(name), unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	return parent.Sync()
}
