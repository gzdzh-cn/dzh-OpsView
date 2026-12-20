//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"opsview/internal/saasruntime"
	"opsview/siteservice"
)

var errProjectStartupProbe = errors.New("project program startup probe failed")

type managedDirectoryBinding struct {
	Site     string `json:"site"`
	Resource string `json:"resource"`
}

func (s saasService) prepareSiteDirectory(ctx context.Context, layout saasLayout, site string) error {
	dir := layout.SiteRuntime
	if dir == nil || dir.Directory == nil {
		return nil
	}
	location := dir.Directory.Root()
	if location == "" || !saasID.MatchString(site) {
		return errSaaSConflict
	}
	for _, parent := range []string{"/www", saasruntime.SiteWebRoot, filepath.Dir(location)} {
		if err := os.Mkdir(parent, 0755); err == nil {
			// The executor's umask can remove traversal for the site's service UID.
			if err := os.Chmod(parent, 0755); err != nil {
				return err
			}
		} else if !errors.Is(err, os.ErrExist) {
			return err
		}
		st, err := os.Lstat(parent)
		if err != nil || !st.IsDir() || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode().Perm()&0022 != 0 {
			return errors.New("unprotected managed site parent")
		}
	}
	binding := managedDirectoryBinding{Site: site, Resource: s.Resource}
	parent, err := os.OpenRoot(filepath.Dir(location))
	if err != nil {
		return err
	}
	defer parent.Close()
	if _, err := parent.Lstat(dir.Directory.SiteCode); errors.Is(err, os.ErrNotExist) {
		stage, err := os.MkdirTemp(parent.Name(), ".opsview-site-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(stage)
		root, err := os.OpenRoot(stage)
		if err != nil {
			return err
		}
		err = saasJSON(root, managedDirectoryOwner, binding)
		root.Close()
		if err != nil {
			return err
		}
		if err := renameSiteEntry(parent, filepath.Base(stage), dir.Directory.SiteCode, unix.RENAME_NOREPLACE); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	info, err := parent.Lstat(dir.Directory.SiteCode)
	if err != nil || !info.IsDir() || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode().Perm()&0007 != 0 {
		return errSaaSConflict
	}
	root, err := parent.OpenRoot(dir.Directory.SiteCode)
	if err != nil {
		return err
	}
	defer root.Close()
	var existing managedDirectoryBinding
	if saasLoad(root, managedDirectoryOwner, &existing) != nil || existing != binding {
		return errors.New("managed site directory already belongs to another project")
	}
	if err := root.Chown(".", 0, s.GID); err != nil {
		return err
	}
	if err := root.Chmod(".", os.ModeSticky|os.ModeSetgid|0770); err != nil {
		return err
	}
	source, err := os.OpenRoot(filepath.Join(s.Directory, "versions", s.Manifest, "site-engine"))
	if err != nil {
		return err
	}
	defer source.Close()
	raw, err := saasRead(source, "cms-site", siteEngineMaxBytes)
	if err != nil {
		return err
	}
	if err := s.installSiteExecutable(ctx, root, raw); err != nil {
		return err
	}
	cfg := siteservice.ProjectConfig{Root: location, Directory: s.Directory, Manifest: s.Manifest, SocketDirectory: s.SockDir, SocketGroup: s.NginxGID, Messages: s.MessageCredential}
	data, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	var base string
	if current, err := saasRead(root, siteservice.ConfigPath, 65536); err == nil {
		var old siteservice.ProjectConfig
		if json.Unmarshal(current, &old) != nil || old.Root != location || old.Directory != s.Directory || !saasManagedFile(root, siteservice.ConfigPath, s.GID) {
			return errSaaSConflict
		}
		if bytes.Equal(current, data) {
			return nil
		}
		base = saasHash(current)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return saasReplaceManagedFile(root, siteservice.ConfigPath, data, s.GID, base)
}

func (s saasService) openSiteProject(path, site string) (*os.Root, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode().Perm()&0007 != 0 {
		return nil, errSaaSConflict
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	var existing managedDirectoryBinding
	if saasLoad(root, managedDirectoryOwner, &existing) != nil ||
		existing != (managedDirectoryBinding{Site: site, Resource: s.Resource}) {
		root.Close()
		return nil, errSaaSConflict
	}
	return root, nil
}

func (s saasService) publishSiteDirectory(ctx context.Context, layout saasLayout, site string) error {
	if layout.SiteRuntime == nil || layout.SiteRuntime.Directory == nil {
		return nil
	}
	root, err := s.openSiteProject(layout.SiteRuntime.Directory.Root(), site)
	if err != nil {
		return err
	}
	defer root.Close()
	source, err := os.OpenRoot(filepath.Join(s.Directory, "versions", s.Manifest, "site-engine"))
	if err != nil {
		return err
	}
	defer source.Close()
	staging, err := os.MkdirTemp(root.Name(), ".opsview-site-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	stage, err := os.OpenRoot(staging)
	if err != nil {
		return err
	}
	defer stage.Close()
	theme, err := source.OpenRoot("theme")
	if err != nil {
		return err
	}
	defer theme.Close()
	if err := fs.WalkDir(theme.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		target := filepath.Join("template", name)
		if entry.IsDir() {
			return saasManagedMkdir(stage, target, 0, s.GID, 0750)
		}
		if !entry.Type().IsRegular() {
			return errSaaSConflict
		}
		if err := saasWriteNew(stage, target, 0640, func(w io.Writer) error {
			in, err := theme.Open(name)
			if err != nil {
				return err
			}
			defer in.Close()
			_, err = io.Copy(w, in)
			return err
		}); err != nil {
			return err
		}
		return stage.Chown(target, 0, s.GID)
	}); err != nil {
		return err
	}
	icon, err := saasRead(source, "template/favicon.ico", 1<<20)
	if err != nil {
		return err
	}
	if err := saasManagedMkdir(stage, "public", 0, s.GID, 0750); err != nil {
		return err
	}
	for _, name := range []string{"template/favicon.ico", "public/favicon.ico"} {
		if err := saasRegisterManagedFile(stage, name, icon, s.GID); err != nil {
			return err
		}
	}
	for _, name := range []string{"template", "public"} {
		temp := filepath.Join(filepath.Base(staging), name)
		if _, err := root.Lstat(name); errors.Is(err, os.ErrNotExist) {
			err = renameSiteEntry(root, temp, name, unix.RENAME_NOREPLACE)
			if err != nil {
				return err
			}
		} else if err != nil {
			return err
		} else if err := renameSiteEntry(root, temp, name, unix.RENAME_EXCHANGE); err != nil {
			return err
		}
	}
	return saasSyncDir(root, ".")
}

// installSiteExecutable runs under the managed site lock. Only a verified
// executable can be staged. A content-only update keeps the current inode.
func (s saasService) installSiteExecutable(ctx context.Context, root *os.Root, raw []byte) error {
	return s.installProgram(ctx, root, raw, "cms-site", []string{"serve-site", "--check"})
}
func (s saasService) installProgram(ctx context.Context, root *os.Root, raw []byte, program string, check []string) error {
	if err := saasCheckManagedDir(root, "site-state", 0, s.GID, 0770); err == nil {
		if st, err := root.Lstat("site-state"); err != nil || st.Mode()&os.ModeSticky == 0 {
			return errSaaSConflict
		}
	} else if err := saasManagedMkdir(root, "site-state", 0, s.GID, 0750); err != nil {
		return err
	}
	for _, dir := range []string{"site-state/bin", "site-state/config"} {
		if err := saasManagedMkdir(root, dir, 0, s.GID, 0750); err != nil {
			return err
		}
	}
	for _, dir := range []string{"uploads", "site-state/data", "site-state/jobs", "site-state/outbox", "site-state/receipts"} {
		if err := saasManagedMkdir(root, dir, s.UID, s.GID, 0700); err != nil {
			return err
		}
	}
	bin, err := root.OpenRoot("site-state/bin")
	if err != nil {
		return err
	}
	defer bin.Close()
	for _, name := range []string{"current", "previous", "staging"} {
		if err := saasCheckManagedDir(bin, name, 0, s.GID, 0750); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		dir, err := bin.Open(name)
		if err != nil {
			return err
		}
		names, err := dir.Readdirnames(-1)
		dir.Close()
		if err != nil || len(names) > 1 || len(names) == 1 && (names[0] != program || !saasProtectedFile(filepath.Join(bin.Name(), name, program), true)) {
			return errSaaSConflict
		}
	}
	old, err := saasRead(bin, "current/"+program, siteEngineMaxBytes)
	if err == nil && bytes.Equal(old, raw) {
		return nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := saasManagedMkdir(bin, "staging", 0, s.GID, 0750); err != nil {
		return err
	}
	target := "staging/" + program
	if err := saasAtomic(bin, target, 0750, raw); err != nil {
		return err
	}
	if err := bin.Chown(target, 0, s.GID); err != nil {
		return err
	}
	if copied, err := saasRead(bin, target, siteEngineMaxBytes); err != nil || !bytes.Equal(raw, copied) || !saasProtectedFile(filepath.Join(bin.Name(), target), true) {
		return errSaaSConflict
	}
	if len(check) > 0 {
		probe, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		command := exec.CommandContext(probe, filepath.Join(bin.Name(), target), check...)
		command.Dir = root.Name()
		command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(s.UID), Gid: uint32(s.GID)}}
		if err := command.Run(); err != nil {
			return errors.Join(errProjectStartupProbe, err)
		}
	}
	if old == nil {
		if err := renameSiteEntry(bin, "staging", "current", unix.RENAME_NOREPLACE); err != nil {
			return err
		}
	} else {
		if err := renameSiteEntry(bin, "staging", "current", unix.RENAME_EXCHANGE); err != nil {
			return err
		}
		if err := bin.RemoveAll("previous"); err != nil {
			return err
		}
		if err := bin.Rename("staging", "previous"); err != nil {
			return err
		}
	}
	return saasSyncDir(bin, ".")
}

func renameSiteEntry(root *os.Root, from, to string, flags uint) error {
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	return unix.Renameat2(int(dir.Fd()), from, int(dir.Fd()), to, flags)
}
