package executor

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
	"opsview/internal/saasintegration"
	"opsview/internal/security"
)

// Mutations are relative to an existing installation. A separate task key keeps
// a retried delete from removing a file recreated later at the same path.
type projectFileChange struct {
	Task   string `json:"task"`
	Action string `json:"action"`
	Path   string `json:"path"`
	Target string `json:"target,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	Data   []byte `json:"data,omitempty"`
}

func (p projectRecord) writablePath(path string) bool {
	dir, _, ok := strings.Cut(path, "/")
	if !ok || !slices.Contains(p.application().Writable, dir) {
		return false
	}
	return filepath.IsLocal(path) && filepath.Clean(path) == path && !strings.ContainsAny(path, "\x00\\\r\n")
}

// Resolve the parent once. All changes use its descriptor, even if a running
// application replaces a directory between validation and the atomic rename.
func (p projectRecord) uploadParent(root *os.File, path string, uid int) (*os.File, error) {
	if !p.writablePath(path) {
		return nil, errSaaSConflict
	}
	fd, err := unix.Openat2(int(root.Fd()), filepath.Dir(path), &unix.OpenHow{Flags: unix.O_DIRECTORY | unix.O_RDONLY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return nil, err
	}
	parent := os.NewFile(uintptr(fd), filepath.Dir(path))
	st, err := parent.Stat()
	if err != nil || int(st.Sys().(*syscall.Stat_t).Uid) != uid {
		parent.Close()
		return nil, errSaaSConflict
	}
	return parent, nil
}

func matchProjectUpload(parent *os.File, name, digest string, uid int) bool {
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	st, err := file.Stat()
	if err != nil || int(st.Sys().(*syscall.Stat_t).Uid) != uid {
		return false
	}
	if digest == "" {
		return st.IsDir()
	}
	if !st.Mode().IsRegular() || st.Sys().(*syscall.Stat_t).Nlink != 1 || st.Size() > 16<<20 {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(file, 16<<20+1))
	return err == nil && int64(len(data)) == st.Size() && saasHash(data) == digest
}

func stageUpload(dir string, change projectFileChange, uid, gid int) error {
	if change.Action == "upload" {
		if err := os.WriteFile(dir, change.Data, 0600); err != nil {
			return err
		}
	} else {
		if err := os.Mkdir(dir, 0700); err != nil {
			return err
		}
	}
	if change.Action == "extract" {
		reader := tar.NewReader(bytes.NewReader(change.Data))
		var total int64
		for i := 0; ; i++ {
			h, err := reader.Next()
			if err == io.EOF {
				if i == 0 {
					return errSaaSConflict
				}
				break
			}
			if err != nil || i >= 2048 || h.Typeflag != tar.TypeReg || h.Size > (16<<20)-total || !filepath.IsLocal(h.Name) || filepath.Clean(h.Name) != h.Name || h.Name == "." || strings.ContainsAny(h.Name, "\\\x00\r\n") {
				return errSaaSConflict
			}
			total += h.Size
			path := filepath.Join(dir, h.Name)
			if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				return err
			}
			file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err != nil {
				return err
			}
			_, err = io.CopyN(file, reader, h.Size)
			if err = errors.Join(err, file.Close()); err != nil {
				return err
			}
		}
	}
	// The staging parent remains private to root until the entire tree is ready.
	return filepath.WalkDir(dir, func(path string, _ os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Chown(path, uid, gid)
	})
}

// Record file identity before the atomic operation. If the executor exits before
// saving the result, a retry can recognize the completed rename or unlink.
type uploadIntent struct {
	Request string
	Device  uint64
	Inode   uint64
}

func (intent uploadIntent) matches(st unix.Stat_t) bool {
	return intent.Device == uint64(st.Dev) && intent.Inode == st.Ino
}

func (change projectFileChange) apply(p projectRecord, call saasintegration.ProjectCall, journal, digest string) error {
	account, err := user.Lookup("cms-" + call.Code)
	if err != nil {
		return err
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil || uid < 100 {
		return errSaaSConflict
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil || gid < 100 {
		return errSaaSConflict
	}
	root, err := os.Open(p.Root)
	if err != nil {
		return err
	}
	defer root.Close()
	parent, err := p.uploadParent(root, change.Path, uid)
	if err != nil {
		return err
	}
	defer parent.Close()
	name := filepath.Base(change.Path)
	fd := int(parent.Fd())
	if !call.Authorized(projectPolicy) {
		return errSaaSConflict
	}
	var intent uploadIntent
	raw, err := os.ReadFile(journal)
	if err == nil {
		if json.Unmarshal(raw, &intent) != nil || intent.Request != digest {
			return errSaaSConflict
		}
		var st unix.Stat_t
		err = unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
		switch change.Action {
		case "delete":
			if errors.Is(err, unix.ENOENT) {
				return nil
			}
			if err != nil || !intent.matches(st) {
				return errSaaSConflict
			}
		case "move":
			if errors.Is(err, unix.ENOENT) {
				target, e := p.uploadParent(root, change.Target, uid)
				if e != nil {
					return e
				}
				defer target.Close()
				if unix.Fstatat(int(target.Fd()), filepath.Base(change.Target), &st, unix.AT_SYMLINK_NOFOLLOW) == nil && intent.matches(st) {
					return nil
				}
				return errSaaSConflict
			}
			if err != nil || !intent.matches(st) {
				return errSaaSConflict
			}
		default:
			if err == nil && intent.matches(st) {
				return nil
			}
			if !errors.Is(err, unix.ENOENT) {
				return errSaaSConflict
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	record := func(dirfd int, path string) error {
		var st unix.Stat_t
		if err := unix.Fstatat(dirfd, path, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
		data, _ := json.Marshal(uploadIntent{digest, uint64(st.Dev), st.Ino})
		return security.WriteAtomic(journal, data, 0600)
	}
	switch change.Action {
	case "delete", "move":
		if len(change.Data) != 0 || !matchProjectUpload(parent, name, change.SHA256, uid) {
			return errSaaSConflict
		}
		if change.Action == "delete" {
			flags := 0
			if change.SHA256 == "" {
				flags = unix.AT_REMOVEDIR
			}
			if err := record(fd, name); err != nil {
				return err
			}
			return unix.Unlinkat(fd, name, flags)
		}
		if change.SHA256 == "" {
			return errSaaSConflict
		}
		dest, err := p.uploadParent(root, change.Target, uid)
		if err != nil {
			return err
		}
		defer dest.Close()
		if err := record(fd, name); err != nil {
			return err
		}
		return unix.Renameat2(fd, name, int(dest.Fd()), filepath.Base(change.Target), unix.RENAME_NOREPLACE)
	case "mkdir":
		if change.SHA256 != "" || len(change.Data) != 0 {
			return errSaaSConflict
		}
	case "upload", "extract":
		if len(change.Data) > 16<<20 || saasHash(change.Data) != change.SHA256 {
			return errSaaSConflict
		}
	default:
		return errSaaSConflict
	}
	stage, err := os.MkdirTemp(filepath.Dir(p.Root), ".project-upload-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	path := filepath.Join(stage, "entry")
	if err = stageUpload(path, change, uid, gid); err != nil {
		return err
	}
	if !call.Authorized(projectPolicy) {
		return errSaaSConflict
	}
	if err := record(unix.AT_FDCWD, path); err != nil {
		return err
	}
	return unix.Renameat2(unix.AT_FDCWD, path, fd, name, unix.RENAME_NOREPLACE)
}

func (web projectWeb) changeProjectFile(w http.ResponseWriter, r *http.Request, p projectRecord, call saasintegration.ProjectCall) error {
	if err := web.projectOwned(p, call.Code); err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 23<<20+1))
	if err != nil || len(raw) > 23<<20 {
		return errSaaSConflict
	}
	var change projectFileChange
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&change) != nil || decoder.Decode(new(any)) != io.EOF || !saasID.MatchString(change.Task) || !p.writablePath(change.Path) || (change.Action != "move" && change.Target != "") {
		return errSaaSConflict
	}
	dir := filepath.Join(web.engine.Root, "sites", "project-"+call.Code, "operations")
	if err = os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if real, e := filepath.EvalSymlinks(dir); e != nil || real != dir {
		return errSaaSConflict
	}
	path := filepath.Join(dir, change.Task)
	body, _ := json.Marshal(change)
	digest := saasHash(body)
	receipt, _ := json.Marshal(map[string]string{
		"site_id": p.Site, "installation": p.Request, "task": change.Task,
		"action": change.Action, "path": change.Path, "sha256": change.SHA256, "request_digest": digest,
	})
	prior, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		if err = change.apply(p, call, path+".pending", digest); err != nil {
			return err
		}
		if err = security.WriteAtomic(path, receipt, 0600); err != nil {
			return err
		}
	} else if err != nil || !bytes.Equal(prior, receipt) {
		return errSaaSConflict
	}
	_ = os.Remove(path + ".pending")
	_, err = w.Write(receipt)
	return err
}
