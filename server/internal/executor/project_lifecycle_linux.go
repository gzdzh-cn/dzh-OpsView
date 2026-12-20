package executor

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
)

// A lifecycle request identifies both the current installation and the new
// operation. A delayed remove from a previous incarnation cannot remove a restore.
type projectOperation struct {
	Installation                       string
	Task                               string
	Tenant, TenantCode, Domain, Digest string
}

func lifecycleRequest(r *http.Request, call saasintegration.ProjectCall) (projectOperation, error) {
	var op projectOperation
	if json.NewDecoder(io.LimitReader(r.Body, 2048)).Decode(&op) != nil || op.Task != call.Request || !saasID.MatchString(op.Installation) {
		return op, errSaaSConflict
	}
	return op, nil
}
func (web projectWeb) projectOwned(p projectRecord, code string) error {
	u, err := user.Lookup("cms-" + code)
	if err != nil {
		return err
	}
	for _, dir := range []string{p.Root, p.Root + "/site-state"} {
		real, e := filepath.EvalSymlinks(dir)
		if e != nil || real != dir {
			return errSaaSConflict
		}
		st, e := os.Lstat(dir)
		if e != nil || !st.IsDir() || st.Mode()&os.ModeSticky == 0 {
			return errSaaSConflict
		}
		sys := st.Sys().(*syscall.Stat_t)
		if sys.Uid != 0 || strconv.Itoa(int(sys.Gid)) != u.Gid {
			return errSaaSConflict
		}
	}
	unit := "/etc/systemd/system/opsview-saas-" + code + ".service"
	nginx := web.config(code)
	for name, line := range map[string]string{unit: "\nExecStart=" + p.command() + "\n", nginx: "proxy_pass http://unix:" + p.socket() + ":;"} {
		raw, e := os.ReadFile(name)
		if e != nil || !saasProtectedFile(name, false) || !strings.Contains(string(raw), line) {
			return errSaaSConflict
		}
	}
	return nil
}
func disableProject(r *http.Request, p projectRecord) error {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	// A backup restarts the disabled service. systemd can acknowledge the
	// start before its private control socket is listening.
	var resp *http.Response
	var err error
	for {
		resp, err = projectControl(r.WithContext(ctx), p, "disable", nil)
		if err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(250 * time.Millisecond):
		}
	}
	defer resp.Body.Close()
	var status struct {
		Site     string `json:"site_id"`
		Disabled bool
	}
	if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&status) != nil || status.Site != p.Site || !status.Disabled {
		return errSaaSConflict
	}
	return nil
}

// Release builders reuse unchanged pages with hard links. Count every directory
// entry before sending any bytes, and archive each as an independent file.
// A link outside the release tree leaves a non-zero balance and fails closed.
type releaseLinks map[[2]uint64]uint64

func (links releaseLinks) include(name string, st os.FileInfo) error {
	stat := st.Sys().(*syscall.Stat_t)
	if stat.Nlink == 1 {
		return nil
	}
	if !strings.HasPrefix(name, "releases/") || stat.Nlink < 2 {
		return errSaaSConflict
	}
	key := [2]uint64{uint64(stat.Dev), stat.Ino}
	remaining, seen := links[key]
	if !seen {
		remaining = uint64(stat.Nlink)
	}
	if remaining == 1 {
		delete(links, key)
	} else {
		links[key] = remaining - 1
	}
	return nil
}

func (web projectWeb) backupProject(w http.ResponseWriter, r *http.Request, p projectRecord, call saasintegration.ProjectCall) error {
	op, e := lifecycleRequest(r, call)
	if e != nil || op.Installation != p.Request {
		return errSaaSConflict
	}
	if op.Digest != "" {
		if !web.installMatches(p, op) {
			return errSaaSConflict
		}
		if e = web.partialOwned(p, call.Code); e != nil {
			return e
		}
	} else if e = web.projectOwned(p, call.Code); e != nil {
		return e
	}
	unit := "opsview-saas-" + call.Code
	resume := true
	if p.standalone() {
		state, err := exec.CommandContext(r.Context(), "systemctl", "show", "--value", "-p", "ActiveState", unit).Output()
		if err != nil {
			return err
		}
		switch strings.TrimSpace(string(state)) {
		case "inactive":
			resume = false
		case "active":
		default:
			return errSaaSConflict
		}
	} else {
		if e = projectCommand(r.Context(), "systemctl", "start", unit); e != nil {
			return e
		}
		if e = disableProject(r, p); e != nil {
			return e
		}
	}
	// Quiesce the SQLite outbox as well as the content and publication pointers.
	defer func() {
		if !resume {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = projectCommand(ctx, "systemctl", "start", unit)
	}()
	if e = projectCommand(r.Context(), "systemctl", "stop", unit); e != nil {
		return e
	}
	f, e := os.CreateTemp("", ".opsview-backup-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	digest := sha256.New()
	tw := tar.NewWriter(io.MultiWriter(f, digest))
	var size int64
	var count int
	links := releaseLinks{}
	add := func(path, name string) error {
		if real, err := filepath.EvalSymlinks(path); err != nil || real != path {
			return errSaaSConflict
		}
		st, err := os.Lstat(path)
		if err != nil || !st.Mode().IsRegular() || st.Size() > 128<<20 {
			return errSaaSConflict
		}
		size += st.Size()
		count++
		if size > 450<<20 || count > 50000 {
			return errors.New("project backup limit exceeded")
		}
		src, err := os.Open(path)
		if err != nil {
			return err
		}
		defer src.Close()
		opened, err := src.Stat()
		if err != nil || !os.SameFile(st, opened) || opened.Size() != st.Size() || links.include(name, opened) != nil {
			return errSaaSConflict
		}
		if err = tw.WriteHeader(&tar.Header{Name: name, Size: st.Size(), Mode: 0600}); err != nil {
			return err
		}
		_, err = io.CopyN(tw, src, st.Size())
		return err
	}
	if e = add(p.dataPath(), p.application().Index); e != nil {
		return e
	}
	dirs := []string{"public", "site-state/data"}
	if !p.standalone() {
		dirs = append(dirs, "template", "site-state/outbox", "site-state/receipts", "site-state/releases")
	}
	dirs = append(dirs, p.application().Writable...)
	for _, dir := range dirs {
		base := filepath.Join(p.Root, dir)
		if _, err := os.Lstat(base); dir == "site-state/releases" && errors.Is(err, os.ErrNotExist) {
			continue
		}
		e = filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			name := strings.TrimPrefix(strings.TrimPrefix(path, p.Root+"/"), "site-state/")
			if name == "data/"+p.application().Index || strings.HasPrefix(name, "receipts/clear-") || name == "outbox/messages.sqlite-shm" {
				return nil
			}
			return add(path, name)
		})
		if e != nil {
			return e
		}
	}
	if len(links) != 0 {
		return errSaaSConflict
	}
	if e = tw.Close(); e != nil {
		return e
	}
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		return e
	}
	if !call.Authorized(projectPolicy) {
		return errSaaSConflict
	}
	w.Header().Set("Content-Type", "application/x-tar")
	w.Header().Set("SaaS-Archive-SHA256", fmt.Sprintf("%x", digest.Sum(nil)))
	_, e = io.Copy(w, f)
	return e
}

func (web projectWeb) removeProject(w http.ResponseWriter, r *http.Request, file string, call saasintegration.ProjectCall) error {
	op, err := lifecycleRequest(r, call)
	if err != nil {
		return err
	}
	marker := "removing-" + call.Request
	receipt := "removed-" + call.Request
	var p projectRecord
	load := func(name string) error {
		var e error
		p, e = web.engine.readProject(name)
		if e != nil {
			return e
		}
		if p.Request != op.Installation || p.Site != call.Site || p.Principal != call.Principal || p.Node != call.Node || !call.AllowsDomain(projectPolicy, p.Domain) || filepath.Base(p.Root) != call.Code || !saasruntime.ValidSiteProjectRoot(p.Root) {
			return errSaaSConflict
		}
		return nil
	}
	done := func() error {
		w.Header().Set("OpsView-Installation", p.Request)
		return json.NewEncoder(w).Encode(map[string]string{"site_id": p.Site, "node": p.Node, "request": call.Request, "installation": p.Request})
	}
	if e := load(receipt); e == nil {
		if call.Action == "cancel-install" && !web.installMatches(p, op) {
			return errSaaSConflict
		}
		return done()
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	unit := "opsview-saas-" + call.Code + ".service"
	ctx := r.Context()
	if e := load(marker); errors.Is(e, os.ErrNotExist) {
		cancelInstall := call.Action == "cancel-install"
		if e = load(file); e != nil {
			if !cancelInstall || !errors.Is(e, os.ErrNotExist) {
				return e
			}
			p, e = web.absentInstallation(call, op)
			if e != nil {
				return e
			}
			if e = web.engine.projectStage(p, "removed"); e != nil {
				return e
			}
			if e = web.engine.saveProject(receipt, p); e != nil {
				return e
			}
			return done()
		}
		partial := false
		if cancelInstall {
			if !web.installMatches(p, op) {
				return errSaaSConflict
			}
			row, readErr := web.engine.load("project-task-" + op.Installation)
			if readErr != nil || row.Kind != "project-task" || row.Config.String("resource") != p.Site || row.Config.String("owner") != p.Principal || row.Config.String("node") != p.Node || row.Config.String("code") != call.Code || row.Status == "removed" || row.Status == "removing" {
				return errSaaSConflict
			}
			partial = row.Status != "ready"
		}
		if partial {
			if e = web.partialOwned(p, call.Code); e != nil {
				return e
			}
		} else if e = web.projectOwned(p, call.Code); e != nil {
			return e
		}
		if !partial && !p.standalone() {
			if e = disableProject(r, p); e != nil {
				return e
			}
		}
		if e = web.engine.saveProject(marker, p); e != nil {
			return e
		}
	} else if e != nil {
		return e
	}
	if call.Action == "cancel-install" && !web.installMatches(p, op) {
		return errSaaSConflict
	}
	if _, e := os.Lstat(p.Root); e == nil {
		if e = web.partialOwned(p, call.Code); e != nil {
			return e
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if err = web.engine.projectStage(p, "removing"); err != nil {
		return err
	}
	if current, e := web.engine.readProject(file); e == nil {
		if current != p {
			return errSaaSConflict
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	service := "/etc/systemd/system/" + unit
	if _, e := os.Lstat(service); e == nil {
		if raw, err := os.ReadFile(service); err != nil || !saasProtectedFile(service, false) || !strings.Contains(string(raw), "\nExecStart="+p.command()+"\n") {
			return errSaaSConflict
		}
		if e = projectCommand(ctx, "systemctl", "disable", "--now", unit); e != nil {
			return e
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	conf := web.config(call.Code)
	if raw, readErr := os.ReadFile(conf); readErr == nil {
		if !saasProtectedFile(conf, false) || !strings.Contains(string(raw), "proxy_pass http://unix:"+p.socket()+":;") || !strings.Contains(string(raw), "server_name "+p.Domain+";") {
			return errSaaSConflict
		}
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return readErr
	}
	for _, name := range []string{service, conf} {
		if e := os.Remove(name); e != nil && !errors.Is(e, os.ErrNotExist) {
			return e
		}
	}
	if err = projectCommand(ctx, "systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err = web.engine.saasDrainReclaimWeb(ctx, web.instance, []string{p.Root + "/site-state/socket/"}); err != nil {
		return err
	}
	if !call.Authorized(projectPolicy) {
		return errSaaSConflict
	}
	if real, e := filepath.EvalSymlinks(filepath.Dir(p.Root)); !errors.Is(e, os.ErrNotExist) && (e != nil || real != filepath.Dir(p.Root)) {
		return errSaaSConflict
	}
	retired := filepath.Join(filepath.Dir(p.Root), ".retired-"+call.Request)
	if _, e := os.Lstat(p.Root); e == nil {
		if _, e = os.Lstat(retired); !errors.Is(e, os.ErrNotExist) {
			return errSaaSConflict
		}
		if e = os.Rename(p.Root, retired); e != nil {
			return e
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if err = os.RemoveAll(retired); err != nil {
		return err
	}
	// Only the copies deployed to this project belong to the removal. The certificate library may be shared.
	base := filepath.Join(web.engine.Root, "sites")
	if real, err := filepath.EvalSymlinks(base); !errors.Is(err, os.ErrNotExist) && (err != nil || real != base) {
		return errSaaSConflict
	}
	if err := os.RemoveAll(filepath.Join(base, "project-"+call.Code)); err != nil {
		return err
	}
	account := "cms-" + call.Code
	if u, e := user.Lookup(account); e == nil {
		if uid, err := strconv.Atoi(u.Uid); err != nil || uid < 100 {
			return errSaaSConflict
		}
		if _, err := os.Stat(filepath.Dir(p.Root)); err == nil {
			if e = projectCommand(ctx, "setfacl", "-x", "u:"+u.Uid, filepath.Dir(p.Root)); e != nil {
				return e
			}
		}
		if e = projectCommand(ctx, "userdel", account); e != nil {
			return e
		}
	} else if _, ok := e.(user.UnknownUserError); !ok {
		return e
	}
	if err = web.engine.forget(file); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err = web.engine.projectStage(p, "removed"); err != nil {
		return err
	}
	if err = web.engine.saveProject(receipt, p); err != nil {
		return err
	}
	return errors.Join(web.engine.forget(marker), done())
}

func (web projectWeb) installMatches(p projectRecord, op projectOperation) bool {
	if p.Request != op.Installation || p.Domain != op.Domain || p.Tenant != op.Tenant || filepath.Base(filepath.Dir(p.Root)) != op.TenantCode || !saasDigest.MatchString(op.Digest) {
		return false
	}
	if p.Digest == op.Digest {
		return true
	}
	original, err := web.engine.readProject("repair-" + op.Installation)
	p.Digest = op.Digest
	return err == nil && p == original
}

func (web projectWeb) absentInstallation(call saasintegration.ProjectCall, op projectOperation) (projectRecord, error) {
	p := projectRecord{Site: call.Site, Node: call.Node, Request: op.Installation, Principal: call.Principal, Domain: op.Domain, Tenant: op.Tenant, Root: filepath.Join(saasruntime.SiteWebRoot, op.TenantCode, call.Code), Digest: op.Digest}
	if !projectCode.MatchString(op.TenantCode) || !saasID.MatchString(op.Tenant) || !projectHost.MatchString(op.Domain) || !call.AllowsDomain(projectPolicy, p.Domain) || !saasDigest.MatchString(op.Digest) {
		return p, errSaaSConflict
	}
	for _, id := range []string{"definition-" + op.Installation, "project-task-" + op.Installation} {
		row, err := web.engine.load(id)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || row.Name != op.Domain || row.Config.String("resource") != p.Site || row.Config.String("owner") != p.Principal || row.Config.String("node") != p.Node || row.Config.String("code") != call.Code || row.Kind == "project-task" && row.Status != "removed" {
			return p, errSaaSConflict
		}
	}
	for _, path := range []string{p.Root, web.config(call.Code), "/etc/systemd/system/opsview-saas-" + call.Code + ".service", filepath.Join(web.engine.Root, "sites", "project-"+call.Code)} {
		if _, e := os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
			return p, errSaaSConflict
		}
	}
	if _, e := user.Lookup("cms-" + call.Code); e == nil {
		return p, errSaaSConflict
	} else if _, ok := e.(user.UnknownUserError); !ok {
		return p, e
	}
	return p, nil
}
