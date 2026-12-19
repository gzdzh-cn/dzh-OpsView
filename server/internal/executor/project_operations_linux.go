package executor

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

// The caller supplies a relative project path, never an executor path. Only
// public assets are readable. Service secrets, sockets and mutable state are
// deliberately excluded from file-level operations.
func projectAsset(w http.ResponseWriter, r *http.Request, p projectRecord, download bool) error {
	var spec struct {
		Path string `json:"path"`
	}
	decoder := json.NewDecoder(io.LimitReader(r.Body, 4096))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&spec) != nil || decoder.Decode(new(any)) != io.EOF || !filepath.IsLocal(spec.Path) || filepath.Clean(spec.Path) != spec.Path {
		return errSaaSConflict
	}
	folder, _, ok := strings.Cut(spec.Path, "/")
	if !ok || (folder != "template" && folder != "public" && !p.writablePath(spec.Path)) {
		return errSaaSConflict
	}
	root, err := os.Open(p.Root)
	if err != nil {
		return err
	}
	defer root.Close()
	fd, err := unix.Openat2(int(root.Fd()), spec.Path, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), spec.Path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 128<<20 || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return errSaaSConflict
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, info.Size()+1))
	if err != nil || n != info.Size() {
		return errSaaSConflict
	}
	digest := fmt.Sprintf("%x", h.Sum(nil))
	if !download {
		return json.NewEncoder(w).Encode(model.Config{"site_id": p.Site, "path": spec.Path, "sha256": digest, "size": n})
	}
	if _, err = f.Seek(0, 0); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("OpsView-SHA256", digest)
	_, err = io.CopyN(w, f, n)
	return err
}

func (web projectWeb) projectService(ctx context.Context, w http.ResponseWriter, p projectRecord, call saasintegration.ProjectCall) error {
	if err := web.projectOwned(p, call.Code); err != nil {
		return err
	}
	unit := "opsview-saas-" + call.Code + ".service"
	if call.Action != "inspect" {
		if !call.Authorized(projectPolicy) {
			return errSaaSConflict
		}
		if err := projectCommand(ctx, "systemctl", call.Action, unit); err != nil {
			return err
		}
	}
	raw, err := output(ctx, "systemctl", "show", unit, "--property=MainPID,ActiveState,UnitFileState,MemoryCurrent,CPUUsageNSec,ActiveEnterTimestamp,User,WorkingDirectory")
	if err != nil {
		return err
	}
	fields := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		if key, value, ok := strings.Cut(line, "="); ok {
			fields[key] = value
		}
	}
	return json.NewEncoder(w).Encode(model.Config{"site_id": p.Site, "node": p.Node, "request": p.Request, "domain": p.Domain, "digest": p.Digest, "service": fields, "program": p.application().Program, "arguments": p.application().Arguments, "visitor": p.application().Visitor, "definition": saasHash([]byte(p.Definition))})
}
