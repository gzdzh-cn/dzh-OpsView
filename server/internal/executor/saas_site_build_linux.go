//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
)

const siteBuildSnapshotLimit = 96 << 20
const siteBuildUID = 65534

var activeSiteBuild = make(chan struct{}, 1)

type siteBuildSetup struct {
	Archive        saasruntime.SiteEngineArchive `json:"archive"`
	SnapshotBytes  int64                         `json:"snapshot_bytes"`
	SnapshotSHA256 string                        `json:"snapshot_sha256"`
}

func (e *Engine) handleSaaSSiteBuild(w http.ResponseWriter, r *http.Request) {
	site, task, domain := r.Header.Get("SaaS-Site-ID"), r.Header.Get("SaaS-Task-ID"), r.Header.Get("SaaS-Site-Domain")
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != saasintegration.SiteBuildMedia ||
		!saasID.MatchString(site) || !saasID.MatchString(task) || !saasruntime.ValidSiteBuildHost(domain) {
		http.Error(w, "invalid site build", http.StatusBadRequest)
		return
	}
	select {
	case activeSiteBuild <- struct{}{}:
		defer func() { <-activeSiteBuild }()
	default:
		http.Error(w, "node build busy", http.StatusServiceUnavailable)
		return
	}
	control := http.NewResponseController(w)
	if err := control.EnableFullDuplex(); err != nil {
		http.Error(w, "site build unavailable", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Minute)
	defer cancel()
	stopReading := func() { _ = control.SetReadDeadline(time.Now()) }
	defer stopReading()
	w.Header().Set("Content-Type", saasintegration.SiteBuildMedia)
	w.WriteHeader(http.StatusOK)
	if control.Flush() != nil {
		return
	}
	if err := runSiteBuild(ctx, site, task, domain, r.Body, siteBuildOutput{w, control}, stopReading); err != nil {
		// Filesystem and subprocess errors stay on the node.
		log.Printf("SaaS static build %s for %s failed: %v", task, site, err)
	}
}

type siteBuildOutput struct {
	io.Writer
	control *http.ResponseController
}

func (w siteBuildOutput) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	if err == nil {
		err = w.control.Flush()
	}
	return n, err
}

func runSiteBuild(ctx context.Context, site, task, domain string, input io.Reader, out io.Writer, stopReading func()) error {
	var size [4]byte
	if _, err := io.ReadFull(input, size[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n < 1 || n > 4096 {
		return errors.New("invalid site build setup")
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(input, raw); err != nil {
		return err
	}
	var setup siteBuildSetup
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&setup) != nil || decoder.Decode(new(any)) != io.EOF || !setup.Archive.Valid() || setup.Archive.PageMode != "static" ||
		setup.SnapshotBytes < 4096 || setup.SnapshotBytes > siteBuildSnapshotLimit || !saasDigest.MatchString(setup.SnapshotSHA256) {
		return errors.New("invalid site build inputs")
	}
	key, err := saasruntime.ReadSiteEngineKey()
	if err != nil {
		return err
	}
	parent, err := os.MkdirTemp("/var/tmp", "ov-site-build-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(parent)
	directory := filepath.Join(parent, "root")
	if err := os.Mkdir(directory, 0700); err != nil {
		return err
	}
	// The staging parent stays private. Inside the chroot, the renderer must
	// be able to traverse its root even with the executor's restrictive umask.
	if err := os.Chmod(directory, 0755); err != nil {
		return err
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer root.Close()
	pkg, err := unpackSiteEngine(ctx, io.LimitReader(input, setup.Archive.ArchiveBytes), root, key, setup.Archive, site, task)
	if err != nil {
		return err
	}
	if setup.Archive.Compiler != "embed-"+pkg.Engine.SHA256 {
		return errors.New("site build engine identity mismatch")
	}
	if err := root.Mkdir("work", 0755); err != nil {
		return err
	}
	if err := root.Rename("theme", "work/theme"); err != nil {
		return err
	}
	if err := fs.WalkDir(root.FS(), "work/theme", func(name string, item fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if item.IsDir() {
			return root.Chmod(name, 0755)
		}
		return root.Chmod(name, 0644)
	}); err != nil {
		return err
	}
	if err := root.Chmod("cms-site", 0755); err != nil {
		return err
	}
	hash := sha256.New()
	if err := saasWriteNew(root, "work/content.sqlite", 0400, func(w io.Writer) error {
		_, err := io.CopyN(io.MultiWriter(w, hash), input, setup.SnapshotBytes)
		return err
	}); err != nil {
		return err
	}
	if hex.EncodeToString(hash.Sum(nil)) != setup.SnapshotSHA256 {
		return errors.New("site build snapshot digest mismatch")
	}
	if err := root.Chown("work/content.sqlite", siteBuildUID, siteBuildUID); err != nil {
		return err
	}
	if err := root.Chown("work", siteBuildUID, siteBuildUID); err != nil {
		return err
	}
	probeCtx, stop := context.WithTimeout(ctx, 20*time.Second)
	probe := exec.CommandContext(probeCtx, filepath.Join(directory, "cms-site"), "install-engine", filepath.Join(directory, "engine"))
	probe.Env = []string{"LANG=C.UTF-8", "TZ=UTC", "PHP_INI_SCAN_DIR=/nonexistent"}
	err = probe.Run()
	stop()
	if err != nil {
		return err
	}
	if err := fs.WalkDir(root.FS(), "engine", func(name string, item fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if item.IsDir() {
			return root.Chmod(name, 0755)
		}
		return root.Chmod(name, 0644)
	}); err != nil {
		return err
	}
	if err := root.Mkdir("tmp", 0700); err != nil {
		return err
	}
	if err := root.Chown("tmp", siteBuildUID, siteBuildUID); err != nil {
		return err
	}
	return dispatchSiteBuild(ctx, directory, site, task, domain, setup, input, out, stopReading)
}

func dispatchSiteBuild(ctx context.Context, dir, site, task, domain string, setup siteBuildSetup, input io.Reader, out io.Writer, stopReading func()) error {
	unit := "opsview-saas-build-" + filepath.Base(filepath.Dir(dir))
	command := exec.CommandContext(ctx, "systemd-run", "--quiet", "--pipe", "--wait", "--collect", "--unit="+unit,
		"--uid=65534", "--gid=65534", "--property=RootDirectory="+dir, "--working-directory=/work",
		"--property=PrivateNetwork=yes", "--property=PrivateDevices=yes", "--property=NoNewPrivileges=yes",
		"--property=CapabilityBoundingSet=", "--property=ProtectSystem=strict", "--property=ReadWritePaths=/work /tmp",
		"--property=ReadOnlyPaths=/work/theme /work/content.sqlite",
		"--property=RestrictAddressFamilies=AF_UNIX", "--property=RestrictNamespaces=yes", "--property=TasksMax=16",
		"--property=MemoryMax=256M", "--property=CPUQuota=100%", "--property=RuntimeMaxSec=1200",
		"--setenv=SAAS_BUILD_SITE="+site, "--setenv=SAAS_BUILD_TASK="+task, "--setenv=SAAS_BUILD_ORIGIN=https://"+domain,
		"--setenv=SAAS_BUILD_TENANT="+setup.Archive.Tenant, "--setenv=SAAS_BUILD_COMPILER="+setup.Archive.Compiler,
		"/cms-site", "dispatch-portable", "/engine")
	reader, writer, err := os.Pipe()
	if err != nil {
		return err
	}
	defer reader.Close()
	defer writer.Close()
	command.Stdin = reader
	command.Stdout = out
	// Keep PHP logs and any sensitive paths out of the HTTP stream.
	command.Stderr = io.Discard
	command.WaitDelay = time.Second
	if err := command.Start(); err != nil {
		return err
	}
	_ = reader.Close()
	copied := make(chan struct{})
	go func() {
		defer close(copied)
		_, _ = io.Copy(writer, input)
		_ = writer.Close()
	}()
	err = command.Wait()
	// A failed renderer can exit while the client is waiting for its next
	// response. Unblock both sides of the stdin copy before joining it.
	stopReading()
	_ = writer.Close()
	<-copied
	if err != nil {
		stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = exec.CommandContext(stop, "systemctl", "stop", unit).Run()
	}
	return err
}
