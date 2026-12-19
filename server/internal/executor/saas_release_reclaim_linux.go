//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
)

type saasReclaimIdentity struct{ Device, Inode uint64 }

type saasReclaimRequest struct {
	Owner                        saasCandidateOwner
	Request, Instance, ConfigSHA string
	Retired, Active              saasActivated
	ResourceVersion              int
}

type saasReclaimJournal struct {
	Spec                        saasReclaimRequest
	Version, Registration, Unit saasReclaimIdentity
	Socket, SocketLock          saasReclaimIdentity
	Phase                       string
}

const saasReclaimAtQuarantine = "retired release isolated; reconciling physical cleanup"

func saasReclaimFile(root *os.Root, name string) (saasReclaimIdentity, error) {
	st, err := root.Lstat(name)
	if err != nil {
		return saasReclaimIdentity{}, err
	}
	raw, ok := st.Sys().(*syscall.Stat_t)
	if !ok || raw.Ino == 0 {
		return saasReclaimIdentity{}, errSaaSConflict
	}
	return saasReclaimIdentity{Device: uint64(raw.Dev), Inode: raw.Ino}, nil
}

func (e *Engine) saasReclaimService(resource, manifest string) (saasService, error) {
	e.siteUsersMu.Lock()
	defer e.siteUsersMu.Unlock()
	registry, err := e.readSiteAccounts()
	if err != nil {
		return saasService{}, err
	}
	account := registry.Accounts["ovs_"+resource[:12]]
	if account == nil || account.Site != resource || account.Phase != "active" {
		return saasService{}, errSaaSConflict
	}
	u, err := user.Lookup(account.Name)
	if err != nil || !siteAccountIdentity(u, account) {
		return saasService{}, errSaaSConflict
	}
	site, err := e.load(resource)
	if err != nil || site.Kind != "site" {
		return saasService{}, errSaaSConflict
	}
	return saasServiceFor(e.Root, resource, manifest, u, site.Config.Bool("saasMySQLMessages"))
}

func saasReclaimTree(ctx context.Context, root *os.Root, service saasService, layout saasLayout) error {
	dir := "versions/" + service.Manifest
	if err := saasCheckManagedDir(root, dir, 0, service.GID, 0751); err != nil {
		return err
	}
	expected := map[string]os.FileMode{"routes.json": 0640, "runtime.json": 0640}
	if layout.SiteRuntime != nil {
		expected[siteEngineArchiveName] = 0600
		expected[siteEngineInstalledProof] = 0640
		expected["site-engine"] = os.ModeDir | 0750
	}

	for _, f := range layout.Files {
		if !f.CDN {
			expected[f.SHA256] = 0444
		}
	}
	d, err := root.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	files, err := d.ReadDir(len(expected) + 1)
	if err != nil && !errors.Is(err, io.EOF) || len(files) != len(expected) {
		return errSaaSConflict
	}
	for _, entry := range files {
		info, err := entry.Info()
		mode := expected[entry.Name()]
		if err != nil || mode == 0 || info.Mode() != mode {
			return errSaaSConflict
		}
		if entry.IsDir() {
			if err := verifyInstalledSiteEngineTree(root, dir+"/site-engine", service.GID); err != nil {
				return err
			}
			continue
		}
		raw := info.Sys().(*syscall.Stat_t)
		gid := uint32(0)
		if mode == 0640 {
			gid = uint32(service.GID)
		}
		if raw.Uid != 0 || raw.Gid != gid || raw.Nlink != 1 {
			return errSaaSConflict
		}
	}
	return saasCheckVersion(ctx, root, service.Manifest, layout)
}

func saasReclaimUnit(root *os.Root, service saasService) error {
	expected, err := service.registeredConfig()
	if err != nil || !saasProtectedFile(filepath.Join(root.Name(), service.unit()), false) {
		return errSaaSConflict
	}
	raw, err := saasRead(root, service.unit(), 16<<10)
	if err != nil || !bytes.Equal(raw, expected) {
		return errSaaSConflict
	}
	return nil
}

func saasReclaimMove(root *os.Root, source, staged string, proof saasReclaimIdentity) error {
	s, err := saasReclaimFile(root, source)
	dest, pending := saasReclaimFile(root, staged)
	if errors.Is(err, os.ErrNotExist) && pending == nil && dest == proof {
		return nil
	}
	if err != nil || s != proof || !errors.Is(pending, os.ErrNotExist) {
		return errSaaSConflict
	}
	if err := root.Rename(source, staged); err != nil {
		return err
	}
	return errors.Join(saasSyncDir(root, filepath.Dir(source)), saasSyncDir(root, filepath.Dir(staged)))
}

func saasReclaimGone(root *os.Root, name string) bool {
	_, err := root.Lstat(name)
	return errors.Is(err, os.ErrNotExist)
}

func saasReclaimRemoveStaged(root *os.Root, name string, proof saasReclaimIdentity, recursive bool) error {
	info, err := saasReclaimFile(root, name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || info != proof {
		return errSaaSConflict
	}
	if recursive {
		err = root.RemoveAll(name)
	} else {
		err = root.Remove(name)
	}
	if err != nil {
		return err
	}
	return saasSyncDir(root, filepath.Dir(name))
}

func saasReclaimSocketLock(root *os.Root, name string, service saasService, proof saasReclaimIdentity) error {
	f, err := root.OpenFile(name, os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	var stat unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &stat); err != nil || stat.Mode != unix.S_IFREG|0600 || stat.Uid != uint32(service.UID) ||
		stat.Gid != uint32(service.NginxGID) || stat.Nlink != 1 || stat.Size != 0 ||
		proof != (saasReclaimIdentity{Device: uint64(stat.Dev), Inode: stat.Ino}) {
		return errSaaSConflict
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return errSaaSConflict
	}
	return saasReclaimRemoveStaged(root, name, proof, false)
}

// The panel supplies persisted, owner-scoped release receipts. This executor
// independently checks the exact installed tree, systemd unit, live ingress
// and worker lifetime. It never touches the site's shared visitor state,
// release history, certificates, backups or other sites' resources.
func (e *Engine) saasReclaimRelease(ctx context.Context, op model.Operation, log func(string)) (model.Config, error) {
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	ref, p := op.Resource, op.Params
	key := api.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	req := saasReclaimRequest{Owner: saasCandidateOwner{Node: key.Node, Principal: key.Principal, Site: key.Site, Resource: ref.ID},
		Request: key.Request, Instance: ref.Config.String("instanceId"), ConfigSHA: ref.Config.String("configHash"), ResourceVersion: ref.Revision,
		Retired: saasActivated{Revision: p.String("saasRetiredRevision"), Manifest: p.String("saasRetiredManifest")},
		Active:  saasActivated{Revision: ref.Config.String("saasManagedRevision"), Manifest: p.String("saasActiveManifest")}}
	if !key.Valid() || ref.Kind != "site" || !saasID.MatchString(ref.ID) || !saasID.MatchString(req.Instance) || !saasDigest.MatchString(req.ConfigSHA) ||
		ref.Revision < 1 || !saasID.MatchString(req.Active.Revision) || !saasID.MatchString(req.Retired.Revision) ||
		!saasDigest.MatchString(req.Active.Manifest) || !saasDigest.MatchString(req.Retired.Manifest) ||
		req.Active.Revision == req.Retired.Revision || req.Active.Manifest == req.Retired.Manifest ||
		req.Request == req.Active.Revision || req.Request == req.Retired.Revision {
		return nil, errSaaSConflict
	}
	approved, err := saasOperationAddresses(p)
	if err != nil {
		return nil, err
	}
	base, err := safePath(e.Root, filepath.Join("saas-managed", ref.ID))
	if err != nil {
		return nil, err
	}
	workspace, err := os.OpenRoot(base)
	if err != nil {
		return nil, err
	}
	defer workspace.Close()
	var owner saasCandidateOwner
	var active saasManagedActive
	if err := saasLoad(workspace, "owner.json", &owner); err != nil || owner != req.Owner {
		return nil, errSaaSConflict
	}
	if err := saasLoad(workspace, "active.json", &active); err != nil || active.Owner != owner ||
		active.Version != req.Active || active.ConfigHash != req.ConfigSHA || !saasReclaimGone(workspace, "pending-ingress.json") {
		return nil, errSaaSConflict
	}
	if _, err := e.saasVerifyManagedLive(ctx, ref, active, approved); err != nil {
		return nil, err
	}
	service, err := e.saasReclaimService(ref.ID, req.Retired.Manifest)
	if err != nil {
		return nil, err
	}
	info, err := e.load(req.Instance)
	if err != nil || info.ID != req.Instance || info.Kind != "instance" || info.Config.String("mode") != "native" ||
		!model.IsWebServer(info.Config.String("software")) {
		return nil, errSaaSConflict
	}
	refs := []string{service.Manifest, service.SockDir}
	if err := e.saasWebReclaimSafe(ctx, info, refs); err != nil {
		return nil, err
	}
	noFollow := []string{"reclaims", "versions", "registrations"}
	for _, dir := range noFollow {
		if _, err := safePath(base, dir); err != nil {
			return nil, err
		}
	}
	receipt := "reclaims/" + key.Request + ".json"
	stage := "reclaims/" + key.Request + ".hold"
	version := "versions/" + service.Manifest
	reg := "registrations/" + service.Manifest + ".json"
	systemd, err := os.OpenRoot("/etc/systemd/system")
	if err != nil {
		return nil, err
	}
	defer systemd.Close()
	socketPath, err := safePath(e.Root, "sr")
	if err != nil || socketPath != filepath.Dir(service.SockDir) {
		return nil, errSaaSConflict
	}
	sockets, err := os.OpenRoot(socketPath)
	if err != nil {
		return nil, err
	}
	defer sockets.Close()
	sock := filepath.Base(service.SockDir)
	finished := func() bool {
		return saasReclaimGone(workspace, stage) && saasReclaimGone(workspace, version) && saasReclaimGone(workspace, reg) &&
			saasReclaimGone(systemd, service.unit()) && saasReclaimGone(sockets, sock)
	}
	result := model.Config{"state": "reclaimed", "request_id": key.Request, "manifest_sha256": service.Manifest}
	var record saasReclaimJournal
	if err := saasLoad(workspace, receipt, &record); err == nil {
		if op.Name == "site.saas-release-reclaim-check" || record.Spec != req {
			return nil, errSaaSConflict
		}
		if record.Phase == "complete" {
			if !finished() {
				return nil, errSaaSConflict
			}
			return result, nil
		}
		if record.Phase != "approved" && record.Phase != "purging" {
			return nil, errSaaSConflict
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	} else {
		src, layout, err := saasManagedRollbackSource(base, req.Retired.Revision, service.Manifest, ref.ID, req.Instance)
		if err != nil {
			return nil, err
		}
		defer src.Close()
		if err := saasReclaimTree(ctx, src, service, layout); err != nil {
			return nil, err
		}
		var registration saasruntime.LocalRegistration
		if err := saasLoad(workspace, reg, &registration); err != nil || !saasManagedFile(workspace, reg, service.GID) ||
			registration.Schema != 1 || registration.Site != key.Site || registration.Manifest != service.Manifest || registration.Release != layout.Release ||
			registration.Definition != layout.Runtime.SHA256 {
			return nil, errSaaSConflict
		}
		routes, err := saasRead(workspace, version+"/routes.json", 8<<20)
		if err != nil || registration.Routes != saasHash(routes) {
			return nil, errSaaSConflict
		}
		if err := saasReclaimUnit(systemd, service); err != nil {
			return nil, err
		}
		if _, err := saasUnitProperties(ctx, service); err != nil {
			return nil, err
		}
		if err := saasCheckManagedDir(sockets, sock, service.UID, service.NginxGID, os.ModeSetgid|0710); err != nil {
			return nil, err
		}
		var errs []error
		record.Spec, record.Phase = req, "approved"
		record.Version, err = saasReclaimFile(workspace, version)
		errs = append(errs, err)
		record.Registration, err = saasReclaimFile(workspace, reg)
		errs = append(errs, err)
		record.Unit, err = saasReclaimFile(systemd, service.unit())
		errs = append(errs, err)
		record.Socket, err = saasReclaimFile(sockets, sock)
		errs = append(errs, err)
		record.SocketLock, err = saasReclaimFile(sockets, filepath.Join(sock, "instance.lock"))
		errs = append(errs, err)
		if err := errors.Join(errs...); err != nil {
			return nil, err
		}
		if !saasReclaimGone(workspace, stage) {
			return nil, errSaaSConflict
		}
		if op.Name == "site.saas-release-reclaim-check" {
			if _, err := saasNginxProcesses(ctx, filepath.Join(e.Root, "instances", info.ID)); err != nil {
				return nil, err
			}
			result["state"] = "ready"
			return result, nil
		}
		if err := saasManagedMkdir(workspace, "reclaims", 0, 0, 0700); err != nil {
			return nil, err
		}
		if err := saasJSON(workspace, receipt, record); err != nil {
			return nil, err
		}
	}
	if err := e.saasDrainReclaimWeb(ctx, info, refs); err != nil {
		return nil, err
	}
	if _, err := e.saasVerifyManagedLive(ctx, ref, active, approved); err != nil {
		return nil, err
	}
	if record.Phase == "approved" {
		unit, err := saasReclaimFile(systemd, service.unit())
		if err != nil || unit != record.Unit || saasReclaimUnit(systemd, service) != nil {
			return nil, errSaaSConflict
		}
		if _, err := saasUnitProperties(ctx, service); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := saasSuspendOwnedServices(ctx, []saasService{service}); err != nil {
			return nil, err
		}
		conn, err := (&net.Dialer{}).DialContext(ctx, "unix", service.socket())
		if err == nil {
			conn.Close()
			return nil, errSaaSConflict
		}
		if !errors.Is(err, syscall.ECONNREFUSED) && !errors.Is(err, os.ErrNotExist) {
			return nil, errSaaSConflict
		}
		if err := saasManagedMkdir(workspace, stage, 0, 0, 0700); err != nil {
			return nil, err
		}
		if err := saasReclaimMove(workspace, version, stage+"/version", record.Version); err != nil {
			return nil, err
		}
		if err := saasReclaimMove(workspace, reg, stage+"/registration", record.Registration); err != nil {
			return nil, err
		}
		record.Phase = "purging"
		if err := saasJSON(workspace, receipt, record); err != nil {
			return nil, err
		}
		log(saasReclaimAtQuarantine)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !saasReclaimGone(workspace, version) || !saasReclaimGone(workspace, reg) {
		return nil, errSaaSConflict
	}
	if !saasReclaimGone(systemd, service.unit()) {
		if err := saasReclaimUnit(systemd, service); err != nil {
			return nil, err
		}
		if err := saasVerifySuspendedServices(ctx, []saasService{service}); err != nil {
			return nil, err
		}
		if err := saasReclaimRemoveStaged(systemd, service.unit(), record.Unit, false); err != nil {
			return nil, err
		}
	}
	if _, err := output(ctx, "systemctl", "daemon-reload"); err != nil {
		return nil, err
	}
	if !saasReclaimGone(sockets, sock) {
		got, err := saasReclaimFile(sockets, sock)
		if err != nil || got != record.Socket || saasCheckManagedDir(sockets, sock, service.UID, service.NginxGID, os.ModeSetgid|0710) != nil {
			return nil, errSaaSConflict
		}
		guard := filepath.Join(sock, "instance.lock")
		if !saasReclaimGone(sockets, guard) {
			if err := saasReclaimSocketLock(sockets, guard, service, record.SocketLock); err != nil {
				return nil, err
			}
		}
		path := filepath.Join(sock, "site.sock")
		if st, err := sockets.Lstat(path); err == nil {
			uid, _, _ := fileOwner(st)
			if st.Mode()&os.ModeSocket == 0 || uid != service.UID {
				return nil, errSaaSConflict
			}
			if err := sockets.Remove(path); err != nil {
				return nil, err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		// Never recurse into the runtime user's writable socket directory.
		if err := saasReclaimRemoveStaged(sockets, sock, record.Socket, false); err != nil {
			return nil, err
		}
	}
	if !saasReclaimGone(workspace, stage) {
		if err := saasCheckManagedDir(workspace, stage, 0, 0, 0700); err != nil {
			return nil, err
		}
		if err := saasReclaimRemoveStaged(workspace, stage+"/registration", record.Registration, false); err != nil {
			return nil, err
		}
		if err := saasReclaimRemoveStaged(workspace, stage+"/version", record.Version, true); err != nil {
			return nil, err
		}
		if err := workspace.Remove(stage); err != nil {
			return nil, err
		}
		if err := saasSyncDir(workspace, "reclaims"); err != nil {
			return nil, err
		}
	}
	if !finished() {
		return nil, errSaaSConflict
	}
	if _, err := e.saasVerifyManagedLive(ctx, ref, active, approved); err != nil {
		return nil, err
	}
	record.Phase = "complete"
	if err := saasJSON(workspace, receipt, record); err != nil {
		return nil, err
	}
	return result, nil
}
