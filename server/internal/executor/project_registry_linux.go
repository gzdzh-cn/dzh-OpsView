package executor

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"

	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasruntime"
)

// The panel indexes sites. The privileged executor uses its encrypted resource
// store for ownership checks, including interrupted installs and removals.
func (e *Engine) readProject(id string) (projectRecord, error) {
	var p projectRecord
	res, err := e.load(id)
	if err != nil {
		return p, err
	}
	if res.Kind != "project" || res.ID != id || json.Unmarshal([]byte(res.Config.String("registration")), &p) != nil || !saasruntime.ValidSiteProjectRoot(p.Root) || !saasID.MatchString(p.Site) || p.Domain != res.Name {
		return p, errSaaSConflict
	}
	if p.Definition != "" && p.application().validate() != nil {
		return p, errSaaSConflict
	}
	return p, nil
}
func (e *Engine) saveProject(id string, p projectRecord) error {
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return e.save(model.Resource{Kind: "project", ID: id, Name: p.Domain, Status: "ready", Config: model.Config{"registration": string(raw)}})
}

var errProjectCertificateMissing = errors.New("no deployed certificate covers the requested domain")

func (e *Engine) projectCertificate(host string) (libraryCertificate, error) {
	var best libraryCertificate
	ids, err := e.certificateIDs("library")
	if err != nil {
		return best, err
	}
	for _, id := range ids {
		var row libraryCertificate
		if err = e.readCertificateRecord("library", id, &row); err != nil {
			return best, err
		}
		if row.Owner != "" || !row.Expires.After(time.Now()) || !row.Expires.After(best.Expires) || row.NotBefore.After(time.Now()) {
			continue
		}
		leaf, err := parseLibraryCertificate(row.Certificate, row.PrivateKey)
		if err == nil && libraryCertificateCovers(leaf, host) {
			best = row
		}
	}
	if best.ID == "" {
		return best, errProjectCertificateMissing
	}
	return best, nil
}
func (e *Engine) projectTLS(p projectRecord) (string, *x509.CertPool, error) {
	row, err := e.projectCertificate(p.Domain)
	if err != nil {
		return "", nil, err
	}
	base := filepath.Join(e.Root, "sites", "project-"+filepath.Base(p.Root))
	for _, name := range []string{base, base + "/logs", base + "/cert", base + "/cert/" + row.ID} {
		if err = os.Mkdir(name, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return "", nil, err
		}
		if real, e := filepath.EvalSymlinks(name); e != nil || real != name {
			return "", nil, errSaaSConflict
		}
	}
	dir := base + "/cert/" + row.ID
	if err = projectFile(dir+"/fullchain.pem", row.Certificate, 0600); err != nil {
		return "", nil, err
	}
	if err = projectFile(dir+"/key.pem", row.PrivateKey, 0600); err != nil {
		return "", nil, err
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		return "", nil, err
	}
	if strings.HasSuffix(p.Domain, ".localhost") {
		block, _ := pem.Decode(row.Certificate)
		if block == nil {
			return "", nil, errSaaSConflict
		}
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return "", nil, err
		}
		roots.AddCert(leaf)
	}
	return dir, roots, nil
}

func (e *Engine) MigrateProject(ctx context.Context, code, instance string, apply bool) error {
	if !projectCode.MatchString(code) {
		return errSaaSConflict
	}
	file := "/etc/opsview/projects/" + code + ".json"
	raw, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	var p projectRecord
	if !saasProtectedFile(file, false) || json.Unmarshal(raw, &p) != nil || !saasruntime.ValidSiteProjectRoot(p.Root) || filepath.Base(p.Root) != code || !saasID.MatchString(p.Site) || !projectHost.MatchString(p.Domain) {
		return errSaaSConflict
	}
	web, err := e.projectWeb(ctx, instance)
	if err != nil {
		return err
	}
	if err = web.projectOwned(p, code); err != nil {
		return err
	}
	if p.Digest != "" && !validProjectBinary(p.Root+"/site-state/bin/current/cms-site", p.Digest) {
		return errSaaSConflict
	}
	if p.Principal == "" {
		owner, err := os.ReadFile(p.Root + "/.kiri-owner")
		if err != nil || strings.TrimSpace(string(owner)) != p.Site {
			return errSaaSConflict
		}
	}
	if p.Principal == "" {
		var candidate projectRecord
		if err := json.NewDecoder(io.LimitReader(os.Stdin, 8192)).Decode(&candidate); err != nil {
			return err
		}
		raw, err := os.ReadFile(p.Root + "/site-state/data/replica.json")
		var meta projectInstall
		if err != nil || json.Unmarshal(raw, &meta) != nil || meta.Code != code || meta.Site != p.Site || meta.Host != p.Domain || meta.Tenant != candidate.Tenant || meta.Theme != candidate.Theme || candidate.Site != p.Site || candidate.Domain != p.Domain || candidate.Root != p.Root || !saasID.MatchString(candidate.Node) || !saasID.MatchString(candidate.Principal) || !saasID.MatchString(candidate.Request) || !validProjectBinary(p.Root+"/site-state/bin/current/cms-site", candidate.Digest) {
			return errSaaSConflict
		}
		p = candidate
	}
	if prior, err := e.readProject("project-" + code); err == nil && prior != p || err != nil && !errors.Is(err, os.ErrNotExist) {
		return errSaaSConflict
	}
	if !apply {
		return nil
	}
	cert, err := os.ReadFile("/etc/opsview/saas.pem")
	if err != nil {
		return err
	}
	key, err := os.ReadFile("/etc/opsview/saas.key")
	if err != nil {
		return err
	}
	if _, err = e.archiveSiteCertificate(cert, key, "upload"); err != nil {
		return err
	}
	if err = e.saveProject("project-"+code, p); err != nil {
		return err
	}
	if err = writeProjectOwner(p); err != nil {
		return err
	}
	return web.apply(ctx, p)
}
func writeProjectOwner(p projectRecord) error {
	path := filepath.Join(p.Root, managedDirectoryOwner)
	if data, err := os.ReadFile(path); err == nil {
		var existing struct{ Site, Resource string }
		if !saasProtectedFile(path, false) || json.Unmarshal(data, &existing) != nil || existing.Site != p.Site || existing.Resource != filepath.Base(p.Root) {
			return errSaaSConflict
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	raw, _ := json.Marshal(map[string]string{"site": p.Site, "resource": filepath.Base(p.Root)})
	return projectFile(path, raw, 0600)
}
func readArtifact(r *http.Request, params map[string]string) ([]byte, error) {
	size, err := strconv.ParseInt(params["size"], 10, 64)
	if err != nil || size < 1 || size > siteEngineMaxBytes || params["arch"] != runtime.GOARCH || !saasDigest.MatchString(params["digest"]) {
		return nil, errSaaSConflict
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, size))
	if err != nil || int64(len(raw)) != size || saasHash(raw) != params["digest"] || !projectELF(raw) {
		return nil, errors.New("uploaded executable failed checksum or architecture validation")
	}
	return raw, nil
}
func (e *Engine) platformInfo(w http.ResponseWriter, node string) error {
	var memory syscall.Sysinfo_t
	var disk syscall.Statfs_t
	if err := syscall.Sysinfo(&memory); err != nil {
		return err
	}
	if err := syscall.Statfs(saasruntime.SiteWebRoot, &disk); err != nil {
		return err
	}
	return json.NewEncoder(w).Encode(model.Config{"node": node, "os": runtime.GOOS, "arch": runtime.GOARCH, "cpus": runtime.NumCPU(), "protocol": 1, "project_api": 2, "public_https_port": publicProjectPort(), "memory_bytes": memory.Totalram * uint64(memory.Unit), "disk_free_bytes": disk.Bavail * uint64(disk.Bsize)})
}
