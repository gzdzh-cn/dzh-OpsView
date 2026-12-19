//go:build linux

package executor

import (
	"archive/tar"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"time"

	"opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
)

const siteEngineMaxBytes = 96 << 20

type siteEngineDescriptor struct {
	Version      string `json:"version"`
	Architecture string `json:"architecture"`
	Size         int64  `json:"bytes"`
	SHA256       string `json:"sha256"`
}

type siteEngineManifest struct {
	Directory     *saasruntime.SiteDirectory `json:"directory,omitempty"`
	Schema        int                        `json:"schema"`
	Site          string                     `json:"site_id"`
	Release       string                     `json:"release_id"`
	Engine        siteEngineDescriptor       `json:"engine"`
	Signature     []byte                     `json:"engine_signature"`
	ThemeDigest   string                     `json:"theme_sha256"`
	FaviconDigest string                     `json:"favicon_sha256"`
}

// The archive is verified against the release receipt and the executable
// against the node operator's key. The staging root must be fresh and private.
func unpackSiteEngine(ctx context.Context, source io.Reader, target *os.Root, key ed25519.PublicKey, scope saasintegration.SiteRuntimeArchive, site, release string) (siteEngineManifest, error) {
	var m siteEngineManifest
	rejected := errors.New("site engine archive failed verification")
	if !saasID.MatchString(site) || !saasID.MatchString(release) || len(key) != ed25519.PublicKeySize || !scope.Valid() {
		return m, rejected
	}
	budget := &io.LimitedReader{R: source, N: scope.ArchiveBytes + 1}
	sum := sha256.New()
	wire := io.TeeReader(budget, sum)
	reader := tar.NewReader(wire)
	head, err := reader.Next()
	if err != nil || head.Name != "site-package.json" || head.Typeflag != tar.TypeReg || head.Size < 1 || head.Size > 4096 {
		return m, rejected
	}
	raw, err := io.ReadAll(reader)
	if err != nil || json.Unmarshal(raw, &m) != nil || m.Schema != 1 || !reflect.DeepEqual(m.Directory, scope.Directory) || m.Site != site || m.Release != release ||
		!saasDigest.MatchString(m.ThemeDigest) || !saasDigest.MatchString(m.FaviconDigest) || !saasDigest.MatchString(m.Engine.SHA256) ||
		m.Engine.Architecture != runtime.GOARCH || m.Engine.Size < 1 || m.Engine.Size > siteEngineMaxBytes {
		return m, rejected
	}
	entry, err := json.Marshal(m.Engine)
	if err != nil || !ed25519.Verify(key, append([]byte("saas-webanm-cms.site-engine.v1\n"), entry...), m.Signature) {
		return m, rejected
	}
	seen := make(map[string]bool)
	for {
		if err := ctx.Err(); err != nil {
			return m, err
		}
		head, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || head.Typeflag != tar.TypeReg || head.Size < 0 || seen[head.Name] || len(seen) >= 10005 {
			return m, rejected
		}
		mode := fs.FileMode(0640)
		switch head.Name {
		case "cms-site":
			if head.Size != m.Engine.Size {
				return m, rejected
			}
			mode = 0750
		case "public/favicon.ico", "template/favicon.ico":
			if head.Size < 22 || head.Size > 1<<20 {
				return m, rejected
			}
		default:
			if !strings.HasPrefix(head.Name, "theme/") || !fs.ValidPath(head.Name) ||
				strings.ContainsAny(head.Name, "\\:\x00\r\n") || len(head.Name) > 1024 || strings.Count(head.Name, "/") > 33 {
				return m, rejected
			}
		}
		if err := target.MkdirAll(path.Dir(head.Name), 0750); err != nil {
			return m, err
		}
		if err := saasWriteNew(target, head.Name, mode, func(w io.Writer) error {
			_, err := io.CopyN(w, reader, head.Size)
			return err
		}); err != nil {
			return m, err
		}
		seen[head.Name] = true
	}
	extra, err := io.Copy(io.Discard, wire)
	if err != nil || extra != 0 || budget.N != 1 || hex.EncodeToString(sum.Sum(nil)) != scope.ArchiveSHA256 ||
		!seen["cms-site"] || !seen["public/favicon.ico"] {
		return m, rejected
	}
	theme, err := target.Lstat("theme/" + scope.Theme)
	if err != nil || !theme.IsDir() {
		return m, rejected
	}
	icon, err := saasRead(target, "public/favicon.ico", 1<<20)
	if err != nil || len(icon) < 22 || string(icon[:4]) != "\x00\x00\x01\x00" || saasHash(icon) != m.FaviconDigest {
		return m, rejected
	}
	if seen["template/favicon.ico"] != (scope.Directory != nil) {
		return m, rejected
	}
	if scope.Directory != nil {
		templateIcon, err := saasRead(target, "template/favicon.ico", 1<<20)
		if err != nil || saasHash(templateIcon) != m.FaviconDigest {
			return m, rejected
		}
	}
	return m, verifySiteEngineExecutable(target, m.Engine)
}

func verifySiteEngineExecutable(root *os.Root, expected siteEngineDescriptor) error {
	file, err := root.Open("cms-site")
	if err != nil {
		return err
	}
	defer file.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(file, siteEngineMaxBytes+1))
	if err != nil || n != expected.Size || hex.EncodeToString(h.Sum(nil)) != expected.SHA256 {
		return errors.New("site engine executable digest rejected")
	}
	binary, err := elf.NewFile(file)
	machine := elf.EM_X86_64
	if runtime.GOARCH == "arm64" {
		machine = elf.EM_AARCH64
	}
	if err != nil || binary.Machine != machine || binary.Class != elf.ELFCLASS64 || binary.Type != elf.ET_EXEC || binary.Data != elf.ELFDATA2LSB {
		return errors.New("site engine executable architecture rejected")
	}
	defer binary.Close()
	entry := false
	for _, segment := range binary.Progs {
		if segment.Type == elf.PT_INTERP || segment.Type == elf.PT_DYNAMIC {
			return errors.New("site engine requires a shared runtime")
		}
		entry = entry || segment.Type == elf.PT_LOAD && segment.Flags&elf.PF_X != 0 &&
			binary.Entry >= segment.Vaddr && binary.Entry-segment.Vaddr < segment.Filesz
	}
	if !entry {
		return errors.New("site engine executable entry point rejected")
	}
	return nil
}

const siteEngineInstalledProof = "site-engine.json"

func (s saasService) installSiteEngine(ctx context.Context, workspace, candidate *os.Root, staged, pending, site, release string, scope saasintegration.SiteRuntimeArchive) error {
	key, err := saasruntime.ReadSiteEngineKey()
	if err != nil {
		return err
	}
	source, err := candidate.OpenRoot(staged)
	if err != nil {
		return err
	}
	defer source.Close()
	if err := saasWriteNew(workspace, pending+"/"+siteEngineArchiveName, 0600, func(w io.Writer) error {
		return copyStoredSiteEngine(ctx, source, w, scope)
	}); err != nil {
		return err
	}
	archive, err := workspace.Open(pending + "/" + siteEngineArchiveName)
	if err != nil {
		return err
	}
	defer archive.Close()
	packagePath := pending + "/site-engine"
	if err := saasManagedMkdir(workspace, packagePath, 0, 0, 0700); err != nil {
		return err
	}
	target, err := workspace.OpenRoot(packagePath)
	if err != nil {
		return err
	}
	defer target.Close()
	pkg, err := unpackSiteEngine(ctx, archive, target, key, scope, site, release)
	if err != nil {
		return err
	}
	engineDir := filepath.Join(target.Name(), "engine")
	probe, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	command := exec.CommandContext(probe, filepath.Join(target.Name(), "cms-site"), "install-engine", engineDir)
	command.Dir = target.Name()
	command.Env = []string{"TZ=UTC", "LANG=C.UTF-8", "PHP_INI_SCAN_DIR=/nonexistent"}
	if err := command.Run(); err != nil {
		return errors.New("signed site engine could not install its PHP library")
	}
	if err := fs.WalkDir(target.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		mode := fs.FileMode(0640)
		if entry.IsDir() || name == "cms-site" {
			mode = 0750
		} else if !entry.Type().IsRegular() {
			return errors.New("invalid installed site engine path")
		}
		return errors.Join(target.Chown(name, 0, s.GID), target.Chmod(name, mode))
	}); err != nil {
		return err
	}
	stamp := struct {
		Archive string `json:"archive_sha256"`
		Favicon string `json:"favicon_sha256"`
	}{scope.ArchiveSHA256, pkg.FaviconDigest}
	body, err := json.Marshal(stamp)
	if err != nil {
		return err
	}
	return saasRegisterManagedFile(workspace, pending+"/"+siteEngineInstalledProof, body, s.GID)
}

func verifyInstalledSiteEngineTree(workspace *os.Root, name string, gid int) error {
	tree, err := workspace.OpenRoot(name)
	if err != nil {
		return err
	}
	defer tree.Close()
	return fs.WalkDir(tree.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		mode := fs.FileMode(0640)
		if entry.IsDir() {
			mode = os.ModeDir | 0750
		} else if name == "cms-site" {
			mode = 0750
		}
		raw := info.Sys().(*syscall.Stat_t)
		if info.Mode() != mode || raw.Uid != 0 || raw.Gid != uint32(gid) || !entry.IsDir() && raw.Nlink != 1 {
			return errSaaSConflict
		}
		return nil
	})
}
