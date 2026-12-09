package executor

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"opsview/internal/catalog"
	"opsview/internal/model"
	"opsview/internal/security"
)

//go:embed caddyrecipe/rooted_filesystem.go.txt
var caddyRootedFilesystem []byte

//go:embed caddyrecipe/site_limits.go.txt
var caddySiteLimits []byte

//go:embed caddyrecipe/fastcgi-ascii-split.patch
var caddyFastCGISplitPatch []byte

//go:embed caddyrecipe/http-normalization.patch
var caddyHTTPNormalizationPatch []byte

const caddyGoSource = "https://go.dev/dl/go1.27.4.linux-amd64.tar.gz"
const caddyGoSHA256 = "7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840"
const caddyPackageLockTimeout = "DPkg::Lock::Timeout=120"

func webServiceUser(r model.Resource) string {
	if r.Config.String("software") == "caddy" {
		return "ov_" + r.ID[:min(12, len(r.ID))]
	}
	return "www-data"
}

func (e *Engine) buildCaddy(ctx context.Context, r model.Resource, entry catalog.Entry, base string, log func(string)) error {
	env := []string{"DEBIAN_FRONTEND=noninteractive"}
	if err := run(ctx, log, "", env, nil, "apt-get", "update"); err != nil {
		return err
	}
	backport := entry.Version == "2.9.1" || entry.Version == "2.10.2"
	deps := []string{"-o", caddyPackageLockTimeout, "install", "-y", "--no-install-recommends", "ca-certificates", "acl"}
	if backport {
		deps = append(deps, "patch")
	}
	if err := run(ctx, log, "", env, nil, "apt-get", deps...); err != nil {
		return err
	}
	downloads := filepath.Join(e.Root, "downloads")
	toolchain, sourceArchive := filepath.Join(downloads, "caddy-go-1.27.4.tar.gz"), filepath.Join(downloads, entry.ID+".archive")
	if err := downloadCaddyBuildInput(ctx, caddyGoSource, caddyGoSHA256, toolchain, log); err != nil {
		return err
	}
	if err := downloadCaddyBuildInput(ctx, entry.Source, entry.SHA256, sourceArchive, log); err != nil {
		return err
	}
	work, err := os.MkdirTemp(base, ".caddy-build-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	goRoot, source := filepath.Join(work, "go"), filepath.Join(work, "source")
	if err := extractArchive(ctx, toolchain, caddyGoSource, goRoot, true); err != nil {
		return err
	}
	if err := extractArchive(ctx, sourceArchive, entry.Source, source, true); err != nil {
		return err
	}
	if err := pinCaddyCertificateTags(source); err != nil {
		return err
	}
	for name, module := range map[string][]byte{"opsview_rooted_fs.go": caddyRootedFilesystem, "opsview_site_limits.go": caddySiteLimits} {
		if err := security.WriteAtomic(filepath.Join(source, "cmd/caddy", name), module, 0644); err != nil {
			return err
		}
	}
	if backport {
		if err := backportCaddyRuntime(source, entry.Version); err != nil {
			return err
		}
		// Apply the upstream FastCGI suffix, host and path matching, and
		// informational proxy response fixes before building locked sources.
		for _, patch := range [][]byte{caddyFastCGISplitPatch, caddyHTTPNormalizationPatch} {
			if err := run(ctx, log, source, nil, bytes.NewReader(patch), "patch", "-p1", "--batch", "--fuzz=0", "--forward"); err != nil {
				return err
			}
		}
	}
	const builder = "ovbuild"
	if err = ensureUser(ctx, builder, "/nonexistent", log); err != nil {
		return err
	}
	buildCache := filepath.Join(work, "cache")
	if e.testCaddyBuildCache != "" {
		if err := run(ctx, log, "", nil, nil, "cp", "-a", "--", e.testCaddyBuildCache, buildCache); err != nil {
			return err
		}
	}
	if err = run(ctx, log, "", nil, nil, "chown", "-R", builder+":"+builder, work); err != nil {
		return err
	}
	binary := filepath.Join(work, "caddy")
	moduleProxy := "https://proxy.golang.org"
	if e.testCaddyModuleProxy != "" {
		moduleProxy = e.testCaddyModuleProxy
	}
	log("以低权限构建用户编译 Caddy " + entry.Version)
	if err = run(ctx, log, source, nil, nil, "runuser", "-u", builder, "--", "env", "-i",
		"PATH=/usr/bin:/bin", "HOME="+work, "GOMODCACHE="+work+"/mod", "GOCACHE="+buildCache,
		"GOTOOLCHAIN=local", "GOWORK=off", "GOENV=off", "CGO_ENABLED=0", "GOMAXPROCS=2",
		"GOPROXY="+moduleProxy, "GOSUMDB=sum.golang.org", goRoot+"/bin/go",
		"build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags=-s -w -X github.com/caddyserver/caddy/v2.CustomVersion=v"+entry.Version+"-opsview."+entry.RecipeRevision,
		"-o", binary, "./cmd/caddy"); err != nil {
		return err
	}
	bin := filepath.Join(base, "runtime", "bin")
	if err := os.Mkdir(bin, 0755); err != nil {
		return err
	}
	frozen, err := os.ReadFile(binary)
	if err != nil {
		return err
	}
	if err := security.WriteAtomic(filepath.Join(bin, "caddy"), frozen, 0755); err != nil {
		return err
	}
	license, err := os.ReadFile(filepath.Join(source, "LICENSE"))
	if err != nil {
		return err
	}
	if err := security.WriteAtomic(filepath.Join(base, "runtime", "LICENSE"), license, 0644); err != nil {
		return err
	}
	if r.Config.Bool("stageRuntime") {
		return prepareRuntimePermissions(filepath.Join(base, "runtime"))
	}
	return e.configureNative(ctx, r, base, log)
}

func downloadCaddyBuildInput(ctx context.Context, source, digest, path string, log func(string)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() && info.Size() <= 2<<30 {
		if actual, err := hashFile(path); err == nil && actual == digest {
			log("复用已校验的构建归档：" + filepath.Base(path))
			return ctx.Err()
		}
	}
	return download(ctx, source, digest, path, log)
}

// Caddy's numbered file tags survive in CertMagic's cache across reloads.
// When two sites share a leaf, rotating only one site must give its new
// certificate a tag that was never assigned to the shared previous chain.
func pinCaddyCertificateTags(source string) error {
	path := filepath.Join(source, "caddyconfig/httpcaddyfile/builtins.go")
	code, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	const imports = "import (\n"
	const generatedTag = `tag = fmt.Sprintf("cert%d", len(tlsCertTags))`
	if bytes.Count(code, []byte(imports)) != 1 || bytes.Count(code, []byte(generatedTag)) != 1 {
		return errors.New("Caddy 证书选择修复与固定源码不匹配")
	}
	code = bytes.Replace(code, []byte(imports), []byte("import (\n\t\"crypto/sha256\"\n\t\"os\"\n"), 1)
	code = bytes.Replace(code, []byte(generatedTag), []byte(`certificatePEM, err := os.ReadFile(certFilename)
			if err != nil {
				return nil, h.Errf("loading certificate for selection: %v", err)
			}
			tag = fmt.Sprintf("cert-%x", sha256.Sum256(certificatePEM))`), 1)
	return security.WriteAtomic(path, code, 0644)
}

func backportCaddyRuntime(source, version string) error {
	type patch struct{ file, before, after string }
	patches := []patch{
		// New Go releases expose RawMessage as an alias. Compare the type
		// itself so the fixed toolchain can load the locked Caddy modules.
		{"modules.go", `return typ.PkgPath() == "encoding/json" && typ.Name() == "RawMessage"`, "return typ == reflect.TypeFor[json.RawMessage]()"},
		// Use the path model of the router before deriving the FastCGI
		// script and PATH_INFO. The build targets Linux.
		{"modules/caddyhttp/reverseproxy/fastcgi/fastcgi.go", "fpath := r.URL.Path", "fpath := caddyhttp.CleanPath(r.URL.Path, true)"},
		{"modules/caddytls/connpolicy.go", "ders, err := convertPEMFilesToDER(fpath)\n\t\t\tif err != nil {\n\t\t\t\treturn nil", "ders, err := convertPEMFilesToDER(fpath)\n\t\t\tif err != nil {\n\t\t\t\treturn err"},
		{"modules/caddytls/capools.go", "caPool.AppendCertsFromPEM(pemContents)", "if !caPool.AppendCertsFromPEM(pemContents) {\n\t\t\treturn fmt.Errorf(\"no valid CA certificate in %s\", pemFile)\n\t\t}"},
	}
	if version == "2.9.1" {
		patches = append(patches, patch{"modules/caddytls/connpolicy.go",
			"clientauth.ca = InlineCAPool{\n\t\t\tTrustedCACerts: clientauth.TrustedCACerts,\n\t\t}",
			"pool := InlineCAPool{TrustedCACerts: clientauth.TrustedCACerts}\n\t\tif err := pool.Provision(ctx); err != nil {\n\t\t\treturn err\n\t\t}\n\t\tclientauth.ca = pool"})
	} else {
		patches = append(patches, patch{"modules/caddytls/connpolicy.go", "err := caPool.Provision(ctx)\n\t\tif err != nil {\n\t\t\treturn nil", "err := caPool.Provision(ctx)\n\t\tif err != nil {\n\t\t\treturn err"})
	}
	for _, p := range patches {
		path := filepath.Join(source, p.file)
		code, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		before := []byte(p.before)
		if bytes.Count(code, before) != 1 {
			return fmt.Errorf("Caddy 回补修复与固定源码不匹配：%s", p.file)
		}
		if err := security.WriteAtomic(path, bytes.Replace(code, before, []byte(p.after), 1), 0644); err != nil {
			return err
		}
	}
	return nil
}

func caddyEnvironment(base string) []string {
	return []string{"XDG_DATA_HOME=" + base + "/data", "XDG_CONFIG_HOME=" + base + "/data"}
}

func (e *Engine) configureCaddy(ctx context.Context, r model.Resource, base string, log func(string)) error {
	user := webServiceUser(r)
	if err := ensureUser(ctx, "www-data", "/nonexistent", log); err != nil {
		return err
	}
	for _, dir := range []string{base + "/conf/sites", base + "/data/admin"} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
	}
	if err := run(ctx, log, "", nil, nil, "chown", user+":"+user, base+"/data/admin"); err != nil {
		return err
	}
	if err := run(ctx, log, "", nil, nil, "chown", "root:"+user, base+"/conf/sites"); err != nil {
		return err
	}
	if err := os.Chmod(base+"/conf/sites", 0750); err != nil {
		return err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	r.Config["statusPort"] = listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	conf := fmt.Sprintf("{\n admin unix/%s/data/admin/caddy.sock\n auto_https disable_redirects\n filesystem opsview opsview_root\n}\n"+
		"http://:%d {\n respond 404\n}\nhttp://127.0.0.1:%d {\n bind 127.0.0.1\n respond /opsview-status %s 200\n}\nimport \"%s/conf/sites/*.conf\"\n",
		base, r.Config.Int("port"), r.Config.Int("statusPort"), strconv.Quote(r.ID), base)
	if err = security.WriteAtomic(base+"/conf/Caddyfile", []byte(conf), 0644); err != nil {
		return err
	}
	if err = e.save(r); err != nil {
		return err
	}
	exe := base + "/runtime/bin/caddy"
	command := " --config " + base + "/conf/Caddyfile --adapter caddyfile"
	unit := "Type=notify\nUser=" + user + "\nGroup=" + user + "\nSupplementaryGroups=www-data\n" +
		"AmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\nNoNewPrivileges=yes\n" +
		"ProtectSystem=full\nPrivateTmp=yes\nUMask=0077\nEnvironment=" + strings.Join(caddyEnvironment(base), " ") +
		"\nExecStart=" + exe + " run" + command + "\nExecReload=" + exe + " reload --force" + command + "\n"
	if err := e.caddy(ctx, r, log, "validate"); err != nil {
		return err
	}
	return installUnit(ctx, r, unit, log)
}

func (e *Engine) caddy(ctx context.Context, r model.Resource, log func(string), command string) error {
	base := filepath.Join(e.Root, "instances", r.ID)
	return e.caddyCommand(ctx, r, base+"/runtime/bin/caddy", base+"/conf/Caddyfile", log, command)
}

func (e *Engine) caddyCommand(ctx context.Context, r model.Resource, executable, config string, log func(string), command string) error {
	base := filepath.Join(e.Root, "instances", r.ID)
	args := []string{"-u", webServiceUser(r), "--", "env"}
	args = append(args, caddyEnvironment(base)...)
	args = append(args, executable, command, "--config", config, "--adapter", "caddyfile")
	if command == "reload" {
		args = append(args, "--force")
	}
	return run(ctx, log, "", nil, nil, "runuser", args...)
}

func (e *Engine) webConfig(ctx context.Context, r model.Resource, log func(string), reload bool) error {
	if r.Config.String("software") == "caddy" {
		command := "validate"
		if !reload {
			base := filepath.Join(e.Root, "instances", r.ID)
			if err := e.prepareSaaSCaddyCertificates(r, base); err != nil {
				return err
			}
		}
		if reload {
			command = "reload"
		}
		return e.caddy(ctx, r, log, command)
	}
	if reload {
		return e.nginx(ctx, r, log, "-s", "reload")
	}
	return e.nginx(ctx, r, log, "-t")
}

func (e *Engine) applyCaddy(ctx context.Context, r model.Resource, path string, next, old []byte, log func(string), probe func() error) error {
	if len(old) > 0 {
		history := filepath.Join(filepath.Dir(path), "history")
		if err := os.MkdirAll(history, 0700); err != nil {
			return err
		}
		revision := filepath.Base(path) + "." + strconv.FormatInt(time.Now().UnixNano(), 10)
		if err := security.WriteAtomic(filepath.Join(history, revision), old, 0600); err != nil {
			return err
		}
	}
	if err := security.WriteAtomic(path, next, 0644); err != nil {
		return err
	}
	err := e.webConfig(ctx, r, log, false)
	if err == nil {
		err = e.webConfig(ctx, r, log, true)
		if err == nil && probe != nil {
			err = probe()
		}
	}
	if err == nil {
		return nil
	}
	recovery, cancel := context.WithTimeout(context.Background(), siteReloadTimeout)
	defer cancel()
	if len(old) > 0 {
		if restore := security.WriteAtomic(path, old, 0644); restore != nil {
			return errors.Join(err, restore)
		}
	} else if restore := os.Remove(path); restore != nil && !os.IsNotExist(restore) {
		return errors.Join(err, restore)
	}
	return errors.Join(err, e.webConfig(recovery, r, log, true))
}
