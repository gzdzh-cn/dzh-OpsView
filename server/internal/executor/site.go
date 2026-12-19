package executor

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"
	"net"
	"net/http"
	"opsview/internal/dao"
	"opsview/internal/logic"
	"opsview/internal/model"
	"opsview/internal/preferences"
	"opsview/internal/saasintegration"
	"opsview/internal/security"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (e *Engine) writeNginxBase(r model.Resource, base string) error {
	if err := os.MkdirAll(filepath.Join(base, "conf", "sites"), 0755); err != nil {
		return err
	}
	user := "user www-data;\n"
	if r.Config.String("mode") == "docker" {
		user = "user nginx;\n"
	}
	conf := fmt.Sprintf("%sworker_processes auto;\npid %s/logs/nginx.pid;\nerror_log %s/logs/error.log warn;\nevents { worker_connections 1024; }\nhttp {\n default_type application/octet-stream;\n types { text/html html; text/css css; application/javascript js; application/json json; image/png png; image/jpeg jpg jpeg; image/svg+xml svg; }\n sendfile on;\n server_tokens off;\n access_log %s/logs/access.log;\n include %s/conf/sites/*.conf;\n server { listen %d default_server; server_name _; return 404; }\n}\n", user, base, base, base, base, r.Config.Int("port"))
	if port := r.Config.Int("statusPort"); port > 0 {
		at := strings.LastIndex(conf, "}")
		conf = conf[:at] + " include " + base + "/conf/status.conf;\n" + conf[at:]
		if err := security.WriteAtomic(base+"/conf/status.conf", []byte(nginxStatusServer(port, "abcdef")), 0644); err != nil {
			return err
		}
	}
	return security.WriteAtomic(base+"/conf/nginx.conf", []byte(conf), 0644)
}
func (e *Engine) nginx(ctx context.Context, inst model.Resource, log func(string), args ...string) error {
	base := filepath.Join(e.Root, "instances", inst.ID)
	if inst.Config.String("mode") == "docker" {
		all := []string{"exec", "opsview-" + inst.ID, "nginx", "-c", base + "/conf/nginx.conf"}
		all = append(all, args...)
		return run(ctx, log, "", nil, nil, "docker", all...)
	}
	all := []string{"-p", base + "/runtime/", "-c", base + "/conf/nginx.conf"}
	return run(ctx, log, "", nil, nil, base+"/runtime/sbin/nginx", append(all, args...)...)
}
func (e *Engine) site(ctx context.Context, op model.Operation, log func(string)) (result model.Config, retErr error) {
	e.siteMu.Lock()
	defer e.siteMu.Unlock()

	r := op.Resource
	switch op.Name {
	case "site.process-stop", "site.process-start", "site.process-restart":
		stored, err := e.load(r.ID)
		if err != nil || stored.Config.String("type") != "managed" || stored.Config.String("saasReplica") != "" {
			return nil, errors.New("项目未登记")
		}
		return e.app(ctx, model.Operation{Name: "app." + strings.TrimPrefix(op.Name, "site.process-"), Resource: managedSiteProcess(stored)}, log)
	}
	switch op.Name {
	case "site.delete", "site.apply", "site.stop", "site.resume", "site.certificate", "site.renew", "site.saas-prepare":
		if prepared, err := e.load(r.ID); err == nil && prepared.Config.String("saasPrepareDomainGroup") != "" {
			return nil, errors.New("域名组准备入口须通过原迁移任务处理")
		}
		managed, err := e.saasIngressManaged(r.ID)
		if err != nil || managed {
			return nil, errors.New("SaaS 受管入口须通过发布或站点运维回执处理，请先核对当前操作")
		}
	}
	if op.Name == "site.delete-preview" {
		return e.inspectSiteDeletion(op.Resource)
	}
	if op.Name == "site.delete" {
		return e.deleteSite(ctx, op, log)
	}
	inst, err := e.load(r.Config.String("instanceId"))
	if err != nil {
		return nil, err
	}
	if _, err := logic.SiteBindings(r.Config, inst.Config.Int("port")); err != nil {
		return nil, err
	}
	if !model.IsWebServer(inst.Config.String("software")) {
		return nil, errors.New("关联实例必须为受管 Web 服务")
	}
	base := filepath.Join(e.Root, "sites", r.ID)
	confpath := filepath.Join(e.Root, "instances", inst.ID, "conf", "sites", r.ID+".conf")
	action := strings.TrimPrefix(op.Name, "site.")
	caddy := inst.Config.String("software") == "caddy"
	if caddy {
		if err := verifyCaddySite(r.Config); err != nil {
			return nil, err
		}
	}

	if action == "certificate" || action == "renew" {
		if prior, err := e.load(r.ID); err == nil && prior.Config.String("saasPrepareProof") != "" {
			actual, readErr := os.ReadFile(confpath)
			if readErr != nil || !prior.Config.Bool("disabled") || !r.Config.Bool("disabled") ||
				prior.Config.String("domains") != r.Config.String("domains") || prior.Config.String("instanceId") != inst.ID ||
				prior.Config.String("configHash") != r.Config.String("configHash") || saasHash(actual) != prior.Config.String("configHash") {
				return nil, errors.New("已准备的 SaaS 站点入口发生变化，请先核对")
			}
			r.Config["saasPrepareProof"] = prior.Config.String("saasPrepareProof")
			r.Config["saasPrepareOwner"] = prior.Config.String("saasPrepareOwner")
			r.Config["saasPreparedIPv6"] = prior.Config.Bool("saasPreparedIPv6")
		}
	}
	if action == "saas-prepare" {
		if !saasID.MatchString(r.ID) || !saasID.MatchString(inst.ID) || !saasDigest.MatchString(op.Params.String("proof")) || inst.Config.String("mode") != "native" || r.Kind != "site" || r.Status != "pending" ||
			!r.Config.Bool("disabled") || r.Config.String("type") != "static" || r.Config.String("documentRoot") != "" || r.Config.String("rootDirectory") != "" ||
			r.Config.Bool("tls") || r.Config.String("advanced") != "" {
			return nil, errors.New("无效的机器建站准备请求")
		}
		if _, err := safePath("/", strings.TrimPrefix(base, "/")); err != nil {
			return nil, err
		}
		if _, err := os.Lstat(confpath); !os.IsNotExist(err) {
			return nil, errors.New("已有网站入口配置，需先核对")
		}
		if _, err := e.load(r.ID); !errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("已有执行器建站记录，需先核对")
		}
		names := []string{r.Config.String("domains")}
		if group := op.Params.String("saasDomainGroup"); group != "" {
			names = strings.Fields(group)
			deadline, ok := saasintegration.DomainHandoffDeadline(op.Params.String("saasSiteExpiresAt"))
			if !ok || !deadline.After(time.Now()) || r.Config.String("expiresAt") != op.Params.String("saasSiteExpiresAt") || len(names) < 2 || names[0] != r.Config.String("domains") || !saasDigest.MatchString(op.Params.String("saasAdmissionSHA")) {
				return nil, errSaaSConflict
			}
			r.Config["saasPrepareDomainGroup"] = group
			r.Config["saasPrepareAdmissionSHA"] = op.Params.String("saasAdmissionSHA")
		}
		for _, name := range names {
			if !logic.Domain.MatchString(name) {
				return nil, errSaaSConflict
			}
			if err := e.checkPreparedDomainAuthority(inst, name, ""); err != nil {
				return nil, err
			}
		}
		if request := r.Config.String("saasMySQLTargetRequest"); request != "" {
			if request != op.Params.String("saasRequest") || !saasID.MatchString(request) {
				return nil, errSaaSConflict
			}
			if err := e.verifyEmptySaaSMySQLTarget(ctx, r, op.Params.String("saasSite"), request); err != nil {
				return nil, err
			}
		} else if r.Config.Bool("saasMySQLMessages") {
			if err := e.saasPrepareMySQLMessages(ctx, r, op.Params.String("saasSite")); err != nil {
				return nil, err
			}
		}
		r.Config["rootDirectory"] = filepath.Join(base, "www")
		r.Config["saasPrepareProof"] = op.Params.String("proof")
		if owner := saasPreparedOwnerDigest(op.Params.String("saasNode"), op.Params.String("saasPrincipal"), op.Params.String("saasSite"), r.ID); owner != "" {
			r.Config["saasPrepareOwner"] = owner
		}
		r.Config["saasPreparedIPv6"] = op.Params.Bool("preparedIPv6")
		action = "apply"
	}
	if action == "security" {
		return e.siteSecurity(r)
	}
	if action == "traffic" {
		return e.siteTraffic(r)
	}
	if stored, er := e.load(r.ID); er == nil {
		r.Config["documentRoot"] = siteDocumentRoot(stored, base)
	}
	if action == "resume" || action == "stop" {
		stored, er := e.load(r.ID)
		if er != nil {
			return nil, er
		}
		r = stored
		if action == "resume" {
			if siteExpired(r, time.Now()) {
				return nil, errors.New("请先延长到期时间")
			}
			r.Config["expirySuspended"] = false
			r.Config["disabled"] = false
		} else {
			r.Config["disabled"] = true
		}
		action = "apply"
	}
	if r.Config.String("type") == "app" && r.Config.String("upstream") == "" {
		app, er := e.load(r.Config.String("appId"))
		if er != nil || app.Kind != "app" {
			return nil, errors.New("关联应用不存在")
		}
		r.Config["upstream"] = "http://127.0.0.1:" + strconv.Itoa(app.Config.Int("port"))
	}

	if action == "directories" {
		root, er := e.trustedSiteRoot(r)
		if er != nil {
			return nil, er
		}
		scoped, er := os.OpenRoot(root)
		if er != nil {
			return nil, er
		}
		defer scoped.Close()
		f, er := scoped.Open(".")
		if er != nil {
			return nil, er
		}
		defer f.Close()
		entries, er := f.ReadDir(-1)
		if er != nil {
			return nil, er
		}
		rows := []string{}
		for _, entry := range entries {
			if entry.IsDir() && !strings.HasPrefix(entry.Name(), ".") {
				rows = append(rows, entry.Name())
			}
		}
		sort.Strings(rows)
		return model.Config{"directories": rows}, nil
	}
	if action == "configuration" {
		current, err := os.ReadFile(confpath)
		if err != nil {
			return nil, err
		}
		stored, err := e.load(r.ID)
		if err != nil {
			return nil, err
		}
		paths, _ := filepath.Glob(filepath.Join(filepath.Dir(confpath), "history", r.ID+".conf.*"))
		history := []model.Config{}
		for i := len(paths) - 1; i >= 0 && len(history) < 10; i-- {
			b, err := os.ReadFile(paths[i])
			if err == nil {
				history = append(history, model.Config{"revision": filepath.Base(paths[i]), "content": maskCaddyCredentials(string(b))})
			}
		}
		return model.Config{"current": maskCaddyCredentials(string(current)), "managed": maskCaddyCredentials(stored.Config.String("renderedConfig")), "drift": stored.Config.String("configHash") != security.Hash(string(current)), "history": history}, nil
	}
	if action == "process-logs" {
		stored, er := e.load(r.ID)
		if er != nil {
			return nil, er
		}
		if stored.Config.String("type") != "managed" {
			return nil, errors.New("此站点未托管应用进程")
		}
		proc := managedSiteProcess(stored)
		text, er := output(ctx, "journalctl", "-u", serviceName(proc), "-n", "200", "--no-pager")
		return model.Config{"content": text}, er
	}
	if action == "logs" {
		filename := "access.json"
		if op.Params.String("kind") == "error" {
			filename = "error.log"
		}
		if caddy && filename == "error.log" {
			text, err := output(ctx, "journalctl", "-u", serviceName(inst), "-n", "200", "--no-pager")
			return model.Config{"content": maskCaddyCredentials(text)}, err
		}
		logDir := "logs"
		if caddy {
			logDir = "web-logs"
		}
		text, err := tail(filepath.Join(e.Root, "sites", r.ID, logDir, filename), 200)
		return model.Config{"content": text}, err
	}
	if action != "apply" && action != "renew" && action != "certificate" {
		return nil, errors.New("网站操作无效")
	}
	if r.Config.String("type") == "managed" {
		if _, er := e.load(r.ID); er != nil {
			r.Config["runtimeIsolation"] = true
		}
		if r.Config.Bool("runtimeIsolation") {
			e.fileMu.Lock()
			defer e.fileMu.Unlock()
		}
	}

	if inst.Config.String("mode") == "docker" && r.Config.String("rootDirectory") != "" {
		return nil, errors.New("历史容器 Nginx 未挂载 /www/wwwroot，请使用原生 Nginx 创建新站点")
	}
	if !caddy {
		if err = e.ensureNginxObservability(inst); err != nil {
			return nil, err
		}
	}
	for _, other := range e.states() {
		if other.Kind == "project" && strings.HasPrefix(other.ID, "project-") {
			for _, host := range logic.SiteDomainNames(r.Config) {
				if other.Name == host {
					return nil, errors.New("域名已由托管项目使用")
				}
			}
		}
		if other.Kind != "site" || other.ID == r.ID || other.Config.String("instanceId") != inst.ID {
			continue
		}
		bindings, _ := logic.SiteBindings(r.Config, inst.Config.Int("port"))
		existingBindings, _ := logic.SiteBindings(other.Config, inst.Config.Int("port"))
		for _, domain := range bindings {
			for _, existing := range existingBindings {
				if strings.EqualFold(domain.Host, existing.Host) && (domain.Port == existing.Port || (r.Config.Bool("tls") && other.Config.Bool("tls"))) {
					return nil, errors.New("域名已被同一入口中的另一个站点绑定")
				}
			}
		}
	}
	if err = os.MkdirAll(base+"/logs", 0755); err != nil {
		return nil, err
	}
	if err = os.Chmod(base, 0711); err != nil {
		return nil, err
	}
	if err = e.prepareSiteRoot(&r, base); err != nil {
		return nil, err
	}
	if err = prepareSiteRunningDirectory(siteDocumentRoot(r, base), r.Config.String("runningDirectory")); err != nil {
		return nil, err
	}
	bindings, _ := logic.SiteBindings(r.Config, inst.Config.Int("port"))
	for _, binding := range bindings {
		if binding.Directory != "" {
			if err = prepareSiteRunningDirectory(siteDocumentRoot(r, base), binding.Directory); err != nil {
				return nil, err
			}
		}
	}
	if err = os.MkdirAll(base+"/acme/.well-known/acme-challenge", 0755); err != nil {
		return nil, err
	}
	for _, p := range []string{"acme", "acme/.well-known", "acme/.well-known/acme-challenge"} {
		if err = os.Chmod(filepath.Join(base, p), 0755); err != nil {
			return nil, err
		}
	}
	if err = os.MkdirAll(base+"/cert", 0700); err != nil {
		return nil, err
	}
	if _, er := e.load(r.ID); er != nil && (r.Config.String("type") == "static" || r.Config.String("type") == "php") {
		if err = createSiteTemplates(siteRunningRoot(r, base)); err != nil {
			return nil, err
		}
	}
	old, readErr := os.ReadFile(confpath)
	if readErr != nil && !os.IsNotExist(readErr) {
		return nil, readErr
	}

	runtimeApplied := false
	defer func() {
		if retErr == nil || !runtimeApplied {
			return
		}
		recovery, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		var restoreErr error
		if len(old) > 0 {
			restoreErr = security.WriteAtomic(confpath, old, 0644)
		} else {
			restoreErr = os.Remove(confpath)
			if os.IsNotExist(restoreErr) {
				restoreErr = nil
			}
		}
		if restoreErr == nil {
			restoreErr = e.webConfig(recovery, inst, log, false)
		}
		if restoreErr == nil {
			restoreErr = e.webConfig(recovery, inst, log, true)
		}
		if restoreErr != nil {
			retErr = fmt.Errorf("网站应用失败，配置回退需要检查：%v；%w", restoreErr, retErr)
		}
	}()
	previousConfigPath := ""
	if stored, err := e.load(r.ID); err == nil {
		r.Config["phpPaused"] = stored.Config.Bool("phpPaused")
		if op.Name != "site.resume" && stored.Config.Bool("expirySuspended") {
			r.Config["expirySuspended"] = true
		}
		driftContent := old
		if stored.Config.String("instanceId") != inst.ID {
			previous, err := e.load(stored.Config.String("instanceId"))
			if err != nil {
				return nil, err
			}
			if previous.Status != "stopped" {
				return nil, errors.New("切换站点入口前请先停止原 Web 服务")
			}
			previousConfigPath = filepath.Join(e.Root, "instances", previous.ID, "conf", "sites", r.ID+".conf")
			driftContent, err = os.ReadFile(previousConfigPath)
			if err != nil {
				return nil, err
			}
		}
		if expected := stored.Config.String("configHash"); expected != "" && expected != security.Hash(string(driftContent)) && !op.Params.Bool("acceptDrift") {
			return nil, errors.New("检测到外部配置修改，请检查实际配置并确认接受差异后重试")
		}
		if stored.Config.Bool("tls") {
			r.Config["tls"] = true
		}
		r.Config["certificateId"] = stored.Config["certificateId"]
		r.Config["certificateFingerprint"] = stored.Config["certificateFingerprint"]
	}

	if action == "certificate" || action == "renew" {
		oldCert, certErr := os.ReadFile(base + "/cert/fullchain.pem")
		oldKey, keyErr := os.ReadFile(base + "/cert/key.pem")
		if certErr != nil && !os.IsNotExist(certErr) {
			return nil, certErr
		}
		if keyErr != nil && !os.IsNotExist(keyErr) {
			return nil, keyErr
		}
		defer func() {
			if retErr == nil {
				return
			}
			var restoreErr error
			if certErr == nil {
				restoreErr = security.WriteAtomic(base+"/cert/fullchain.pem", oldCert, 0644)
			} else {
				restoreErr = os.Remove(base + "/cert/fullchain.pem")
				if errors.Is(restoreErr, os.ErrNotExist) {
					restoreErr = nil
				}
			}
			var keyRestoreErr error
			if keyErr == nil {
				keyRestoreErr = security.WriteAtomic(base+"/cert/key.pem", oldKey, 0600)
			} else {
				keyRestoreErr = os.Remove(base + "/cert/key.pem")
				if errors.Is(keyRestoreErr, os.ErrNotExist) {
					keyRestoreErr = nil
				}
			}
			var configRestoreErr error
			if len(old) > 0 {
				configRestoreErr = security.WriteAtomic(confpath, old, 0644)
			} else {
				configRestoreErr = os.Remove(confpath)
				if errors.Is(configRestoreErr, os.ErrNotExist) {
					configRestoreErr = nil
				}
			}
			restoreErr = errors.Join(restoreErr, keyRestoreErr, configRestoreErr)
			recovery, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			if restoreErr == nil && caddy && keyErr == nil && r.Config.String("saasPrepareProof") == "" {
				restoreErr = e.prepareCaddySite(recovery, r, inst, base, log)
			}
			if restoreErr == nil {
				restoreErr = e.webConfig(recovery, inst, log, false)
			}
			if restoreErr == nil {
				restoreErr = e.webConfig(recovery, inst, log, true)
			}
			if restoreErr != nil {
				retErr = errors.Join(retErr, fmt.Errorf("证书回退需要检查：%w", restoreErr))
			}
		}()
	}
	prior, _ := e.load(r.ID)
	if prior.Config.String("tlsMode") == "caddy-auto" && (action == "certificate" || action == "renew" ||
		r.Config.String("tlsMode") != "caddy-auto" || prior.Config.String("domains") != r.Config.String("domains")) {
		if err := e.archiveCaddySite(ctx, prior); err != nil {
			return nil, err
		}
	}
	if r.Config.String("tlsMode") == "caddy-auto" && action == "apply" {
		if !caddy {
			return nil, errors.New("自动 HTTPS 需要 Caddy 入口")
		}
		if email, err := dao.ReadCertificateEmail(filepath.Dir(e.panelCertificatePath())); err == nil {
			r.Config["email"] = email
		}
		if err := validateCaddyAutomaticSite(r); err != nil {
			return nil, err
		}
		for _, name := range logic.SiteDomainNames(r.Config) {
			var record libraryCertificate
			id := caddyCertificateID(r.ID, []string{name})
			if err := e.readCertificateRecord("library", id, &record); err == nil {
				if record.RenewalSource == "panel" {
					return nil, errors.New("此站点的归档证书已由面板续期，请先解除续期绑定")
				}
			} else if !os.IsNotExist(err) {
				return nil, err
			}
		}
		if prior.Config.String("tlsMode") == "caddy-auto" {
			r.Config["certificateDisabledDomains"] = prior.Config.String("certificateDisabledDomains")
		} else {
			delete(r.Config, "certificateDisabledDomains")
		}
		r.Config["tls"] = slices.ContainsFunc(logic.SiteDomainNames(r.Config), func(domain string) bool {
			return !slices.Contains(caddyCertificateDisabledDomains(r.Config), domain)
		})
		r.Config["certificateProvider"] = "caddy"
		r.Config["certificateId"] = ""
		r.Config["certificateFingerprint"] = ""
		r.Config["certificateExpires"] = ""
	} else if prior.Config.String("tlsMode") == "caddy-auto" && action == "apply" {
		_, err := os.Stat(base + "/cert/key.pem")
		r.Config["tls"] = err == nil
		r.Config["certificateProvider"] = "uploaded"
	}
	if (action == "certificate" || action == "renew") && caddy {
		r.Config["tlsMode"] = "managed"
		delete(r.Config, "certificateDisabledDomains")
	}

	if action == "certificate" {
		crt := []byte(op.Params.String("certificate"))
		key := []byte(op.Params.String("privateKey"))
		var libraryID string
		if id := op.Params.String("certificateId"); id != "" {
			var row libraryCertificate
			if err := e.readCertificateRecord("library", id, &row); err != nil {
				return nil, errors.New("证书不存在或已删除")
			}
			if stored, err := e.load(r.ID); err != nil || stored.Config.String("configHash") != r.Config.String("configHash") ||
				row.Owner != "" || stored.Config.String("saasPrepareProof") != "" || stored.Config.String("saasManagedRevision") != "" || stored.Config.String("saasPrepareOwner") != "" || stored.Config.String("saasCertificateRequest") != "" {
				return nil, errors.New("站点入口已变更或证书仅限原 SaaS 站点使用")
			}
			crt, key, libraryID = row.Certificate, row.PrivateKey, row.ID
		}
		leaf, err := parseLibraryCertificate(crt, key)
		if err != nil {
			return nil, err
		}
		if now := time.Now(); now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
			return nil, errors.New("证书不在有效期内")
		}
		for _, d := range logic.SiteDomainNames(r.Config) {
			if !libraryCertificateCovers(leaf, d) {
				return nil, errors.New("证书未覆盖站点域名")
			}
		}
		if err = security.WriteAtomic(base+"/cert/fullchain.pem", crt, 0644); err != nil {
			return nil, err
		}
		if err = security.WriteAtomic(base+"/cert/key.pem", key, 0600); err != nil {
			return nil, err
		}
		r.Config["tls"] = true
		r.Config["certificateProvider"] = "uploaded"
		r.Config["certificateId"] = libraryID
		sum := sha256.Sum256(leaf.Raw)
		r.Config["certificateFingerprint"] = hex.EncodeToString(sum[:])
		r.Config["certificateExpires"] = leaf.NotAfter.UTC().Format(time.RFC3339)
	}
	// The managed Web server serves HTTP-01 on port 80.
	if action == "renew" {
		if inst.Config.Int("port") != 80 {
			return nil, errors.New("ACME HTTP-01 需要站点入口监听 80 端口")
		}
		r.Config["probeToken"] = security.ID()
		beforeIssue := r
		if prior.Config.String("tlsMode") == "caddy-auto" {
			beforeIssue.Config = cloneConfig(r.Config)
			beforeIssue.Config["tls"] = false
		}
		if err = prepareSiteAccess(r, base); err != nil {
			return nil, err
		}
		candidate := e.renderSite(beforeIssue, inst, base)
		if caddy {
			if err = e.prepareCaddySite(ctx, r, inst, base, log); err != nil {
				return nil, err
			}
		}
		if err = e.applySiteWebConfig(ctx, beforeIssue, inst, confpath, []byte(candidate), old, log); err != nil {
			return nil, err
		}
		if err = e.issueCertificate(ctx, r, base); err != nil {
			_ = security.WriteAtomic(confpath, old, 0644)
			_ = e.webConfig(ctx, inst, log, true)
			return nil, err
		}
		r.Config["tls"] = true
		r.Config["certificateProvider"] = "acme"
		r.Config["certificateId"] = ""
		r.Config["certificateFingerprint"] = ""
	}
	priorSite, _ := e.load(r.ID)
	if priorSite.Config.String("type") == "static" && r.Config.String("type") == "php" {
		php, er := e.load(r.Config.String("phpInstanceId"))
		if er != nil {
			return nil, er
		}
		if php.Config.Bool("servicesPaused") {
			return nil, errors.New("请先在 PHP 服务设置中恢复运行环境")
		}
		r.Config["phpPaused"] = false
	}
	if r.Config.String("type") == "php" || priorSite.Config.String("type") == "php" {
		restore, snapshotErr := e.snapshotSitePHP(ctx, r, base)
		if snapshotErr != nil {
			return nil, snapshotErr
		}
		defer func() {
			if retErr != nil {
				if rollbackErr := restore(); rollbackErr != nil {
					retErr = fmt.Errorf("网站应用失败且 PHP 回退未完成，请检查服务日志：%w", retErr)
				}
			}
		}()
		if r.Config.String("type") == "php" {
			if err = e.setupSitePHP(ctx, r, base, log); err != nil {
				return nil, err
			}
			php, _ := e.load(r.Config.String("phpInstanceId"))
			if !siteUnavailable(r) && !r.Config.Bool("phpPaused") && !php.Config.Bool("servicesPaused") {
				deadline := time.Now().Add(10 * time.Second)
				for {
					if _, er := fpmStatus(ctx, base+"/run/php.sock"); er == nil {
						break
					}
					if time.Now().After(deadline) || ctx.Err() != nil {
						return nil, errors.New("站点 FPM 协议探测失败，原运行方式保留")
					}
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-time.After(200 * time.Millisecond):
					}
				}
			}
		}
	}
	if r.Config.String("type") == "managed" && !siteUnavailable(r) && (action == "apply" || action == "certificate") {
		restore, processErr := e.setupManagedSite(ctx, r, log)
		if processErr != nil {
			return nil, processErr
		}
		defer func() {
			if retErr != nil {
				if restoreErr := restore(); restoreErr != nil {
					retErr = fmt.Errorf("网站应用失败且进程回退未完成：%w", retErr)
				}
			}
		}()
	}
	r.Config["probeToken"] = security.ID()
	if err = prepareSiteAccess(r, base); err != nil {
		return nil, err
	}
	candidate := []byte(e.renderSite(r, inst, base))
	if caddy && r.Config.String("saasPrepareProof") == "" {
		if err = e.prepareCaddySite(ctx, r, inst, base, log); err != nil {
			return nil, err
		}
	}
	if err = e.applySiteWebConfig(ctx, r, inst, confpath, candidate, old, log); err != nil {
		return nil, err
	}

	runtimeApplied = true
	if (action == "certificate" || action == "renew") && r.Config.String("saasPrepareProof") == "" &&
		r.Config.String("saasPrepareOwner") == "" && r.Config.String("saasCertificateRequest") == "" {
		cert, err := os.ReadFile(filepath.Join(base, "cert", "fullchain.pem"))
		if err != nil {
			return nil, err
		}
		key, err := os.ReadFile(filepath.Join(base, "cert", "key.pem"))
		if err != nil {
			return nil, err
		}
		leaf, err := parseLibraryCertificate(cert, key)
		if err != nil {
			return nil, err
		}
		digest := sha256.Sum256(leaf.Raw)
		fingerprint := hex.EncodeToString(digest[:])
		if err = probeLibraryCertificate(ctx, logic.SiteDomainNames(r.Config), fingerprint); err != nil {
			return nil, err
		}
		if r.Config.String("certificateId") == "" {
			source := "uploaded"
			if action == "renew" {
				source = "letsencrypt"
			}
			record, err := e.archiveSiteCertificate(cert, key, source)
			if err != nil {
				return nil, err
			}
			r.Config["certificateId"], r.Config["certificateFingerprint"] = record.ID, record.Fingerprint
		}
	}
	if op.Name == "site.saas-prepare" {
		if err = probeSaaSDisabled(ctx, inst, r.Config.String("domains")); err != nil {
			return nil, err
		}
	}
	if prior, er := e.load(r.ID); er == nil && prior.Config.String("type") == "php" && r.Config.String("type") == "static" {
		if err = run(ctx, log, "", nil, nil, "systemctl", "disable", "--now", phpSiteUnit(prior)); err != nil {
			return nil, err
		}
	}
	if previousConfigPath != "" {
		original, err := os.ReadFile(previousConfigPath)
		if err != nil {
			return nil, err
		}
		history := filepath.Join(filepath.Dir(previousConfigPath), "history")
		if err = os.MkdirAll(history, 0700); err != nil {
			return nil, err
		}
		if err = security.WriteAtomic(filepath.Join(history, r.ID+".conf."+strconv.FormatInt(time.Now().UnixNano(), 10)), original, 0600); err != nil {
			return nil, err
		}
		if err = os.Remove(previousConfigPath); err != nil {
			return nil, err
		}
	}
	r.Config["renderedConfig"] = string(candidate)
	r.Config["configHash"] = security.Hash(string(candidate))
	r.Config["documentRoot"] = siteDocumentRoot(r, base)
	r.Config["runningRoot"] = siteRunningRoot(r, base)
	r.Status = "ready"
	if siteUnavailable(r) {
		r.Status = "stopped"
		if siteExpired(r, time.Now()) {
			r.Status = "expired"
		}
	}
	if r.Config.Bool("tls") && r.Config.String("tlsMode") != "caddy-auto" {
		b, _ := os.ReadFile(base + "/cert/fullchain.pem")
		if block, _ := pem.Decode(b); block != nil {
			if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
				r.Config["certificateExpires"] = cert.NotAfter.UTC().Format(time.RFC3339)
				r.Config["certificateNotBefore"] = cert.NotBefore.UTC().Format(time.RFC3339)
			}
		}
	}
	if r.Config.String("type") == "managed" {
		prior, priorErr := e.load(r.ID)
		defer func() {
			if retErr != nil {
				recovery, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				var rollback error
				if priorErr == nil {
					rollback = e.syncSitePort(recovery, prior, false)
				} else {
					rollback = e.syncSitePort(recovery, r, true)
				}
				if rollback != nil {
					retErr = errors.Join(retErr, fmt.Errorf("端口规则回退待核对：%w", rollback))
				}
			}
		}()
		if err = e.syncSitePort(ctx, r, false); err != nil {
			return nil, fmt.Errorf("项目端口步骤未完成：%w", err)
		}
	}
	delete(r.Config, "permissionPreview")
	if err = e.save(r); err != nil {
		return nil, err
	}
	if prior.Config.String("tlsMode") == "caddy-auto" &&
		(r.Config.String("tlsMode") != "caddy-auto" || prior.Config.String("domains") != r.Config.String("domains")) {
		var remaining []string
		if r.Config.String("tlsMode") == "caddy-auto" {
			remaining = logic.SiteDomainNames(r.Config)
		}
		if err := e.releaseCaddyRenewal(prior, remaining); err != nil {
			log("证书已保留，自动续期来源待 SSL 管理同步")
		}
	}
	if r.Config.String("type") == "managed" {
		if err = e.commitSiteRuntime(r.ID); err != nil {
			log("运行配置已持久化，事务提交标记待执行器恢复时核对")
		}
	}
	if siteUnavailable(r) {
		e.stopSiteProcesses(ctx, r)
	}
	result = model.Config{"configHash": r.Config["configHash"], "documentRoot": siteDocumentRoot(r, base), "runningRoot": r.Config["runningRoot"], "tls": r.Config.Bool("tls"), "tlsMode": r.Config["tlsMode"], "certificateExpires": r.Config["certificateExpires"], "certificateNotBefore": r.Config["certificateNotBefore"], "certificateProvider": r.Config["certificateProvider"], "certificateId": r.Config["certificateId"], "certificateFingerprint": r.Config["certificateFingerprint"], "expirySuspended": r.Config["expirySuspended"], "disabled": r.Config["disabled"], "runtimeStatus": r.Status}
	if r.Config.String("tlsMode") == "caddy-auto" {
		result["email"] = r.Config.String("email")
	}
	for _, k := range logic.SitePrivateFields() {
		if k != "siteRootApproval" {
			result[k] = r.Config[k]
		}
	}
	return result, nil
}

// The target provision only reserves an empty dedicated database. The
// activation request binds a runtime credential after the signed restore.
func (e *Engine) verifyEmptySaaSMySQLTarget(ctx context.Context, site model.Resource, siteID, request string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	ref, err := e.load(site.Config.String("databaseId"))
	if err != nil || ref.Config.String("saasMySQLTargetRequest") != request ||
		site.Config.Bool("saasMySQLMessages") != ref.Config.Bool("saasMySQLMessages") {
		return errSaaSConflict
	}
	return e.verifyEmptySaaSMySQLTargetDatabase(ctx, ref, siteID, request)
}

func (e *Engine) verifyEmptySaaSMySQLTargetDatabase(ctx context.Context, ref model.Resource, siteID, request string) error {
	db, instance, ok := e.saasMySQLLocalDatabase(ref, siteID)
	if !ok || !saasID.MatchString(request) || db.Config.String("saasMySQLTargetRequest") != request ||
		ref.Config.String("saasMySQLTargetRequest") != request ||
		db.Config.String("password") != ref.Config.String("password") || db.Config.String("privilege") != ref.Config.String("privilege") ||
		db.Config.String("encoding") != ref.Config.String("encoding") || db.Config.String("collation") != ref.Config.String("collation") ||
		db.Config.Bool("saasMySQLMessages") != ref.Config.Bool("saasMySQLMessages") ||
		db.Config.Bool("saasMySQLMessages") && !saasLocalMySQLMessageInstance(instance) {
		return errSaaSConflict
	}
	if e.saasProbeMySQLAccount(ctx, instance, db.Name, db.Config.String("username"), db.Config.String("password")) != "verified" ||
		e.saasReadMySQLGrant(ctx, instance, siteID, db) != db.Config.String("privilege") ||
		e.saasMySQLIsolatedRecycle(ctx, instance, db) != nil {
		return errSaaSConflict
	}
	tables, err := e.saasMySQLRestoreTables(ctx, instance, db.Name)
	if err != nil || len(tables) != 0 {
		return errSaaSConflict
	}
	seen, err := e.saasMySQLRecycleSnapshot(ctx, instance, db)
	if err != nil || seen.Charset != db.Config.String("encoding") || seen.Collation != db.Config.String("collation") {
		return errSaaSConflict
	}
	return ctx.Err()
}
func (e *Engine) renderSiteServer(r, inst model.Resource, base string, tlsOnly bool) string {
	hostnames := strings.Fields(r.Config.String("domains"))
	for i, h := range hostnames {
		if net.ParseIP(h) != nil && strings.Contains(h, ":") {
			hostnames[i] = "[" + h + "]"
		}
	}
	domains := strings.Join(hostnames, " ")
	listen := fmt.Sprintf(" listen %d;\n", inst.Config.Int("port"))
	if tlsOnly {
		listen = ""
	}
	prepared := r.Config.Bool("disabled") && saasDigest.MatchString(r.Config.String("saasPrepareProof"))
	preparedIPv6 := prepared && r.Config.Bool("saasPreparedIPv6")
	listenIPv6 := preparedIPv6
	for _, host := range hostnames {
		if net.ParseIP(strings.Trim(host, "[]")) != nil && strings.Contains(host, ":") {
			listenIPv6 = true
			break
		}
	}
	if !tlsOnly && listenIPv6 {
		listen += fmt.Sprintf(" listen [::]:%d;\n", inst.Config.Int("port"))
	}
	conf := fmt.Sprintf("server {\n%s server_name %s;\n location ^~ /.well-known/acme-challenge/ { auth_basic off; allow all; root %s/acme; }\n", listen, domains, base)
	if prepared && len(hostnames) == 1 && logic.Domain.MatchString(hostnames[0]) {
		conf += fmt.Sprintf(" if ($host != %s) { return 404; }\n", hostnames[0])
	}

	if r.Config.Bool("accessLogDisabled") {
		conf += " access_log off;\n"
	} else {
		conf += " access_log " + base + "/logs/access.json opsview_json;\n"
	}
	conf += " error_log " + base + "/logs/error.log warn;\n"
	conf += r.Config.String("advanced") + "\n"
	conf += siteSecurityConfig(r) + siteSettingsServer(r)
	if token := r.Config.String("probeToken"); token != "" {
		conf += fmt.Sprintf(" location = /.opsview-health-%s { auth_basic off; allow all; add_header X-OpsView-Revision %s always; return 204; }\n", token, token)
	}
	if r.Config.Bool("tls") {
		conf += fmt.Sprintf(" listen 443 ssl;\n ssl_certificate %s/cert/fullchain.pem;\n ssl_certificate_key %s/cert/key.pem;\n ssl_protocols TLSv1.2 TLSv1.3;\n", base, base)
		if r.Config.Bool("clientAuthEnabled") {
			conf += " ssl_client_certificate " + filepath.Join(base, "auth", r.Config.String("probeToken"), "client-ca.pem") + ";\n ssl_verify_client optional;\n ssl_verify_depth 3;\n"
		}
		if listenIPv6 {
			conf += " listen [::]:443 ssl;\n"
		}

	}

	redirect := ""
	if r.Config.Bool("redirectHTTPS") && (r.Config.Bool("tls") || r.Config.Bool("_hasTLS")) {
		redirect = "  if ($scheme = http) { return 301 https://$host$request_uri; }\n"
	}
	if siteUnavailable(r) {
		return conf + " location / { return 403; }\n}\n"
	}
	if r.Config.String("type") == "php" || r.Config.String("type") == "static" {
		_, locations := renderProxyRoutes(r, redirect)
		conf += locations
	}
	if r.Config.String("type") == "php" {
		if _, er := os.Stat(filepath.Join(siteRunningRoot(r, base), "404.html")); er == nil && r.Config.String("redirect404Target") == "" {
			conf += siteErrorPage(siteRunningRoot(r, base))
		}
		conf += " root " + siteRunningRoot(r, base) + ";\n index " + siteIndex(r) + ";\n" + siteDefaultLocation(r, redirect+siteTryFiles(r)) + " location ~ \\.php$ { " + redirect + "try_files $uri =404; fastcgi_pass unix:" + base + "/run/php.sock; fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name; include " + filepath.Join(e.Root, "instances", inst.ID, "runtime", "conf", "fastcgi_params") + "; }\n"
		return conf + "}\n"
	}
	if r.Config.String("type") == "proxy" || r.Config.String("type") == "app" || r.Config.String("type") == "managed" {
		if routes, _ := logic.SiteProxyRoutes(r.Config); len(routes) > 0 {
			_, locations := renderProxyRoutes(r, redirect)
			if r.Config.String("type") != "managed" {
				return conf + locations + "}\n"
			}
			conf += locations
		}
		conf += siteDefaultLocation(r, redirect+"  proxy_pass "+siteUpstream(r)+";\n  proxy_http_version 1.1;\n  proxy_set_header Host "+siteProxyHost(r)+";\n  proxy_set_header Upgrade $http_upgrade;\n  proxy_set_header Connection $opsview_connection;\n  proxy_set_header X-Real-IP $remote_addr;\n  proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n  proxy_set_header X-Forwarded-Proto $scheme;\n")
	} else {
		conf += " location ~* \\.(?:php[0-9]?|phtml|phar)(?:/|$) { return 403; }\n"
		if _, er := os.Stat(filepath.Join(siteRunningRoot(r, base), "404.html")); er == nil && r.Config.String("redirect404Target") == "" {
			conf += siteErrorPage(siteRunningRoot(r, base))
		}
		conf += " root " + siteRunningRoot(r, base) + ";\n index " + siteIndex(r) + ";\n" + siteDefaultLocation(r, redirect+" "+siteTryFiles(r))
	}
	return conf + "}\n"
}
func (e *Engine) applyNginx(ctx context.Context, inst model.Resource, path string, next, old []byte, log func(string)) error {
	if len(old) > 0 {
		history := filepath.Join(filepath.Dir(path), "history")
		if err := os.MkdirAll(history, 0700); err != nil {
			return err
		}
		if err := security.WriteAtomic(filepath.Join(history, filepath.Base(path)+"."+strconv.FormatInt(time.Now().UnixNano(), 10)), old, 0600); err != nil {
			return err
		}
	}
	if err := security.WriteAtomic(path, next, 0644); err != nil {
		return err
	}
	rollback := func() {
		if len(old) == 0 {
			_ = os.Remove(path)
		} else {
			_ = security.WriteAtomic(path, old, 0644)
		}
		_ = e.nginx(ctx, inst, log, "-s", "reload")
	}
	if err := e.nginx(ctx, inst, log, "-t"); err != nil {
		rollback()
		return err
	}
	if err := e.nginx(ctx, inst, log, "-s", "reload"); err != nil {
		rollback()
		return err
	}
	if err := probeNginx(ctx, inst, next); err != nil {
		rollback()
		return err
	}
	return nil
}

// Probe the generated configuration revision, so old workers cannot hide a failed reload.
func probeNginx(ctx context.Context, inst model.Resource, config []byte) error {
	marker := regexp.MustCompile(`location = /\.opsview-health-([a-f0-9]+)`).FindSubmatch(config)
	domains := regexp.MustCompile(`server_name ([^;]+);`).FindSubmatch(config)
	if len(marker) < 2 || len(domains) < 2 {
		return errors.New("候选配置缺少健康检查标记")
	}
	domain := strings.Trim(strings.Fields(string(domains[1]))[0], "[]")
	port, scheme := inst.Config.Int("port"), "http"
	if match := regexp.MustCompile(`listen ([0-9]+);`).FindSubmatch(config); len(match) > 1 {
		port, _ = strconv.Atoi(string(match[1]))
	}
	if strings.HasPrefix(domain, "*.") {
		domain = "opsview-probe." + strings.TrimPrefix(domain, "*.")
	}
	if strings.Contains(string(config), "listen 443 ssl;") {
		port, scheme = 443, "https"
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	deadline, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	for {
		request, err := http.NewRequestWithContext(deadline, "GET", scheme+"://"+net.JoinHostPort(domain, strconv.Itoa(port))+"/.opsview-health-"+string(marker[1]), nil)
		if err != nil {
			return err
		}
		response, err := client.Do(request)
		if err == nil {
			response.Body.Close()
			if response.StatusCode == 204 && response.Header.Get("X-OpsView-Revision") == string(marker[1]) {
				return nil
			}
		}
		select {
		case <-deadline.Done():
			return errors.New("Nginx 新配置健康检查失败，已尝试回退")
		case <-time.After(250 * time.Millisecond):
		}
	}
}

type acmeUser struct {
	Email        string
	Registration *registration.Resource
	Key          crypto.PrivateKey
}

func (a *acmeUser) GetEmail() string                        { return a.Email }
func (a *acmeUser) GetRegistration() *registration.Resource { return a.Registration }
func (a *acmeUser) GetPrivateKey() crypto.PrivateKey        { return a.Key }

type webroot struct{ root string }

func (w webroot) Present(domain, token, keyAuth string) error {
	if strings.ContainsAny(token, "/\\.") {
		return errors.New("ACME token 无效")
	}
	return security.WriteAtomic(filepath.Join(w.root, token), []byte(keyAuth), 0644)
}
func (w webroot) CleanUp(domain, token, keyAuth string) error {
	return os.Remove(filepath.Join(w.root, token))
}
func (e *Engine) issueCertificate(ctx context.Context, r model.Resource, base string) error {
	return e.issueCertificateProvider(ctx, r, base, webroot{base + "/acme/.well-known/acme-challenge"})
}
func (e *Engine) issueCertificateProvider(ctx context.Context, r model.Resource, base string, provider challenge.Provider) error {
	return e.obtainCertificate(ctx, r, base, provider, false)
}

func (e *Engine) obtainCertificate(ctx context.Context, r model.Resource, base string, provider challenge.Provider, dns bool) error {
	client, err := e.certificateClient(ctx, r)
	if err != nil {
		return err
	}

	if dns {
		err = client.Challenge.SetDNS01Provider(provider, dns01.WrapPreCheck(func(domain, fqdn, value string, check dns01.PreCheckFunc) (bool, error) {
			if ctx.Err() != nil {
				return false, ctx.Err()
			}
			return check(fqdn, value)
		}))
	} else {
		err = client.Challenge.SetHTTP01Provider(provider)
	}
	if err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	profile := ""
	for _, host := range logic.SiteDomainNames(r.Config) {
		if strings.HasPrefix(host, "*.") && !dns {
			return errors.New("HTTP-01 不支持泛域名，请上传覆盖泛域名的证书")
		}
		if net.ParseIP(host) != nil {
			profile = "shortlived"
		}
	}
	if e.testACMEDirectory != "" && e.testACMEProfile != "" {
		profile = e.testACMEProfile
	}
	result, err := client.Certificate.Obtain(certificate.ObtainRequest{Domains: logic.SiteDomainNames(r.Config), Bundle: true, Profile: profile})
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err = security.WriteAtomic(base+"/cert/fullchain.pem", result.Certificate, 0644); err != nil {
		return err
	}
	return security.WriteAtomic(base+"/cert/key.pem", result.PrivateKey, 0600)
}

func (e *Engine) certificateClient(ctx context.Context, r model.Resource) (*lego.Client, error) {
	_, client, err := e.certificateClientConfig(ctx, r)
	return client, err
}

func (e *Engine) certificateClientConfig(ctx context.Context, r model.Resource) (*lego.Config, *lego.Client, error) {
	e.acmeAccountMu.Lock()
	defer e.acmeAccountMu.Unlock()
	email := r.Config.String("email")
	// Older machine integration profiles still carry a legacy contact. The
	// current panel setting takes precedence for every ACME registration.
	if configured, err := dao.ReadCertificateEmail(filepath.Dir(e.panelCertificatePath())); err == nil {
		email = configured
	}
	if !preferences.ValidCertificateEmail(email) {
		return nil, nil, errors.New("请在常用设置填写有效的证书申请邮箱")
	}
	if !r.Config.Bool("acceptACMETerms") {
		return nil, nil, errors.New("申请证书前须同意 ACME 服务条款")
	}
	keyPath := filepath.Join(e.Root, "acme-account.enc")
	legacyPath := filepath.Join(e.Root, "acme-account.key")
	var key crypto.PrivateKey
	var der []byte
	encoded, err := os.ReadFile(keyPath)
	if err == nil {
		der, err = e.Vault.Decrypt(string(encoded))
	} else if os.IsNotExist(err) {
		var legacy []byte
		legacy, err = os.ReadFile(legacyPath)
		if err == nil {
			block, _ := pem.Decode(legacy)
			if block == nil {
				return nil, nil, errors.New("ACME 账号密钥损坏")
			}
			der = block.Bytes
		} else if os.IsNotExist(err) {
			key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				return nil, nil, err
			}
			der, err = x509.MarshalPKCS8PrivateKey(key)
		}
		if err == nil {
			if _, err = x509.ParsePKCS8PrivateKey(der); err != nil {
				return nil, nil, err
			}
			if err = security.WriteAtomic(keyPath, []byte(e.Vault.Encrypt(der)), 0600); err != nil {
				return nil, nil, err
			}
		}
	}
	if err != nil {
		return nil, nil, err
	}
	key, err = x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, nil, err
	}
	if err = os.Remove(legacyPath); err != nil && !os.IsNotExist(err) {
		return nil, nil, err
	}
	user := &acmeUser{Email: email, Key: key}
	regpath := filepath.Join(e.Root, "acme-registration.json")
	if b, err := os.ReadFile(regpath); err == nil {
		_ = json.Unmarshal(b, &user.Registration)
	}
	cfg := lego.NewConfig(user)
	if e.testACMEDirectory != "" {
		cfg.CADirURL = e.testACMEDirectory
	}
	cfg.Certificate.KeyType = certcrypto.EC256
	cfg.HTTPClient = &http.Client{Timeout: 45 * time.Second, Transport: acmeTaskTransport{task: ctx, base: http.DefaultTransport}}
	client, err := lego.NewClient(cfg)
	if err != nil {
		return nil, nil, err
	}
	if user.Registration == nil || !slices.Contains(user.Registration.Body.Contact, "mailto:"+email) {
		options := registration.RegisterOptions{TermsOfServiceAgreed: true}
		if user.Registration == nil {
			user.Registration, err = client.Registration.Register(options)
		} else {
			user.Registration, err = client.Registration.UpdateRegistration(options)
		}
		if err != nil {
			return nil, nil, err
		}
		b, _ := json.Marshal(user.Registration)
		if err = security.WriteAtomic(regpath, b, 0600); err != nil {
			return nil, nil, err
		}
	}
	return cfg, client, nil
}

func (e *Engine) projectRead(ctx context.Context, op model.Operation) (model.Config, error) {
	r := op.Resource
	code := filepath.Base(r.Config.String("saasProjectRoot"))
	if !logic.Name.MatchString(code) || !logic.Name.MatchString(r.Config.String("instanceId")) {
		return nil, errors.New("无效的项目登记")
	}
	var text string
	var err error
	switch op.Name {
	case "site.process-logs":
		text, err = output(ctx, "journalctl", "-u", "opsview-saas-"+code+".service", "-n", "200", "--no-pager")
	case "site.logs":
		file := "access.log"
		if op.Params.String("kind") == "error" {
			file = "error.log"
		}
		text, err = tail(filepath.Join(e.Root, "sites", "project-"+code, "logs", file), 200)
	case "site.configuration":
		data, readErr := os.ReadFile(filepath.Join(e.Root, "instances", r.Config.String("instanceId"), "conf/sites", "saas-"+code+".conf"))
		return model.Config{"current": string(data)}, readErr
	default:
		return nil, errors.New("SaaS 托管项目只允许查看和重启")
	}
	return model.Config{"content": projectSafeText(text)}, err
}
