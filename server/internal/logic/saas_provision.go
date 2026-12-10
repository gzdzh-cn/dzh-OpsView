package logic

import (
	"context"
	"errors"
	"log"
	"net/netip"
	"slices"
	"time"

	"opsview/internal/dao"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/service"
)

// SaaSProvision reuses the local ingress preflight and the panel's task queue.
type SaaSProvision struct {
	Store           *dao.Store
	Executor        service.Executor
	CheckLocal      func(context.Context, saasintegration.PreflightInput) (saasintegration.SitePreflight, error)
	DomainAddresses []netip.Addr
}

// CheckHandoffDomains reuses the native local deployment checks for every
// authority, then confirms that the same Nginx revision has no claim in DAO.
// It neither issues an ordinary provisioning token nor prepares a site.
func (b *SaaSProvision) CheckHandoffDomains(ctx context.Context, key saasintegration.ActivationKey, m saasintegration.HandoffDomainManifest, size int64) (saasintegration.TargetHandoffDomainCheck, error) {
	out, err := b.checkHandoffDomainIngress(ctx, m, size)
	if err != nil || out.Blocker != "" {
		return out, err
	}
	domain, err := b.Store.CheckFreshSaaSHandoffDomains(ctx, key, out.Nginx, out.NginxRevision, m, SaaSAuthorityTaken)
	if errors.Is(err, saasintegration.ErrDomainTaken) {
		out.Blocker, out.BlockingDomain = "DOMAIN_CONFLICT", domain
		return out, nil
	}
	if errors.Is(err, saasintegration.ErrActivationConflict) || errors.Is(err, saasintegration.ErrProvisionAbandoned) {
		out.Blocker = "TARGET_SITE_NOT_FRESH"
		return out, nil
	}
	if errors.Is(err, saasintegration.ErrProvisionPreflight) {
		out.Blocker = "NGINX_NOT_READY"
		return out, nil
	}
	return out, err
}

func (b *SaaSProvision) checkHandoffDomainIngress(ctx context.Context, m saasintegration.HandoffDomainManifest, size int64) (saasintegration.TargetHandoffDomainCheck, error) {
	var out saasintegration.TargetHandoffDomainCheck
	if b.CheckLocal == nil {
		return out, saasintegration.ErrProvisionPreflight
	}
	for _, domain := range m.Names() {
		probe, err := b.CheckLocal(ctx, saasintegration.PreflightInput{Domain: domain, Bytes: size, RequireNativeHTTPS: true})
		if err != nil {
			return out, err
		}
		if probe.Blocker != "" {
			out.Blocker, out.BlockingDomain = probe.Blocker, domain
			return out, nil
		}
		id, revision := probe.Instance()
		if id == "" || revision <= 0 ||
			out.Nginx != "" && (id != out.Nginx || revision != out.NginxRevision || probe.WebServer != out.WebServer) {
			return out, saasintegration.ErrActivationConflict
		}
		out.Nginx, out.NginxRevision = id, revision
		out.WebServer, out.WebServerID, out.WebServerRevision = probe.WebServer, id, revision
	}
	return out, nil
}

func (b *SaaSProvision) Check(ctx context.Context, key saasintegration.ProvisionKey, in saasintegration.ProvisionSpec, deployment bool, authorize func() bool) (saasintegration.ProvisionCheck, error) {
	out := saasintegration.ProvisionCheck{Node: key.Node, Site: key.Site, Domain: in.Domain}
	check, err := b.CheckLocal(ctx, saasintegration.PreflightInput{Domain: in.Domain, Bytes: in.Bytes, RequireNativeHTTPS: deployment})
	if err != nil {
		return out, err
	}
	out.Blocker = check.Blocker
	if out.Blocker != "" {
		return out, nil
	}
	instance, revision := check.Instance()
	if instance == "" || revision <= 0 {
		return out, errors.New("local preflight did not bind an ingress revision")
	}
	if in.PlatformPublic {
		if b.Executor == nil {
			out.Blocker = "PLATFORM_RELAY_NOT_READY"
			return out, nil
		}
		reply, probeErr := b.Executor.Execute(ctx, model.Operation{
			Name:   "system.saas-public-relay",
			Params: model.Config{"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site},
		}, func(string) {})
		if probeErr != nil || reply.String("blocker") != "" {
			out.Blocker = "PLATFORM_RELAY_NOT_READY"
			return out, nil
		}
	}
	mysqlRevision, blocker, err := b.checkProvisionMySQL(ctx, key.Site, in)
	out.Blocker = blocker
	if err != nil || blocker != "" {
		return out, err
	}
	token, expires, err := b.Store.IssueSaaSProvision(ctx, key, in, instance, revision, mysqlRevision, authorize)
	if err != nil {
		return out, err
	}
	out.Token, out.Expires = token, expires.Format(time.RFC3339)
	return out, nil
}
func (b *SaaSProvision) checkProvisionMySQL(ctx context.Context, site string, in saasintegration.ProvisionSpec) (int, string, error) {
	if in.MySQL != "" {
		mysql, err := b.Store.ResourceContext(ctx, in.MySQL)
		if err != nil || mysql.Kind != "instance" || mysql.Config.String("software") != "mysql" || mysql.Config.Bool("installationIncomplete") || (mysql.Status != "ready" && mysql.Status != "running") {
			return 0, "MYSQL_NOT_READY", nil
		}
		if b.Executor == nil {
			return 0, "", errors.New("missing local database preflight executor")
		}
		params := model.Config{"site": site, "mysqlMessages": in.MessageStorage == "mysql"}
		if r := in.RestoreMySQL; r != nil {
			params["restoreCharset"], params["restoreCollation"], params["restorePrivilege"] = r.Charset, r.Collation, r.Privilege
		}
		data, err := b.Executor.Execute(ctx, model.Operation{Name: "instance.saas-mysql-preflight", Resource: mysql, Params: params}, func(string) {})
		if err != nil {
			return 0, "MYSQL_NOT_READY", nil
		}
		if blocker := data.String("blocker"); blocker != "" {
			return 0, blocker, nil
		}
		return mysql.Revision, "", nil
	}
	return 0, "", nil
}

func (b *SaaSProvision) Submit(ctx context.Context, key saasintegration.ProvisionKey, in saasintegration.ProvisionSpec, token string, grant saasintegration.ProvisionGrant, ip string, authorize func() bool) (saasintegration.ProvisionReceipt, error) {
	return b.Store.SubmitSaaSProvision(ctx, key, in, token, grant, ip, authorize, SaaSAuthorityTaken)
}
func (b *SaaSProvision) Status(ctx context.Context, key saasintegration.ProvisionKey) (saasintegration.ProvisionReceipt, error) {
	return b.Store.SaaSProvisionStatus(ctx, key)
}
func (b *SaaSProvision) Abandon(ctx context.Context, key saasintegration.ProvisionKey, seal bool, ip string, authorize func() bool) (saasintegration.ProvisionAbandonReceipt, error) {
	return b.Store.SaaSProvisionAbandonment(ctx, key, seal, ip, authorize)
}

type saasProvisionPolicy struct {
	Allowlist         string
	IPv6              bool
	MySQLMessages     bool
	MySQLRestore      bool
	DomainPrepare     bool
	DomainACMEContact string
	Addresses         []netip.Addr
}

func (a *App) SetSaaSProvisionPolicy(path string, addresses ...netip.Addr) {
	a.SetSaaSProvisionOptions(path, false, addresses...)
}

func (a *App) SetSaaSProvisionOptions(path string, mysqlMessages bool, addresses ...netip.Addr) {
	a.SetSaaSProvisionHandoffOptions(path, mysqlMessages, false, addresses...)
}

func (a *App) SetSaaSProvisionHandoffOptions(path string, mysqlMessages, mysqlRestore bool, addresses ...netip.Addr) {
	a.SetSaaSProvisionDomainOptions(path, mysqlMessages, mysqlRestore, false, addresses...)
}

func (a *App) SetSaaSProvisionDomainOptions(path string, mysqlMessages, mysqlRestore, domainPrepare bool, addresses ...netip.Addr) {
	a.SetSaaSProvisionDomainCertificateOptions(path, mysqlMessages, mysqlRestore, domainPrepare, "", addresses...)
}

func (a *App) SetSaaSProvisionDomainCertificateOptions(path string, mysqlMessages, mysqlRestore, domainPrepare bool, contact string, addresses ...netip.Addr) {
	if path == "" {
		a.saasProvisionPolicy.Store(nil)
		return
	}
	ipv6 := slices.ContainsFunc(addresses, func(ip netip.Addr) bool { return ip.Unmap().Is6() })
	a.saasProvisionPolicy.Store(&saasProvisionPolicy{Allowlist: path, IPv6: ipv6, MySQLMessages: mysqlMessages, MySQLRestore: mysqlRestore,
		DomainPrepare: domainPrepare, DomainACMEContact: contact, Addresses: slices.Clone(addresses)})
}

func (a *App) runSaaSPreparation(ctx context.Context, t model.Task, op model.Operation, emit func(string)) {
	policy := a.saasProvisionPolicy.Load()
	key := saasintegration.ProvisionKey{Node: op.Params.String("saasNode"), Principal: op.Params.String("saasPrincipal"), Site: op.Params.String("saasSite"), Request: op.Params.String("saasRequest")}
	spec := dao.SaaSProvisionSpecFor(op)
	admit, group := dao.SaaSDomainAdmissionFor(op)
	groupKey := saasintegration.ActivationKey{Node: key.Node, Principal: key.Principal, Site: key.Site, Request: key.Request}
	grant := saasintegration.ProvisionGrant{Fingerprint: op.Params.String("saasCertificate"), Expires: int64(op.Params.Int("saasCertificateExpiry"))}
	guard := func() bool {
		return ctx.Err() == nil && policy != nil && a.saasProvisionPolicy.Load() == policy &&
			(spec.MessageStorage != "mysql" || policy.MySQLMessages) && (spec.RestoreMySQL == nil || policy.MySQLRestore) &&
			(!group && saasintegration.AuthorizeProvision(policy.Allowlist, key, spec, grant) ||
				group && policy.DomainPrepare && saasintegration.AuthorizeTargetDomainPreparation(policy.Allowlist, groupKey, admit, grant))
	}
	fail := func(state, msg string) {
		if err := a.Store.Finish(t.ID, state, msg); err != nil {
			log.Printf("SaaS 建站准备任务回执未写入 task=%s: %v", t.ID, err)
		}
		emit(msg)
	}
	if !guard() {
		fail("failed", "机器身份不可用，未执行建站准备")
		return
	}
	site, err := a.Store.ValidateSaaSPrepare(ctx, t, op, SaaSAuthorityTaken)
	if err != nil {
		fail("failed", "站点或实例状态已变化，需核对原请求")
		return
	}
	if group {
		inst, err := a.Store.ResourceContext(ctx, site.Config.String("instanceId"))
		if err != nil || inst.Revision != op.Params.Int("saasNginxRevision") ||
			!verifySaaSDomainPreparationProof(ctx, a.Executor, inst, groupKey, admit) ||
			!op.Params.Bool("saasVerifyOnly") && !saasintegration.ConfirmTargetHandoffDomainDNS(ctx, admit.Domains, policy.Addresses) {
			fail("interrupted", "域名归属、节点修订或源签名变更，需核对原请求")
			return
		}
		op.Params["saasDomainPrepareTask"] = t.ID
	}
	var result model.Config
	if op.Params.Bool("saasVerifyOnly") {
		if group {
			stage, stageErr := a.Store.SaaSDomainPreparationStage(ctx, t.ID)
			if stageErr != nil {
				fail("interrupted", "原任务阶段待核对")
				return
			}
			if stage == dao.DomainPrepareDatabaseStarted {
				db, err := a.Store.ResourceContext(ctx, site.Config.String("databaseId"))
				if err == nil && guard() {
					result, err = a.Executor.Execute(ctx, model.Operation{Name: "dbadmin.saas-prepare-observe",
						Resource: db, Params: saasPrepareExecutorParameters(op)}, emit)
					if err == nil && guard() && result.Bool("verified") {
						delete(result, "verified")
						for k, v := range result {
							db.Config[k] = v
						}
						db.Status = "ready"
						if a.Store.CompleteSaaSHandoffPreparationDatabase(t.ID, db) == nil {
							fail("interrupted", "已核实原空库，可继续准备停用入口")
							return
						}
					}
				}
				fail("interrupted", "无法核实原空库，保留预留和现场")
				return
			}
			if stage != dao.DomainPrepareSiteStarted {
				fail("interrupted", "尚未写入入口，请继续原任务")
				return
			}
		}
		emit("核对已有入口，不重做建站")
		if (!group && spec.MySQL != "") || !guard() {
			fail("interrupted", "不能以核对入口替代数据库校验")
			return
		}
		result, err = a.Executor.Execute(ctx, model.Operation{Name: "site.saas-prepare-observe", Resource: site, Params: saasPrepareExecutorParameters(op)}, emit)
	} else {
		inst, readErr := a.Store.ResourceContext(ctx, site.Config.String("instanceId"))
		if readErr != nil || inst.Revision != op.Params.Int("saasNginxRevision") {
			fail("failed", "Nginx 登记已变更，需核对原请求")
			return
		}
		domains := []string{spec.Domain}
		if group {
			domains = admit.Domains.Names()
		}
		for _, domain := range domains {
			confirm, checkErr := a.Executor.Execute(ctx, model.Operation{Name: "instance.saas-preflight", Resource: inst,
				Params: model.Config{"domain": domain, "requireNativeHTTPS": group}}, func(string) {})
			if checkErr != nil || confirm.String("blocker") != "" {
				fail("interrupted", "Nginx 已不满足建站条件，需核对原请求")
				return
			}
		}
		op.Params["saasPreparedIPv6"] = policy.IPv6
		emit("准备停用的网站入口")
		result, err = a.provisionSiteWithGuard(ctx, op, emit, guard)
	}
	if err != nil {
		fail("failed", "建站准备未完成，需核对 OpsView 本站任务")
		return
	}
	if !result.Bool("disabled") || result.String("runtimeStatus") != "stopped" || result.String("configHash") == "" {
		fail("failed", "未核实停用的入口，需检查实际状态")
		return
	}
	if group {
		if _, err := a.Store.ValidateSaaSPrepare(ctx, t, op, SaaSAuthorityTaken); err != nil {
			fail("interrupted", "域名预留或资源修订已变化，入口准备结果待核对")
			return
		}
	}
	if !guard() {
		fail("interrupted", "机器身份已撤销，需核对原请求")
		return
	}
	for k, v := range result {
		site.Config[k] = v
	}
	if err = a.Store.CompleteSaaSPrepare(t.ID, site); err != nil {
		fail("interrupted", "入口准备结果待核对")
		return
	}
	emit("网站入口已准备并保持停用")
}

func (b *SaaSProvision) Continue(ctx context.Context, key saasintegration.ProvisionKey, grant saasintegration.ProvisionGrant, ip string, verify bool, authorize func(saasintegration.ProvisionSpec) bool) (saasintegration.ProvisionReceipt, error) {
	return b.Store.ContinueSaaSProvision(ctx, key, grant, ip, verify, authorize, SaaSAuthorityTaken)
}

func (b *SaaSProvision) Resolve(ctx context.Context, key saasintegration.ProvisionKey) (string, error) {
	return b.Store.ResolveSaaSProvision(ctx, key)
}

func (b *SaaSProvision) List(ctx context.Context, key saasintegration.ProvisionKey, after string, limit int) ([]string, error) {
	return b.Store.ListSaaSProvisions(ctx, key, after, limit)
}

func (b *SaaSProvision) OwnsPrepared(ctx context.Context, key saasintegration.ProvisionKey) (bool, error) {
	return b.Store.IsOwnedPreparedSaaSProvision(ctx, key)
}

func (b *SaaSProvision) ManualBindingAvailable(ctx context.Context, site, resource string) (bool, error) {
	return b.Store.IsAvailableSaaSManualBinding(ctx, site, resource)
}
