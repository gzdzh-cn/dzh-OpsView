package logic

import (
	"context"
	"log"
	"net/netip"
	"slices"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

type saasCertificatePolicy struct {
	Allowlist string
	Contact   string
	Addresses []netip.Addr
	Automatic bool
}

func (a *App) SetSaaSCertificatePolicy(allowlist, contact string, addresses []netip.Addr) {
	if allowlist == "" {
		a.saasCertificatePolicy.Store(nil)
		return
	}
	a.saasCertificatePolicy.Store(&saasCertificatePolicy{Allowlist: allowlist, Contact: contact, Addresses: slices.Clone(addresses)})
}

func (a *App) SetSaaSRenewCertificatePolicy(allowlist, contact string, addresses []netip.Addr, automatic bool) {
	if allowlist == "" {
		a.saasRenewCertificatePolicy.Store(nil)
		return
	}
	a.saasRenewCertificatePolicy.Store(&saasCertificatePolicy{Allowlist: allowlist, Contact: contact, Addresses: slices.Clone(addresses), Automatic: automatic})
}

func (a *App) SetSaaSImportCertificatePolicy(allowlist string, addresses []netip.Addr) {
	if allowlist == "" {
		a.saasImportCertificatePolicy.Store(nil)
		return
	}
	a.saasImportCertificatePolicy.Store(&saasCertificatePolicy{Allowlist: allowlist, Addresses: slices.Clone(addresses)})
}

func (a *App) certificatePolicy(renew, imported bool) *saasCertificatePolicy {
	if imported {
		return a.saasImportCertificatePolicy.Load()
	}
	if renew {
		return a.saasRenewCertificatePolicy.Load()
	}
	return a.saasCertificatePolicy.Load()
}

func (a *App) runSaaSCertificate(ctx context.Context, task model.Task, op model.Operation, emit func(string)) {
	renew := op.Name == "site.saas-certificate-renewal"
	p := op.Params
	imported := p.String("importDigest") != ""
	policy := a.certificatePolicy(renew, imported)
	key := saasintegration.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	grant := saasintegration.ProvisionGrant{Fingerprint: p.String("saasCertificate"), Expires: int64(p.Int("saasCertificateExpiry"))}
	authorized := func() bool {
		if ctx.Err() != nil || policy == nil || a.certificatePolicy(renew, imported) != policy {
			return false
		}
		if p.Bool("opsviewAutomaticRenewal") {
			return renew && !imported && policy.Automatic && saasintegration.AuthorizeScheduledRenewal(policy.Allowlist, key, op.Resource.ID, op.Resource.Config.String("domains"))
		}
		if imported {
			return saasintegration.AuthorizeImportCertificate(policy.Allowlist, key, op.Resource.ID, op.Resource.Config.String("domains"), grant)
		}
		if renew {
			return saasintegration.AuthorizeRenewCertificate(policy.Allowlist, key, op.Resource.ID, op.Resource.Config.String("domains"), grant)
		}
		return saasintegration.AuthorizePreparedCertificate(policy.Allowlist, key, op.Resource.Config.String("domains"), grant)
	}
	finish := func(state, code, detail string) {
		save, stop := context.WithTimeout(context.WithoutCancel(ctx), 4*time.Second)
		defer stop()
		if err := a.Store.FinishSaaSCertificate(save, task.ID, state, code, detail); err != nil {
			log.Printf("保存 SaaS 证书任务状态失败 task=%s: %v", task.ID, err)
		}
		emit(detail)
	}
	if !authorized() || a.Executor == nil {
		finish("interrupted", "AUTHORIZATION_CHANGED", "证书任务未获得执行授权，保留原请求")
		return
	}
	if err := a.Store.ValidateSaaSCertificate(ctx, task, op, key); err != nil {
		if renew {
			finish("interrupted", "CERTIFICATE_BASELINE_CHANGED", "本站证书或发布记录已变更，请核对原请求")
		} else {
			finish("interrupted", "PREPARED_SITE_CHANGED", "停用站点记录已变更，请核对原请求")
		}
		return
	}
	if imported {
		input, err := a.Store.SaaSCertificateImportInput(ctx, task.ID, saasintegration.CertificateSpec{
			Version: op.Resource.Revision, Installed: p.String("installedRevision"), PreviousSHA: p.String("expectedLeaf"),
		}, p.String("importDigest"))
		if err != nil {
			finish("interrupted", "CERTIFICATE_RESULT_UNCONFIRMED", "证书导入材料待核对，保留原请求")
			return
		}
		p["importChainPEM"], p["importKeyPEM"] = input.ChainPEM, input.KeyPEM
		defer delete(p, "importChainPEM")
		defer delete(p, "importKeyPEM")
	}
	if !imported {
		contact, err := a.saasACMEContact(policy.Allowlist, key.Principal, policy.Contact)
		if err != nil {
			finish("interrupted", "ACME_CONFIGURATION_REQUIRED", err.Error())
			return
		}
		p["acmeContact"] = contact
	}
	p["saasNodeAddresses"] = policy.Addresses
	worker, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(250 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-worker.Done():
				return
			case <-t.C:
				if !authorized() {
					cancel()
					return
				}
			}
		}
	}()
	result, err := a.Executor.Execute(worker, op, emit)
	stopped := worker.Err() != nil
	cancel()
	<-done
	if !authorized() {
		finish("interrupted", "AUTHORIZATION_CHANGED", "授权已变更，尚未确认原证书任务结果")
		return
	}
	if err != nil || stopped {
		finish("interrupted", "CERTIFICATE_RESULT_UNCONFIRMED", "证书任务结果待核对，不重复申请")
		return
	}
	if imported && result.String("state") == "blocked" && result.String("blocker") == "CERTIFICATE_IMPORT_INVALID" {
		finish("failed", "CERTIFICATE_IMPORT_INVALID", "导入材料的证书、私钥、域名、有效期或信任链未通过检查")
		return
	}
	if renew && result.String("state") == "rolled_back" {
		finish("failed", "CERTIFICATE_ROLLED_BACK", "候选证书未通过入口校验，已恢复原证书")
		return
	}
	if renew && result.String("state") == "blocked" && result.String("blocker") == "CERTIFICATE_BASELINE_CHANGED" {
		finish("failed", "CERTIFICATE_BASELINE_CHANGED", "证书基线已变更，未提交证书申请")
		return
	}
	if result.String("state") == "blocked" && (result.String("blocker") == "DNS_NOT_READY" || result.String("blocker") == "HTTP_CHALLENGE_NOT_READY") {
		finish("failed", result.String("blocker"), "域名或 HTTP-01 入口未就绪，未提交证书申请")
		return
	}
	if result.String("state") == "reconcile" && result.String("blocker") == "CERTIFICATE_REQUEST_UNCONFIRMED" {
		finish("interrupted", "CERTIFICATE_REQUEST_UNCONFIRMED", "证书机构申请结果待核对，保留原请求")
		return
	}
	if result.String("state") != "ready" ||
		a.Store.CompleteSaaSCertificate(ctx, key, op, task.ID, result, authorized) != nil {
		finish("interrupted", "CERTIFICATE_RESULT_UNCONFIRMED", "未确认本站证书及实际入口，请核对原任务")
		return
	}
	if renew {
		emit("新证书已在本站 HTTPS 入口验证，原发布版本保持不变")
	} else {
		emit("证书已安装；本站 HTTPS 入口保持停用，等待首次发布")
	}
}

type SaaSPreparedCertificates struct {
	App    *App
	Renew  bool
	Import bool
}

func (b *SaaSPreparedCertificates) Submit(ctx context.Context, key saasintegration.ActivationKey, spec saasintegration.CertificateSpec, resource string, grant saasintegration.ProvisionGrant, ip string, authorize func() bool) (saasintegration.CertificateReceipt, error) {
	policy := b.App.certificatePolicy(b.Renew, b.Import)
	if policy == nil {
		return saasintegration.CertificateReceipt{}, saasintegration.ErrActivationDenied
	}
	if !b.Import {
		if _, err := b.App.saasACMEContact(policy.Allowlist, key.Principal, policy.Contact); err != nil {
			return saasintegration.CertificateReceipt{}, err
		}
	}
	scope := "site.certificate.issue"
	if b.Import {
		scope = saasintegration.ImportCertificateScope
	} else if b.Renew {
		scope = saasintegration.RenewCertificateScope
	}
	if !spec.ValidForScope(scope) {
		return saasintegration.CertificateReceipt{}, saasintegration.ErrActivationConflict
	}
	return b.App.Store.SubmitSaaSCertificate(ctx, key, spec, resource, grant, ip, authorize)
}

func (b *SaaSPreparedCertificates) Cancel(ctx context.Context, key saasintegration.ActivationKey, resource, ip string, authorize func() bool) (saasintegration.CertificateReceipt, error) {
	if b.App.certificatePolicy(b.Renew, b.Import) == nil {
		return saasintegration.CertificateReceipt{}, saasintegration.ErrActivationDenied
	}
	return b.App.Store.CancelSaaSCertificate(ctx, key, resource, b.Renew || b.Import, b.Import, ip, authorize)
}

func (b *SaaSPreparedCertificates) Continue(ctx context.Context, key saasintegration.ActivationKey, resource string, grant saasintegration.ProvisionGrant, ip string, authorize func() bool) (saasintegration.CertificateReceipt, error) {
	policy := b.App.certificatePolicy(b.Renew, b.Import)
	if policy == nil {
		return saasintegration.CertificateReceipt{}, saasintegration.ErrActivationDenied
	}
	if !b.Import {
		if _, err := b.App.saasACMEContact(policy.Allowlist, key.Principal, policy.Contact); err != nil {
			return saasintegration.CertificateReceipt{}, err
		}
	}
	return b.App.Store.ContinueSaaSCertificate(ctx, key, resource, b.Renew || b.Import, b.Import, grant, ip, authorize)
}

func (b *SaaSPreparedCertificates) Status(ctx context.Context, key saasintegration.ActivationKey, resource string) (saasintegration.CertificateReceipt, error) {
	out, err := b.App.Store.BoundSaaSCertificateStatus(ctx, key, resource, b.Renew || b.Import, b.Import)
	if err != nil || out.State != "recorded" {
		return out, err
	}
	policy := b.App.certificatePolicy(b.Renew, b.Import)
	if policy == nil {
		return saasintegration.CertificateReceipt{}, saasintegration.ErrActivationDenied
	}
	if b.Renew || b.Import {
		return b.observeRenewedCertificate(ctx, key, resource, out, policy)
	}
	ref, err := b.App.Store.ResourceContext(ctx, resource)
	if err == nil && ref.Config.String("saasManagedRevision") != "" {
		out.State = "superseded"
		return out, nil
	}
	out.State, out.Reconcile = "reconcile", true
	if err != nil || ref.Kind != "site" || ref.Revision != out.Version || ref.Config.String("saasCertificateRequest") != key.Request || b.App.Executor == nil {
		return out, nil
	}
	reply, err := b.App.Executor.Execute(ctx, model.Operation{Name: "site.saas-prepared-certificate-observe", Resource: ref, Params: model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request, "saasNodeAddresses": policy.Addresses,
	}}, func(string) {})
	if err != nil || reply.String("state") != "ready" || reply.String("certificate_request_id") != key.Request ||
		reply.String("certificateExpires") != out.Expires || reply.String("configHash") != ref.Config.String("configHash") || b.App.saasCertificatePolicy.Load() != policy {
		return out, nil
	}
	latest, err := b.App.Store.ResourceContext(ctx, resource)
	if err == nil && latest.Revision == out.Version && latest.Config.String("configHash") == ref.Config.String("configHash") {
		out.State, out.Reconcile = "ready", false
	}
	return out, nil
}

func (b *SaaSPreparedCertificates) observeRenewedCertificate(ctx context.Context, key saasintegration.ActivationKey, resource string, out saasintegration.CertificateReceipt, policy *saasCertificatePolicy) (saasintegration.CertificateReceipt, error) {
	out.State, out.Reconcile = "reconcile", true
	current, err := b.App.Store.ResourceContext(ctx, resource)
	if err != nil || current.Kind != "site" || b.App.Executor == nil {
		return out, nil
	}
	if latest := current.Config.String("saasCertificateRequest"); latest != key.Request {
		if latest != "" && current.Config.String("saasTLSFingerprint") != "" {
			out.State, out.Reconcile = "superseded", false
		}
		return out, nil
	}
	release := key
	release.Request = current.Config.String("saasManagedRevision")
	active, err := b.App.Store.BoundSaaSActivationStatus(ctx, release, resource)
	if err != nil || active.State != "recorded" || active.ResourceVersion != current.Revision ||
		current.Config.String("saasTLSFingerprint") != out.LeafSHA || current.Config.String("certificateExpires") != out.Expires {
		return out, nil
	}
	op := model.Operation{Name: "site.saas-certificate-renewal-observe", Resource: current, Params: model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request,
		"saasNodeAddresses": policy.Addresses, "installedRevision": release.Request, "saasManifest": active.Manifest,
		"expectedLeaf": out.LeafSHA, "importDigest": out.ImportDigest,
	}}
	proof, err := b.App.Executor.Execute(ctx, op, func(string) {})
	if err != nil || proof.String("state") != "ready" || proof.String("certificate_request_id") != key.Request ||
		proof.String("certificate_sha256") != out.LeafSHA || proof.String("certificateExpires") != out.Expires ||
		proof.String("installed_revision") != release.Request || proof.String("manifest_sha256") != active.Manifest ||
		b.App.certificatePolicy(b.Renew, b.Import) != policy {
		return out, nil
	}
	latest, err := b.App.Store.ResourceContext(ctx, resource)
	if err == nil && latest.Revision == current.Revision && latest.Config.String("saasTLSFingerprint") == out.LeafSHA &&
		latest.Config.String("saasCertificateRequest") == key.Request && latest.Config.String("configHash") == current.Config.String("configHash") {
		out.State, out.Reconcile = "ready", false
	}
	return out, nil
}

func (b *SaaSPreparedCertificates) Latest(ctx context.Context, key saasintegration.ProvisionKey, resource string) (saasintegration.CertificateReceipt, error) {
	if !b.Renew || b.App.certificatePolicy(true, false) == nil {
		return saasintegration.CertificateReceipt{}, saasintegration.ErrActivationDenied
	}
	request, err := b.App.Store.LatestManagedRenewal(ctx, key, resource)
	if err != nil {
		return saasintegration.CertificateReceipt{}, err
	}
	return b.Status(ctx, saasintegration.ActivationKey{Node: key.Node, Principal: key.Principal, Site: key.Site, Request: request}, resource)
}
