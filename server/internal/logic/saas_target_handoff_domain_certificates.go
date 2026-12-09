package logic

import (
	"context"
	"encoding/json"
	"time"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
)

func (b *SaaSProvision) ReadHandoffDomainCertificate(ctx context.Context, key api.ActivationKey, domain string,
	authorize api.DomainPreparationAuthorization) (api.TargetHandoffDomainCertificateReceipt, error) {
	return b.Store.ReadSaaSTargetDomainCertificate(ctx, key, domain, authorize)
}

func (b *SaaSProvision) QueueHandoffDomainCertificate(ctx context.Context, key api.ActivationKey, domain string,
	in api.TargetHandoffDomainCertificateSpec, grant api.ProvisionGrant, ip string, resume bool,
	authorize api.DomainPreparationAuthorization) (api.TargetHandoffDomainCertificateReceipt, error) {
	return b.Store.QueueSaaSTargetDomainCertificate(ctx, key, domain, in, grant, ip, resume, authorize)
}

func (a *App) runSaaSTargetDomainCertificate(ctx context.Context, task model.Task, op model.Operation, emit func(string)) {
	p := op.Params
	key := api.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	grant := api.ProvisionGrant{Fingerprint: p.String("saasCertificate"), Expires: int64(p.Int("saasCertificateExpiry"))}
	domain := p.String("domain")
	policy := a.saasProvisionPolicy.Load()
	in := api.TargetHandoffDomainCertificateSpec{ResourceVersion: op.Resource.Revision}
	body, err := json.Marshal(p["saasAdmission"])
	block := func(msg string) {
		_ = a.Store.Finish(task.ID, "interrupted", msg)
		emit(msg)
	}
	if err != nil || len(body) > 20<<10 || json.Unmarshal(body, &in.TargetHandoffDomainAdmission) != nil || !in.Valid(key, domain) {
		block("域名证书的原签名待核对")
		return
	}
	var contact string
	if policy != nil {
		var contactErr error
		contact, contactErr = a.saasACMEContact(policy.Allowlist, key.Principal, policy.DomainACMEContact)
		if contactErr != nil {
			block(contactErr.Error())
			return
		}
	}
	guard := func() bool {
		return ctx.Err() == nil && policy != nil && policy.DomainPrepare && a.saasProvisionPolicy.Load() == policy &&
			api.ValidACMEContact(contact) && (in.TargetMySQL() == "" || policy.MySQLRestore) &&
			(!in.MySQL.Database.Messages || policy.MySQLMessages) &&
			api.AuthorizeTargetDomainCertificate(policy.Allowlist, key, in.TargetHandoffDomainAdmission, grant)
	}
	check := func(api.TargetHandoffDomainInput, api.ProvisionSpec) bool { return guard() }
	site, err := a.Store.ValidateSaaSTargetDomainCertificate(ctx, key, task.ID, domain, op.Resource.ID, in, check)
	if err != nil || !guard() {
		block("域名授权或原停用入口已变化，需核对原任务")
		return
	}
	op.Resource = site
	p["saasNodeAddresses"], p["acmeContact"], p["saasDomainCertTask"] = policy.Addresses, contact, task.ID
	worker, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-worker.Done():
				return
			case <-ticker.C:
				if !guard() {
					cancel()
					return
				}
			}
		}
	}()
	data, err := a.Executor.Execute(worker, op, func(string) {})
	stopped := worker.Err() != nil
	cancel()
	<-done
	digest, _ := in.Digest(key)
	if stopped || err != nil || data.String("state") != "certificate_staged" || data.String("admission_sha256") != digest ||
		data.String("new_domain") != domain || data.String("request_id") != key.Request || data.Int("resource_version") != site.Revision {
		block("未核实私有证书，继续原任务不会重开已提交的申请")
		return
	}
	out := api.TargetHandoffDomainCertificateReceipt{Node: key.Node, Site: key.Site, Request: key.Request, Domain: domain, Task: task.ID,
		Version: site.Revision, Admission: digest, State: "certificate_staged", Leaf: data.String("certificate_sha256"), Expires: data.String("certificateExpires")}
	if _, err := a.Store.ValidateSaaSTargetDomainCertificate(ctx, key, task.ID, domain, site.ID, in, check); err != nil ||
		a.Store.CompleteSaaSTargetDomainCertificate(ctx, key, site, out, guard) != nil {
		block("证书暂存回执待核对")
		return
	}
	emit("原请求的域名证书已私有暂存，网站入口保持停用")
}
