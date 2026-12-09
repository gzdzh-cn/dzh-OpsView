package logic

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
)

func (b *SaaSProvision) ReadHandoffDomainIngress(ctx context.Context, key api.ActivationKey,
	auth api.DomainPreparationAuthorization) (api.TargetHandoffDomainIngressReceipt, error) {
	return b.Store.ReadSaaSTargetDomainIngress(ctx, key, auth)
}

func (b *SaaSProvision) QueueHandoffDomainIngress(ctx context.Context, key api.ActivationKey, in api.TargetHandoffDomainIngressSpec,
	grant api.ProvisionGrant, ip string, resume bool, auth api.DomainPreparationAuthorization) (api.TargetHandoffDomainIngressReceipt, error) {
	return b.Store.QueueSaaSTargetDomainIngress(ctx, key, in, grant, ip, resume, auth)
}

func targetDomainIngressParams(key api.ActivationKey, in api.TargetHandoffDomainIngressSpec, set api.TargetHandoffDomainCertificateSet) model.Config {
	return model.Config{"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request,
		"saasAdmission": in.TargetHandoffDomainAdmission, "saasDomainCertificates": set}
}

func matchTargetDomainIngress(data model.Config, out api.TargetHandoffDomainIngressReceipt) bool {
	return data.String("state") == "ingress_stopped" && data.String("request_id") == out.Request &&
		data.Int("resource_version") == out.Version && data.String("admission_sha256") == out.Admission &&
		data.String("certificate_set_sha256") == out.CertificateSet && data.String("ingress_sha256") == out.Ingress
}

func (b *SaaSProvision) VerifyHandoffDomainIngress(ctx context.Context, key api.ActivationKey, in api.TargetHandoffDomainIngressSpec,
	auth api.DomainPreparationAuthorization) (api.TargetHandoffDomainIngressReceipt, error) {
	site, out, set, err := b.Store.ValidateSaaSTargetDomainIngress(ctx, key, in, "", "", "ingress_stopped", auth)
	if err != nil {
		return out, err
	}
	p := targetDomainIngressParams(key, in, set)
	p["saasNodeAddresses"] = b.DomainAddresses
	op := model.Operation{Name: api.TargetHandoffDomainIngressObserve, Resource: site, Params: p}
	if b.Executor == nil {
		return out, api.ErrActivationConflict
	}
	data, err := b.Executor.Execute(ctx, op, func(string) {})
	if err != nil || !matchTargetDomainIngress(data, out) {
		return out, api.ErrActivationConflict
	}
	_, current, _, err := b.Store.ValidateSaaSTargetDomainIngress(ctx, key, in, out.Task, site.ID, "ingress_stopped", auth)
	if err != nil || current != out || ctx.Err() != nil {
		return out, errors.Join(err, api.ErrActivationConflict)
	}
	out.Verified = true
	return out, nil
}

func (a *App) runSaaSTargetDomainIngress(ctx context.Context, task model.Task, op model.Operation, emit func(string)) {
	p := op.Params
	key := api.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	grant := api.ProvisionGrant{Fingerprint: p.String("saasCertificate"), Expires: int64(p.Int("saasCertificateExpiry"))}
	in := api.TargetHandoffDomainIngressSpec{TargetHandoffDomainCertificateSpec: api.TargetHandoffDomainCertificateSpec{ResourceVersion: op.Resource.Revision},
		CertificateSet: p.String("saasCertificateSetSHA")}
	block := func(msg string) {
		_ = a.Store.Finish(task.ID, "interrupted", msg)
		emit(msg)
	}
	body, err := json.Marshal(p["saasAdmission"])
	if err != nil || len(body) > 20<<10 || json.Unmarshal(body, &in.TargetHandoffDomainAdmission) != nil || !in.Valid(key) {
		block("停用入口的原签名或证书组待核对")
		return
	}
	policy := a.saasProvisionPolicy.Load()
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
			(!in.MySQL.Database.Messages || policy.MySQLMessages) && api.AuthorizeTargetDomainIngress(policy.Allowlist, key, in.TargetHandoffDomainAdmission, grant)
	}
	auth := func(api.TargetHandoffDomainInput, api.ProvisionSpec) bool { return guard() }
	site, row, set, err := a.Store.ValidateSaaSTargetDomainIngress(ctx, key, in, task.ID, op.Resource.ID, "running", auth)
	if err != nil || !guard() {
		block("入口安装授权、目标修订或证书已变化，需核对原任务")
		return
	}
	op.Resource, op.Params = site, targetDomainIngressParams(key, in, set)
	op.Params["saasNodeAddresses"] = policy.Addresses
	work, cancel := context.WithTimeout(ctx, time.Minute)
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(200 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-work.Done():
				return
			case <-tick.C:
				if !guard() {
					cancel()
					return
				}
			}
		}
	}()
	data, err := a.Executor.Execute(work, op, emit)
	stopped := work.Err() != nil
	cancel()
	<-done
	row.State, row.Ingress = "ingress_stopped", data.String("ingress_sha256")
	if stopped || err != nil || !row.Valid(key) || !matchTargetDomainIngress(data, row) ||
		a.Store.CompleteSaaSTargetDomainIngress(ctx, key, site, in, row, auth) != nil {
		block("停用 HTTPS 尚未登记；请核对并继续原任务")
		return
	}
	emit("已核验该域名组的停用 HTTPS，站点和发布仍未激活")
}
