package logic

import (
	"context"
	"errors"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
)

// ReserveHandoffDomains is the target admission gate. A candidate's runtime
// and public ingress are still unprepared. The caller supplies its fresh
// destination check and must revalidate it before any subsequent task.
func (b *SaaSProvision) ReserveHandoffDomains(ctx context.Context, key api.ActivationKey, fresh api.TargetHandoffDomainCheck,
	in api.TargetHandoffDomainAdmission, ip string, authorize func() bool) error {
	digest, valid := in.Digest(key)
	if !valid || fresh.State != "domain_preflight_verified" || fresh.Node != key.Node || fresh.Site != key.Site ||
		fresh.Request != key.Request || fresh.Source != in.Source || fresh.Archive != in.Archive ||
		fresh.Release != in.Release || fresh.DomainsSHA != in.DomainsSHA || fresh.Bytes != in.Bytes || fresh.SiteExpiresAt != in.SiteExpiresAt ||
		fresh.Blocker != "" || fresh.BlockingDomain != "" || b.Executor == nil || authorize == nil {
		return api.ErrActivationConflict
	}
	if !authorize() {
		return api.ErrActivationDenied
	}
	nginx, err := b.Store.ResourceContext(ctx, fresh.Nginx)
	if err != nil || nginx.Kind != "instance" || !model.IsWebServer(nginx.Config.String("software")) || nginx.Revision != fresh.NginxRevision {
		return api.ErrProvisionPreflight
	}
	out, err := b.Executor.Execute(ctx, model.Operation{Name: "instance.saas-verify-target-domain-admission", Resource: nginx,
		Params: model.Config{"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request, "saasAdmission": in}}, func(string) {})
	if err != nil || out.String("verified_admission_sha256") != digest {
		return api.ErrActivationConflict
	}
	return b.Store.ReserveSaaSHandoffDomains(ctx, key, fresh.Nginx, fresh.NginxRevision, in.TargetHandoffDomainInput, digest, in.TargetMySQL(), ip, SaaSAuthorityTaken, authorize)
}

func (b *SaaSProvision) ReadHandoffDomainPreparation(ctx context.Context, key api.ActivationKey, authorize api.DomainPreparationAuthorization) (api.ProvisionReceipt, error) {
	return b.Store.ReadSaaSHandoffDomainPreparation(ctx, key, nil, authorize)
}

func (b *SaaSProvision) PrepareHandoffDomains(ctx context.Context, key api.ActivationKey, in api.TargetHandoffDomainAdmission,
	grant api.ProvisionGrant, ip string, authorize api.DomainPreparationAuthorization) (api.ProvisionReceipt, error) {
	var empty api.ProvisionReceipt
	spec, ok := in.PreparationSpec(key)
	if !ok || authorize == nil {
		return empty, api.ErrProvisionDenied
	}
	allow := func() bool { return authorize(in.TargetHandoffDomainInput, spec) }
	if !allow() {
		return empty, api.ErrProvisionDenied
	}
	if out, err := b.Store.ReadSaaSHandoffDomainPreparation(ctx, key, &in, authorize); !errors.Is(err, api.ErrProvisionMissing) {
		return out, err
	}
	held, err := b.Store.ReadSaaSHandoffDomainReservation(ctx, key, func(input api.TargetHandoffDomainInput, mysql string) bool {
		return mysql == spec.MySQL && authorize(input, spec)
	})
	proof, _ := in.Digest(key)
	if err != nil {
		return empty, err
	}
	if !held.Valid(key, in.TargetHandoffDomainInput) || held.ProofSHA != proof || held.MySQLInstance != spec.MySQL {
		return empty, api.ErrProvisionConflict
	}
	if !api.ConfirmTargetHandoffDomainDNS(ctx, in.Domains, b.DomainAddresses) {
		return empty, api.ErrProvisionPreflight
	}
	fresh, err := b.checkHandoffDomainIngress(ctx, in.Domains, in.Bytes)
	if err != nil || fresh.Blocker != "" || fresh.Nginx != held.Nginx || fresh.NginxRevision != held.NginxRevision {
		return empty, errors.Join(err, api.ErrProvisionPreflight)
	}
	mysqlRev, blocker, err := b.checkProvisionMySQL(ctx, key.Site, spec)
	if err != nil || blocker != "" {
		return empty, errors.Join(err, api.ErrProvisionPreflight)
	}
	nginx, err := b.Store.ResourceContext(ctx, held.Nginx)
	if err != nil || nginx.Revision != held.NginxRevision {
		return empty, api.ErrProvisionPreflight
	}
	if !verifySaaSDomainPreparationProof(ctx, b.Executor, nginx, key, in) {
		return empty, api.ErrProvisionConflict
	}
	return b.Store.SubmitSaaSHandoffDomainPreparation(ctx, key, in, held.Nginx, held.NginxRevision, mysqlRev, grant, ip, allow, SaaSAuthorityTaken)
}

func (b *SaaSProvision) ContinueHandoffDomainPreparation(ctx context.Context, key api.ActivationKey, in api.TargetHandoffDomainAdmission,
	grant api.ProvisionGrant, ip string, reconcile bool, authorize api.DomainPreparationAuthorization) (api.ProvisionReceipt, error) {
	spec, ok := in.PreparationSpec(key)
	if !ok || authorize == nil {
		return api.ProvisionReceipt{}, api.ErrProvisionDenied
	}
	allow := func() bool { return authorize(in.TargetHandoffDomainInput, spec) }
	return b.Store.ContinueSaaSHandoffDomainPreparation(ctx, key, in, grant, ip, reconcile, allow, SaaSAuthorityTaken)
}

func verifySaaSDomainPreparationProof(ctx context.Context, executor interface {
	Execute(context.Context, model.Operation, func(string)) (model.Config, error)
}, nginx model.Resource, key api.ActivationKey, in api.TargetHandoffDomainAdmission) bool {
	digest, ok := in.Digest(key)
	if !ok || executor == nil {
		return false
	}
	out, err := executor.Execute(ctx, model.Operation{Name: "instance.saas-verify-target-domain-admission", Resource: nginx,
		Params: model.Config{"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request, "saasAdmission": in}}, func(string) {})
	return err == nil && out.String("verified_admission_sha256") == digest
}

func (b *SaaSProvision) ReadHandoffDomainReservation(ctx context.Context, key api.ActivationKey,
	authorize func(api.TargetHandoffDomainInput, string) bool) (api.TargetHandoffDomainReservation, error) {
	return b.Store.ReadSaaSHandoffDomainReservation(ctx, key, authorize)
}
