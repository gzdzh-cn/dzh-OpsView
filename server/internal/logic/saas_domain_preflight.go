package logic

import (
	"context"
	"net"

	"opsview/internal/saasintegration"
)

func (b *SaaSActivation) CheckDomainChange(ctx context.Context, key saasintegration.ActivationKey, resource string, spec saasintegration.DomainChangeSpec) (string, error) {
	policy := b.App.saasActivationPolicy.Load()
	if policy == nil {
		return "", saasintegration.ErrActivationDenied
	}
	base, err := b.App.Store.CheckSaaSDomainBaseline(ctx, key, resource, spec, SaaSAuthorityTaken)
	if err != nil {
		return "", err
	}
	observed, err := b.Status(ctx, key, resource)
	if err != nil {
		return "", err
	}
	if observed.State != "active" || observed.ResourceVersion != spec.Version || observed.Manifest != spec.Manifest {
		return "", saasintegration.ErrActivationConflict
	}
	if _, err := saasintegration.VerifyIngressDNS(ctx, net.DefaultResolver, spec.Domain, policy.Addresses); err != nil {
		return "", saasintegration.ErrDomainDNS
	}
	latest, err := b.App.Store.CheckSaaSDomainBaseline(ctx, key, resource, spec, SaaSAuthorityTaken)
	if err != nil {
		return "", err
	}
	if b.App.saasActivationPolicy.Load() != policy || latest.UpdatedAt != base.UpdatedAt ||
		latest.Config.String("domains") != base.Config.String("domains") || latest.Config.String("configHash") != base.Config.String("configHash") ||
		latest.Config.String("saasTLSFingerprint") != base.Config.String("saasTLSFingerprint") {
		return "", saasintegration.ErrActivationConflict
	}
	return latest.Config.String("domains"), nil
}
