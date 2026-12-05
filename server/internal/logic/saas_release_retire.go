package logic

import (
	"context"
	"errors"

	"opsview/internal/dao"
	"opsview/internal/model"
	api "opsview/internal/saasintegration"
)

func (b *SaaSActivation) verifyRetirement(ctx context.Context, key api.ActivationKey, resource string, spec api.ReleaseRetireSpec, auth func() bool) (dao.ReleaseRetireBaseline, error) {
	var empty dao.ReleaseRetireBaseline
	policy := b.App.saasActivationPolicy.Load()
	if policy == nil || auth == nil || !auth() {
		return empty, api.ErrActivationDenied
	}
	base, err := b.App.Store.ReleaseRetirementBaseline(ctx, key, resource, spec)
	if err != nil {
		return empty, err
	}
	if b.App.Executor == nil || len(policy.Addresses) == 0 {
		return empty, api.ErrActivationBusy
	}
	result, err := b.App.Executor.Execute(ctx, model.Operation{Name: "site.saas-managed-observe", Resource: base.Resource, Params: model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": spec.Active,
		"saasManifest": base.ActiveManifest, "saasNodeAddresses": policy.Addresses,
	}}, func(string) {})
	if err != nil || result.String("state") != "active" || result.String("active_revision") != spec.Active ||
		result.String("manifest_sha256") != base.ActiveManifest || result.String("configHash") != base.Resource.Config.String("configHash") ||
		b.App.saasActivationPolicy.Load() != policy {
		return empty, api.ErrActivationBusy
	}
	return base, nil
}

func (b *SaaSActivation) PreviewRetirement(ctx context.Context, key api.ActivationKey, resource string, spec api.ReleaseRetireSpec, auth func() bool) (api.ReleaseRetirePreview, error) {
	base, err := b.verifyRetirement(ctx, key, resource, spec, auth)
	if err != nil {
		return api.ReleaseRetirePreview{}, err
	}
	return b.App.Store.IssueReleaseRetirement(ctx, key, resource, spec, base, auth)
}

func (b *SaaSActivation) RetireRelease(ctx context.Context, key api.ActivationKey, resource string, spec api.ReleaseRetireSpec, token, ip string, auth func() bool) (api.ReleaseRetireReceipt, error) {
	var empty api.ReleaseRetireReceipt
	if b.App.saasActivationPolicy.Load() == nil || auth == nil || !auth() {
		return empty, api.ErrActivationDenied
	}
	if previous, err := b.App.Store.ReleaseRetirement(ctx, key, resource); !errors.Is(err, api.ErrActivationMissing) {
		if err == nil && previous.ReleaseRetireSpec != spec {
			return empty, api.ErrActivationConflict
		}
		return previous, err
	}
	base, err := b.verifyRetirement(ctx, key, resource, spec, auth)
	if err != nil {
		return empty, err
	}
	return b.App.Store.CommitReleaseRetirement(ctx, key, resource, spec, token, ip, base, auth)
}

func (b *SaaSActivation) Retirement(ctx context.Context, key api.ActivationKey, resource string) (api.ReleaseRetireReceipt, error) {
	if b.App.saasActivationPolicy.Load() == nil {
		return api.ReleaseRetireReceipt{}, api.ErrActivationDenied
	}
	return b.App.Store.ReleaseRetirement(ctx, key, resource)
}
