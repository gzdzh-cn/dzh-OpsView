package logic

import (
	"context"
	"errors"

	api "opsview/internal/saasintegration"
)

type SaaSSiteDetach struct{ App *App }

func (b *SaaSSiteDetach) observed(ctx context.Context, key api.ActivationKey, binding api.SiteDetachBinding, spec api.SiteDetachSpec, authorize func() bool) (string, error) {
	if authorize == nil || !authorize() {
		return "", api.ErrActivationDenied
	}
	owner := api.ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site}
	policy, err := (&SaaSSitePolicy{App: b.App}).observe(ctx, owner, binding.Resource, false, true)
	if err != nil || policy.ResourceVersion != spec.Version || policy.PolicyVersion != spec.PolicyVersion || policy.Installed != spec.Installed {
		return "", errors.Join(api.ErrActivationConflict, err)
	}
	return policy.Mode, nil
}

func (b *SaaSSiteDetach) Preview(ctx context.Context, key api.ActivationKey, binding api.SiteDetachBinding, spec api.SiteDetachSpec, authorize func() bool) (api.SiteDetachPreview, error) {
	mode, err := b.observed(ctx, key, binding, spec, authorize)
	if err != nil {
		return api.SiteDetachPreview{}, err
	}
	return b.App.Store.IssueSaaSSiteDetach(ctx, key, binding, spec, mode, authorize)
}

func (b *SaaSSiteDetach) Detach(ctx context.Context, key api.ActivationKey, binding api.SiteDetachBinding, spec api.SiteDetachSpec, token, ip string, authorize func() bool) (api.SiteDetachReceipt, error) {
	old, original, err := b.App.Store.ReadSaaSSiteDetach(ctx, key)
	if err == nil && original == binding && old.SiteDetachSpec == spec && authorize != nil && authorize() {
		return old, nil
	}
	mode, err := b.observed(ctx, key, binding, spec, authorize)
	if err != nil {
		return api.SiteDetachReceipt{}, err
	}
	return b.App.Store.ApplySaaSSiteDetach(ctx, key, binding, spec, token, mode, ip, authorize)
}

func (b *SaaSSiteDetach) Receipt(ctx context.Context, key api.ActivationKey) (api.SiteDetachReceipt, api.SiteDetachBinding, error) {
	return b.App.Store.ReadSaaSSiteDetach(ctx, key)
}
