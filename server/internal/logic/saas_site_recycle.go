package logic

import (
	"context"

	"opsview/internal/saasintegration"
)

func (b *SaaSSitePolicy) CheckRecycle(ctx context.Context, key saasintegration.ActivationKey, resource string, spec saasintegration.SiteRecycleBaseline) (bool, error) {
	base, err := b.App.Store.SaaSSiteRecycleBaseline(ctx, key, resource, spec)
	if err != nil {
		return false, err
	}
	policy, err := b.Observe(ctx, saasintegration.ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site}, resource)
	if err != nil {
		return false, err
	}
	if policy.Mode != "disabled" || policy.Effective != "disabled" || policy.ResourceVersion != spec.Stopped.ResourceVersion ||
		policy.PolicyVersion != spec.Stopped.PolicyVersion || policy.Installed != spec.Stopped.Installed {
		return false, saasintegration.ErrActivationConflict
	}
	latest, err := b.App.Store.SaaSSiteRecycleBaseline(ctx, key, resource, spec)
	if err != nil {
		return false, err
	}
	for _, field := range []string{"configHash", "domains", "saasTLSFingerprint", "instanceId", "databaseId", "saasPolicyDigest"} {
		if latest.Config.String(field) != base.Config.String(field) {
			return false, saasintegration.ErrActivationConflict
		}
	}
	return latest.Config.String("databaseId") != "", nil
}
