package dao

import (
	"context"
	"database/sql"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

// SaaSSiteRecycleBaseline binds the impact check to an existing activation
// and an independently verified disabled policy. It does not reserve a site.
func (s *Store) SaaSSiteRecycleBaseline(ctx context.Context, key saasintegration.ActivationKey, resource string, spec saasintegration.SiteRecycleBaseline) (model.Resource, error) {
	var none model.Resource
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return none, err
	}
	defer tx.Rollback()
	if err := fenceSaaSSiteLifecycle(ctx, tx, resource); err != nil {
		return none, err
	}
	return s.siteRecycleBaselineTx(ctx, tx, key, resource, spec)
}

func (s *Store) siteRecycleBaselineTx(ctx context.Context, tx *sql.Tx, key saasintegration.ActivationKey, resource string, spec saasintegration.SiteRecycleBaseline) (model.Resource, error) {
	var none model.Resource
	if !key.Valid() || key.Request != spec.Stopped.Installed || !spec.Valid() {
		return none, saasintegration.ErrActivationConflict
	}
	if err := fenceSaaSDatabaseRecycle(ctx, tx, resource); err != nil {
		return none, err
	}
	for _, check := range []func(context.Context, queryRower, string) (bool, error){sitePolicyPending, activationPending, saasSiteAliasPending, certificateRenewalPending} {
		pending, err := check(ctx, tx, resource)
		if err != nil {
			return none, err
		}
		if pending {
			return none, saasintegration.ErrActivationBusy
		}
	}
	site, err := s.sitePolicyTarget(ctx, tx, key, resource, spec.Stopped)
	if err != nil {
		return none, err
	}
	if SitePolicyMode(site) != "disabled" {
		return none, saasintegration.ErrActivationConflict
	}
	active, bound, _, err := readActivation(ctx, tx, key)
	if err != nil || bound != resource || active.State != "recorded" || active.Manifest != spec.Manifest {
		return none, saasintegration.ErrActivationConflict
	}
	return site, nil
}
