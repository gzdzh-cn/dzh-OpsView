package dao

import (
	"context"
	"database/sql"
	"errors"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

func (s *Store) CheckSaaSDomainBaseline(ctx context.Context, key saasintegration.ActivationKey, resource string, spec saasintegration.DomainChangeSpec, taken func(model.Config, int, string) (bool, bool)) (model.Resource, error) {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return model.Resource{}, err
	}
	defer tx.Rollback()
	return s.checkSaaSDomainBaselineTx(ctx, tx, key, resource, spec, taken)
}

func (s *Store) checkSaaSDomainBaselineTx(ctx context.Context, tx *sql.Tx, key saasintegration.ActivationKey, resource string, spec saasintegration.DomainChangeSpec, taken func(model.Config, int, string) (bool, bool)) (model.Resource, error) {
	var none model.Resource
	if !key.Valid() || !spec.Valid() || key.Request != spec.Active || taken == nil {
		return none, saasintegration.ErrActivationConflict
	}
	site, err := s.checkSaaSActiveDomainBaselineTx(ctx, tx, key, resource, spec.Version, spec.Manifest)
	if err != nil {
		return none, err
	}
	if site.Config.String("domains") == spec.Domain {
		return none, saasintegration.ErrActivationConflict
	}
	pending, err := saasSiteAliasPending(ctx, tx, resource)
	if err != nil {
		return none, err
	}
	if pending {
		return none, saasintegration.ErrActivationBusy
	}
	// The pure preflight does not reserve a domain; submission repeats it
	// inside the same transaction that records the original request.
	if err := s.checkSaaSAuthority(ctx, tx, 80, spec.Domain, site.ID, taken); err != nil {
		if errors.Is(err, saasintegration.ErrProvisionConflict) {
			return none, saasintegration.ErrDomainTaken
		}
		return none, err
	}
	return site, nil
}

func (s *Store) readSaaSActiveDomainBaselineTx(ctx context.Context, tx *sql.Tx, key saasintegration.ActivationKey, resource string, version int, manifest string) (model.Resource, error) {
	var none model.Resource
	site, err := s.activationResource(ctx, tx, resource)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return none, saasintegration.ErrActivationMissing
		}
		return none, err
	}
	if site.Revision != version || site.Config.String("saasManagedRevision") != key.Request ||
		!activationDigest.MatchString(site.Config.String("configHash")) || !activationSiteAvailable(site) {
		return none, saasintegration.ErrActivationConflict
	}
	rec, bound, _, err := readActivation(ctx, tx, key)
	if err != nil {
		return none, err
	}
	if bound != resource || rec.State != "recorded" || rec.ResourceVersion != version || rec.Manifest != manifest {
		return none, saasintegration.ErrActivationConflict
	}
	return site, nil
}

func (s *Store) checkSaaSActiveDomainBaselineTx(ctx context.Context, tx *sql.Tx, key saasintegration.ActivationKey, resource string, version int, manifest string) (model.Resource, error) {
	var none model.Resource
	site, err := s.readSaaSActiveDomainBaselineTx(ctx, tx, key, resource, version, manifest)
	if err != nil {
		return none, err
	}
	if err := fenceSaaSDatabaseRecycle(ctx, tx, resource); err != nil {
		return none, err
	}
	for _, check := range []func(context.Context, queryRower, string) (bool, error){activationPending, certificateRenewalPending, sitePolicyPending} {
		pending, err := check(ctx, tx, resource)
		if err != nil {
			return none, err
		}
		if pending {
			return none, saasintegration.ErrActivationBusy
		}
	}
	return site, nil
}
