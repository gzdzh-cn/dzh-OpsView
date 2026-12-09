package dao

import (
	"context"
	"database/sql"
	"errors"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
)

// CheckFreshSaaSHandoffDomains reads the same names and ownership records
// that provisioning and alias changes fence at submission. It writes no
// reservation or preflight token. Callers must not assume names stay free.
func (s *Store) CheckFreshSaaSHandoffDomains(ctx context.Context, key api.ActivationKey, nginx string, revision int,
	m api.HandoffDomainManifest, taken func(model.Config, int, string) (bool, bool)) (string, error) {
	if _, ok := m.Digest(); !ok || !key.Valid() || taken == nil {
		return "", api.ErrActivationConflict
	}
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	return s.checkFreshSaaSHandoffDomainsTx(ctx, tx, key, nginx, revision, m, taken)
}

func (s *Store) checkFreshSaaSHandoffDomainsTx(ctx context.Context, tx *sql.Tx, key api.ActivationKey, nginx string, revision int,
	m api.HandoffDomainManifest, taken func(model.Config, int, string) (bool, bool)) (string, error) {
	inst, err := s.saasProvisionInstance(ctx, tx, nginx, "", revision)
	if err != nil {
		return "", err
	}
	if inst.Config.Int("port") != 80 {
		return "", api.ErrProvisionPreflight
	}
	var uninstalling bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM tasks
 WHERE resource_id=? AND operation='instance.uninstall' AND state IN ('queued','running'))`, inst.ID).Scan(&uninstalling); err != nil {
		return "", err
	}
	if uninstalling {
		return "", api.ErrProvisionPreflight
	}
	owner := api.ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site, Request: key.Request}
	if abandoned, err := isSaaSProvisionAbandoned(ctx, tx, owner); err != nil {
		return "", err
	} else if abandoned {
		return "", api.ErrProvisionAbandoned
	}
	if detached, err := isSaaSSiteDetached(ctx, tx, key.Node, key.Site, ""); err != nil {
		return "", err
	} else if detached {
		return "", api.ErrActivationDenied
	}
	var existing bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_provisions
 WHERE site_id=? OR (node_id=? AND principal=? AND request_id=?)
 UNION ALL SELECT 1 FROM saas_activations
 WHERE site_id=? OR (node_id=? AND principal=? AND request_id=?)
 UNION ALL SELECT 1 FROM saas_target_handoff_domain_claims
 WHERE site_id=? OR (node_id=? AND principal=? AND request_id=?))`, key.Site, key.Node, key.Principal, key.Request,
		key.Site, key.Node, key.Principal, key.Request, key.Site, key.Node, key.Principal, key.Request).Scan(&existing); err != nil {
		return "", err
	}
	if existing {
		return "", api.ErrActivationConflict
	}
	for _, domain := range m.Names() {
		if err := s.checkSaaSAuthority(ctx, tx, inst.Config.Int("port"), domain, "", taken); errors.Is(err, api.ErrProvisionConflict) {
			return domain, api.ErrDomainTaken
		} else if err != nil {
			return "", err
		}
	}
	return "", nil
}
