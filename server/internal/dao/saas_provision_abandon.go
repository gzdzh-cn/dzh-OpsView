package dao

import (
	"context"
	"database/sql"
	"errors"

	api "opsview/internal/saasintegration"
)

func (s *Store) migrateV26() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`CREATE TABLE IF NOT EXISTS saas_provision_abandonments (
 node_id TEXT NOT NULL, principal TEXT NOT NULL, site_id TEXT NOT NULL, request_id TEXT NOT NULL,
 sealed_at TEXT NOT NULL, PRIMARY KEY(node_id,principal,request_id), UNIQUE(node_id,site_id,request_id)
 ); PRAGMA user_version=26;`); err != nil {
		return err
	}
	return tx.Commit()
}

// The receipt is private to the sealing principal, but its write fence is
// also site-scoped. Changing the machine identity must never reopen a late
// submission under an older identity.
func isSaaSProvisionAbandoned(ctx context.Context, q queryRower, key api.ProvisionKey) (bool, error) {
	var sealed bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_provision_abandonments
 WHERE node_id=? AND request_id=? AND (principal=? OR site_id=?))`, key.Node, key.Request, key.Principal, key.Site).Scan(&sealed)
	return sealed, err
}

func readSaaSProvisionAbandonment(ctx context.Context, q queryRower, key api.ProvisionKey) (api.ProvisionAbandonReceipt, error) {
	var saved string
	out := api.ProvisionAbandonReceipt{Node: key.Node, Site: key.Site, Request: key.Request}
	err := q.QueryRowContext(ctx, `SELECT site_id,sealed_at FROM saas_provision_abandonments
 WHERE node_id=? AND principal=? AND request_id=?`, key.Node, key.Principal, key.Request).Scan(&saved, &out.SealedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return out, api.ErrProvisionMissing
	}
	if err != nil {
		return out, err
	}
	if saved != key.Site {
		return out, api.ErrProvisionConflict
	}
	out.State = "abandoned_no_resources"
	return out, nil
}

// Abandon seals an original request only if no site or database could have
// been provisioned. Submission and abandonment share the DAO transaction:
// a delayed PUT cannot start work after this receipt has been committed.
func (s *Store) SaaSProvisionAbandonment(ctx context.Context, key api.ProvisionKey, seal bool, ip string, authorize func() bool) (api.ProvisionAbandonReceipt, error) {
	if !seal {
		out, err := readSaaSProvisionAbandonment(ctx, s.DB, key)
		if errors.Is(err, api.ErrProvisionConflict) {
			return api.ProvisionAbandonReceipt{}, api.ErrProvisionMissing
		}
		return out, err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return api.ProvisionAbandonReceipt{}, err
	}
	defer tx.Rollback()
	if !authorize() {
		return api.ProvisionAbandonReceipt{}, api.ErrProvisionDenied
	}
	out, err := readSaaSProvisionAbandonment(ctx, tx, key)
	if !errors.Is(err, api.ErrProvisionMissing) {
		return out, err
	}
	if sealed, err := isSaaSProvisionAbandoned(ctx, tx, key); err != nil || sealed {
		return out, errors.Join(api.ErrProvisionConflict, err)
	}
	var allocated bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_provisions WHERE site_id=?
 OR (node_id=? AND principal=? AND request_id=?))`, key.Site, key.Node, key.Principal, key.Request).Scan(&allocated); err != nil {
		return out, err
	}
	if allocated {
		return out, api.ErrProvisionConflict
	}
	if detached, err := isSaaSSiteDetached(ctx, tx, key.Node, key.Site, ""); err != nil || detached {
		return out, errors.Join(api.ErrProvisionConflict, err)
	}
	out.SealedAt, out.State = Now(), "abandoned_no_resources"
	if _, err = tx.ExecContext(ctx, `INSERT INTO saas_provision_abandonments VALUES(?,?,?,?,?)`, key.Node, key.Principal, key.Site, key.Request, out.SealedAt); err != nil {
		return out, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES(?,?,?,?)`, "saas.site.provision.abandon:"+key.Principal, key.Site, ip, out.SealedAt); err != nil {
		return out, err
	}
	if !authorize() {
		return out, api.ErrProvisionDenied
	}
	return out, tx.Commit()
}
