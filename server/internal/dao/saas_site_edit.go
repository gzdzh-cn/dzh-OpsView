package dao

import (
	"context"
	"errors"

	"opsview/internal/saasintegration"
)

func (s *Store) migrateV24() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, name := range []string{"edit_name", "edit_payload"} {
		var count int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('saas_site_policy_requests') WHERE name=?`, name).Scan(&count); err != nil {
			return err
		}
		if count == 0 {
			if _, err := tx.Exec("ALTER TABLE saas_site_policy_requests ADD COLUMN " + name + " TEXT NOT NULL DEFAULT ''"); err != nil {
				return err
			}
		}
	}
	_, err = tx.Exec(`
CREATE UNIQUE INDEX IF NOT EXISTS saas_pending_edit_name ON saas_site_policy_requests(edit_name) WHERE edit_name<>'' AND result_version=0;
CREATE INDEX IF NOT EXISTS saas_pending_edit_site ON saas_site_policy_requests(resource_id) WHERE edit_name<>'' AND result_version=0;
CREATE TRIGGER IF NOT EXISTS saas_edit_name_insert BEFORE INSERT ON resources WHEN NEW.kind='site' AND EXISTS(
 SELECT 1 FROM saas_site_policy_requests WHERE edit_name=NEW.name AND result_version=0 AND resource_id<>NEW.id
 ) BEGIN SELECT RAISE(ABORT, 'site name reserved by an unresolved SaaS edit'); END;
CREATE TRIGGER IF NOT EXISTS saas_edit_name_update BEFORE UPDATE OF name ON resources WHEN NEW.kind='site' AND EXISTS(
 SELECT 1 FROM saas_site_policy_requests WHERE edit_name=NEW.name AND result_version=0 AND resource_id<>NEW.id
 ) BEGIN SELECT RAISE(ABORT, 'site name reserved by an unresolved SaaS edit'); END;
PRAGMA user_version=24;`)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func fenceSaaSSiteEdit(ctx context.Context, q queryRower, id, ownTask string) error {
	var held bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_site_policy_requests
 WHERE resource_id=? AND edit_name<>'' AND result_version=0 AND task_id<>?)`, id, ownTask).Scan(&held)
	if err != nil {
		return err
	}
	if held {
		return saasintegration.ErrActivationBusy
	}
	return nil
}

func siteEditNameAvailable(ctx context.Context, q queryRower, name, resource string) error {
	var occupied bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM resources WHERE kind='site' AND name=? AND id<>?
 UNION ALL SELECT 1 FROM saas_site_policy_requests WHERE edit_name=? AND result_version=0 AND resource_id<>?)`,
		name, resource, name, resource).Scan(&occupied)
	if err != nil {
		return err
	}
	if occupied {
		return saasintegration.ErrActivationConflict
	}
	return nil
}

func editPreparedOwner(ctx context.Context, q queryRower, key saasintegration.ActivationKey, resource string, version int, domain string) error {
	var owns bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_provisions p
 JOIN tasks t ON t.id=p.task_id AND t.resource_id=p.resource_id AND t.state='succeeded'
 WHERE p.node_id=? AND p.principal=? AND p.site_id=? AND p.resource_id=? AND p.prepared_revision=? AND p.domain=?)`,
		key.Node, key.Principal, key.Site, resource, version, domain).Scan(&owns)
	if err != nil || !owns {
		return errors.Join(saasintegration.ErrActivationConflict, err)
	}
	return nil
}
