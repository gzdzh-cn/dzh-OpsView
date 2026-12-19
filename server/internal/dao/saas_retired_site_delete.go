package dao

import (
	"context"
	"database/sql"
	"errors"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
)

type retiredSiteRecycle struct {
	owner api.ActivationKey
	row   siteLifecycleRow
}

// Resolve the original recycle through both the original provision and the
// current hold. Do not accept a recycle belonging to a different owner or a
// site that participates in a restore, migration, or dedicated database flow.
func retiredSiteRecycleForDelete(ctx context.Context, q queryRower, site model.Resource, allowlist string) (retiredSiteRecycle, error) {
	var result retiredSiteRecycle
	var task, database string
	err := q.QueryRowContext(ctx, `SELECT p.node_id,p.principal,p.site_id,l.request_id,h.recycle_task,h.database_id
 FROM saas_site_lifecycle_holds h LEFT JOIN saas_provisions p ON p.resource_id=h.resource_id
 JOIN saas_site_lifecycle_requests l ON l.task_id=h.recycle_task AND l.resource_id=h.resource_id
 WHERE h.resource_id=? AND h.current_task=h.recycle_task
 AND l.node_id=p.node_id AND l.principal=p.principal AND l.site_id=p.site_id
 AND NOT EXISTS (SELECT 1 FROM saas_site_lifecycle_requests x WHERE x.resource_id=h.resource_id AND x.operation=?)`, site.ID, saasSourceHandoffOperation).
		Scan(&result.owner.Node, &result.owner.Principal, &result.owner.Site, &result.owner.Request, &task, &database)
	if err != nil {
		return result, err
	}
	if database != "" || site.Config.String("databaseId") != "" || site.Config.Bool("saasMySQLMessages") ||
		SitePolicyMode(site) != "disabled" || !api.RetiredSiteOwner(allowlist, result.owner, site.ID) {
		return result, api.ErrActivationConflict
	}
	if err := fenceSaaSDomainSite(ctx, q, site.ID); err != nil {
		return result, err
	}
	if err := fenceSaaSBoundAliases(ctx, q, site.ID); err != nil {
		return result, err
	}
	result.row, err = readSiteLifecycle(ctx, q, result.owner, site.ID, api.SiteRecycleScope)
	if err != nil {
		return result, err
	}
	if result.row.Task != task || result.row.State != "recorded" || result.row.Backup == nil {
		return result, api.ErrActivationConflict
	}
	return result, nil
}

// RetiredSiteDeletion returns a task derived entirely from the original
// recycle. The administrator's request supplies only the selected site.
func (s *Store) RetiredSiteDeletion(ctx context.Context, site model.Resource, allowlist string) (model.Operation, string, error) {
	retired, err := retiredSiteRecycleForDelete(ctx, s.DB, site, allowlist)
	if errors.Is(err, sql.ErrNoRows) {
		if err := fenceSaaSSiteLifecycle(ctx, s.DB, site.ID); err != nil {
			return model.Operation{}, "", err
		}
		return model.Operation{}, "", nil
	}
	if err != nil {
		return model.Operation{}, "", err
	}
	receipt, op, ingress, err := s.ReadSiteLifecycle(ctx, retired.owner, site.ID, api.SiteRecycleScope)
	if err != nil || receipt.State != "recorded" || receipt.Task != retired.row.Task || ingress != retired.row.ingress ||
		receipt.Backup == nil || *receipt.Backup != *retired.row.Backup {
		return model.Operation{}, "", errors.Join(api.ErrActivationConflict, err)
	}
	op.Name = "site.saas-delete-retired"
	op.Params["saasExpectedArchive"] = receipt.Backup.SHA256
	op.Params["saasExpectedTombstone"] = ingress
	return op, retired.row.Task, nil
}

func (s *Store) DeleteRetiredSite(ctx context.Context, site model.Resource, recycleTask, allowlist string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	current, err := s.activationResource(ctx, tx, site.ID)
	if err != nil || current.Revision != site.Revision {
		return errors.Join(ErrRevision, err)
	}
	retired, err := retiredSiteRecycleForDelete(ctx, tx, current, allowlist)
	if err != nil || retired.row.Task != recycleTask {
		return errors.Join(api.ErrActivationConflict, err)
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `DELETE FROM saas_site_lifecycle_holds WHERE resource_id=? AND current_task=? AND current_task=recycle_task`, site.ID, recycleTask)); err != nil {
		return err
	}
	if err := s.deleteResourceTx(tx, site.ID); err != nil {
		return err
	}
	return tx.Commit()
}
