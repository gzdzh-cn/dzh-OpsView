package dao

import (
	"context"

	"opsview/internal/saasintegration"
)

// SaaSSiteOperations projects only safe columns from the original receipts.
// Explicit ownership filters also cover sites that were previously enrolled
// with a different machine principal. Never read task payloads or events.
func (s *Store) SaaSSiteOperations(ctx context.Context, key saasintegration.SiteDiagnosticKey) ([]saasintegration.SiteOperation, error) {
	if !key.Valid() {
		return nil, saasintegration.ErrActivationConflict
	}
	rows, err := s.DB.QueryContext(ctx, `
WITH owned(node_id, principal, site_id, resource_id) AS (VALUES (?, ?, ?, ?)),
receipts(request_id, task_id, action) AS (
 SELECT r.request_id,r.task_id,'provision' FROM owned JOIN saas_provisions r USING (node_id,principal,site_id,resource_id)
 UNION ALL
 SELECT r.request_id,r.task_id,CASE WHEN d.task_id IS NULL THEN 'publication' ELSE 'domain_change' END
 FROM owned JOIN saas_activations r USING (node_id,principal,site_id,resource_id) LEFT JOIN saas_domain_switches d ON d.task_id=r.task_id
 UNION ALL
 SELECT r.request_id,r.task_id,CASE WHEN r.installed_revision='' THEN 'certificate_issue'
   WHEN r.import_digest='' THEN 'certificate_renewal' ELSE 'certificate_import' END
 FROM owned JOIN saas_certificates r USING (node_id,principal,site_id,resource_id)
 UNION ALL
 SELECT r.request_id,r.task_id,CASE WHEN r.edit_name='' THEN 'access_policy' ELSE 'site_edit' END
 FROM owned JOIN saas_site_policy_requests r USING (node_id,principal,site_id,resource_id)
 UNION ALL
 SELECT r.request_id,r.task_id,CASE r.operation WHEN 'site.saas-recycle' THEN 'site_recycle' WHEN 'site.saas-recover' THEN 'site_restore' ELSE 'site_source_handoff' END
 FROM owned JOIN saas_site_lifecycle_requests r USING (node_id,principal,site_id,resource_id)
 WHERE r.operation IN ('site.saas-recycle','site.saas-recover','site.saas-source-handoff')
 UNION ALL
 SELECT r.request_id,r.task_id,'release_reclaim' FROM owned JOIN saas_release_reclaims r USING (node_id,principal,site_id,resource_id)
 JOIN tasks t ON t.id=r.task_id AND t.resource_id=r.resource_id AND t.operation='site.saas-release-reclaim'
)
SELECT r.request_id,t.id,r.action,t.state,t.created_at,t.updated_at
FROM receipts r JOIN tasks t ON t.id=r.task_id JOIN owned o ON o.resource_id=t.resource_id
JOIN resources s ON s.id=o.resource_id AND s.kind='site'
ORDER BY t.updated_at DESC,t.rowid DESC LIMIT ?`, key.Node, key.Principal, key.Site, key.Resource, saasintegration.SiteOperationLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]saasintegration.SiteOperation, 0)
	for rows.Next() {
		var row saasintegration.SiteOperation
		if err := rows.Scan(&row.Request, &row.Task, &row.Action, &row.State, &row.CreatedAt, &row.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}
