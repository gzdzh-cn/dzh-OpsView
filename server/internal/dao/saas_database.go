package dao

import (
	"context"
	"database/sql"
	"errors"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

// Resolve the assigned database against the original, successful machine
// provision and independent database binding. A mutable site configuration
// or a matching database name is never sufficient to authorize the resource.
func (s *Store) SaaSDedicatedDatabase(ctx context.Context, key saasintegration.ProvisionKey, resource string) (model.Resource, error) {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return model.Resource{}, err
	}
	defer tx.Rollback()
	if pending, err := databaseMigrationPending(ctx, tx, resource); err != nil {
		return model.Resource{}, err
	} else if pending {
		return model.Resource{}, saasintegration.ErrActivationConflict
	}
	db, err := s.saasDedicatedDatabaseBindingTx(ctx, tx, key, resource, true)
	if err != nil {
		return model.Resource{}, err
	}
	switch db.Status {
	case "ready":
		return db, tx.Commit()
	case "purged":
		// A historical binding survives purge. Only its own successful,
		// exact-revision receipt proves that there is no longer a live DB.
		var verified int
		err = tx.QueryRowContext(ctx, `SELECT 1 FROM saas_database_mutations m
 JOIN tasks t ON t.id=m.task_id AND t.resource_id=m.database_id AND t.operation=m.operation
 WHERE m.node_id=? AND m.principal=? AND m.site_id=? AND m.site_resource=? AND m.database_id=?
 AND m.request_id=? AND m.operation=? AND m.result_version=? AND m.result_version=m.base_version+1 AND t.state='succeeded'`,
			key.Node, key.Principal, key.Site, resource, db.ID, db.Config.String("saasPurgeRequest"), saasDatabasePurgeOperation, db.Revision).Scan(&verified)
		if err == nil {
			return model.Resource{}, sql.ErrNoRows
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return model.Resource{}, err
		}
	}
	return model.Resource{}, saasintegration.ErrActivationConflict
}

func (s *Store) saasDedicatedDatabaseTx(ctx context.Context, tx *sql.Tx, key saasintegration.ProvisionKey, resource string) (model.Resource, error) {
	return s.saasDedicatedDatabaseBindingTx(ctx, tx, key, resource, false)
}

func (s *Store) saasDedicatedDatabaseBindingTx(ctx context.Context, tx queryRower, key saasintegration.ProvisionKey, resource string, recycleHistory bool) (model.Resource, error) {
	var none model.Resource
	if err := fenceSaaSSiteDetached(ctx, tx, resource); err != nil {
		return none, err
	}
	name, user := saasintegration.ProvisionDatabaseNames(key.Site)
	if name == "" || key.Node == "" || key.Principal == "" || resource == "" {
		return none, sql.ErrNoRows
	}
	var database, request, domain, provision string
	err := tx.QueryRowContext(ctx, `SELECT sp.database_id,p.request_id,p.domain,sp.request FROM saas_provisions p
 JOIN site_provisions sp ON sp.site_id=p.resource_id
 JOIN tasks t ON t.id=p.task_id AND t.resource_id=p.resource_id AND t.operation='site.saas-prepare' AND t.state='succeeded'
 WHERE p.resource_id=? AND p.node_id=? AND p.principal=? AND p.site_id=? AND p.prepared_revision>0 AND p.mysql_requested=1`,
		resource, key.Node, key.Principal, key.Site).Scan(&database, &request, &domain, &provision)
	if err != nil {
		return none, err
	}
	var original model.Config
	if err := s.decode(provision, &original); err != nil {
		return none, err
	}
	instance := original.String("saasMySQL")
	site, err := s.activationResource(ctx, tx, resource)
	if err != nil {
		return none, err
	}
	if !(saasintegration.ActivationKey{Node: key.Node, Principal: key.Principal, Site: database, Request: instance}).Valid() || site.Kind != "site" ||
		site.Config.String("databaseId") != database || original.String("saasRequest") != request || original.String("saasNode") != key.Node ||
		original.String("saasPrincipal") != key.Principal || original.String("saasSite") != key.Site {
		return none, saasintegration.ErrActivationConflict
	}
	// A completed domain switch preserves the original provision and database
	// binding. Prove the changed authority using that site's sealed switch
	// receipt. Never take a mutable domain or certificate field at face value.
	if epoch := site.Config.String("saasDomainCertificateRequest"); epoch != "" {
		changeKey := saasintegration.ActivationKey{Node: key.Node, Principal: key.Principal, Site: key.Site, Request: epoch}
		if !changeKey.Valid() {
			return none, saasintegration.ErrActivationConflict
		}
		if _, err := readManagedDomainEpoch(ctx, tx, changeKey, site); err != nil {
			return none, saasintegration.ErrActivationConflict
		}
	} else if site.Config.String("domains") != domain {
		return none, saasintegration.ErrActivationConflict
	}
	var actualInstance, actualName, username string
	var imported bool
	err = tx.QueryRowContext(ctx, `SELECT instance_id,database_name,account_name,imported FROM database_bindings WHERE resource_id=?`,
		database).Scan(&actualInstance, &actualName, &username, &imported)
	if errors.Is(err, sql.ErrNoRows) {
		return none, saasintegration.ErrActivationConflict
	}
	if err != nil {
		return none, err
	}
	var db model.Resource
	var encrypted string
	err = tx.QueryRowContext(ctx, `SELECT id,kind,name,status,config,revision,created_at,updated_at FROM resources WHERE id=? AND kind='database'`, database).
		Scan(&db.ID, &db.Kind, &db.Name, &db.Status, &encrypted, &db.Revision, &db.CreatedAt, &db.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return none, saasintegration.ErrActivationConflict
	}
	if err != nil {
		return none, err
	}
	if err := s.decode(encrypted, &db.Config); err != nil {
		return none, err
	}
	// Only a completed move with a matching task and backup can supersede
	// the original provision. Read this independently of the encrypted resource.
	var moveRequest, moveLabel, newInstance, newName, newAccount string
	var moveVersion int
	err = tx.QueryRowContext(ctx, `SELECT m.request_id,d.target_label,d.target_instance,d.target_name,d.target_account,m.result_version FROM saas_database_moves d
 JOIN saas_database_mutations m ON m.task_id=d.task_id JOIN tasks t ON t.id=d.task_id
 JOIN saas_database_backup_artifacts b ON b.task_id=d.task_id
 WHERE m.node_id=? AND m.principal=? AND m.site_id=? AND m.site_resource=? AND m.database_id=? AND t.resource_id=m.database_id
 AND m.operation=? AND t.operation=m.operation AND t.state='succeeded' AND m.result_version=m.base_version+1
 ORDER BY m.result_version DESC LIMIT 1`, key.Node, key.Principal, key.Site, resource, database, saasDatabaseMigrationOperation).
		Scan(&moveRequest, &moveLabel, &newInstance, &newName, &newAccount, &moveVersion)
	if err == nil {
		expectedName, expectedAccount := saasintegration.MigrationDatabaseNames(key.Site, moveLabel, moveRequest)
		if expectedName == "" || newName != expectedName || newAccount != expectedAccount || moveVersion > db.Revision {
			return none, saasintegration.ErrActivationConflict
		}
		name, user, instance = newName, newAccount, newInstance
	} else if !errors.Is(err, sql.ErrNoRows) {
		return none, err
	}
	if db.Config.String("saasMigrationRequest") != moveRequest || db.Config.String("saasMigrationLabel") != moveLabel {
		return none, saasintegration.ErrActivationConflict
	}
	statusAllowed := db.Status == "ready" || recycleHistory && (db.Status == "recycled" || db.Status == "purged") &&
		(saasintegration.ActivationKey{Node: key.Node, Principal: key.Principal, Site: key.Site, Request: db.Config.String("saasRecycleRequest")}).Valid()
	if db.Status == "purged" && (!(saasintegration.ActivationKey{Node: key.Node, Principal: key.Principal, Site: key.Site, Request: db.Config.String("saasPurgeRequest")}).Valid() ||
		db.Config.String("password") != "") {
		return none, saasintegration.ErrActivationConflict
	}
	if actualInstance != instance || actualName != name || username != user || imported ||
		db.Kind != "database" || db.Name != name || !statusAllowed ||
		db.Config.String("instanceId") != instance || db.Config.String("username") != user || db.Config.Bool("imported") ||
		db.Config.String("source") != "127.0.0.1" || db.Config.Bool("allowRemote") || !db.Config.Bool("managedAccount") {
		return none, saasintegration.ErrActivationConflict
	}
	return db, nil
}
