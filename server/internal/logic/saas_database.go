package logic

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"net/netip"
	"slices"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

func (a *App) ReadSaaSDedicatedDatabase(ctx context.Context, key saasintegration.ProvisionKey, resource string, allowedInstances []string, probe bool) (*saasintegration.DedicatedDatabase, error) {
	r, err := a.Store.SaaSDedicatedDatabase(ctx, key, resource)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	instance := r.Config.String("instanceId")
	if !slices.Contains(allowedInstances, instance) {
		return nil, nil
	}
	out := &saasintegration.DedicatedDatabase{Node: key.Node, Site: key.Site, Instance: instance, Name: r.Name, Version: r.Revision, Engine: "mysql", Note: r.Config.String("note")}
	out.Handoff = &saasintegration.MySQLHandoffSourceInfo{Resource: r.ID, Messages: r.Config.Bool("saasMySQLMessages"),
		Preparation: saasintegration.MySQLHandoffPreparation{
			Charset: r.Config.String("encoding"), Collation: r.Config.String("collation"), Privilege: r.Config.String("privilege"),
		}}

	if !probe {
		return out, nil
	}
	if a.Executor == nil {
		return nil, errors.New("database executor unavailable")
	}
	execution, err := a.Executor.Execute(ctx, model.Operation{Name: "dbadmin.saas-connection", Resource: r, Params: model.Config{"saasSite": key.Site}}, func(string) {})
	if err != nil {
		return nil, err
	}
	if execution.String("connection") == "drift" {
		return nil, saasintegration.ErrActivationConflict
	}
	last, err := a.Store.SaaSDedicatedDatabase(ctx, key, resource)
	if err != nil || last.ID != r.ID || last.Revision != r.Revision || last.Config.String("instanceId") != instance {
		return nil, saasintegration.ErrActivationConflict
	}
	out.Connection = execution.String("connection")
	out.Privilege = execution.String("privilege")
	return out, nil
}

func (a *App) SetSaaSDatabaseGrantPolicy(path string) {
	if path == "" {
		a.saasDatabaseGrantPolicy.Store(nil)
		return
	}
	a.saasDatabaseGrantPolicy.Store(&path)
}

func (a *App) SetSaaSDatabaseRotationPolicy(path string) {
	if path == "" {
		a.saasDatabaseRotationPolicy.Store(nil)
		return
	}
	a.saasDatabaseRotationPolicy.Store(&path)
}

func (a *App) SetSaaSDatabaseBackupPolicy(path string) {
	if path == "" {
		a.saasDatabaseBackupPolicy.Store(nil)
		return
	}
	a.saasDatabaseBackupPolicy.Store(&path)
}

func (a *App) SetSaaSDatabaseRecyclePolicy(path string, addresses []netip.Addr) {
	if path == "" || len(addresses) == 0 {
		a.saasDatabaseRecyclePolicy.Store(nil)
		return
	}
	a.saasDatabaseRecyclePolicy.Store(&saasActivationPolicy{Allowlist: path, Addresses: slices.Clone(addresses)})
}

func (a *App) PreflightSaaSDatabaseRecycle(ctx context.Context, key saasintegration.ActivationKey, resource string, instances []string,
	spec saasintegration.DatabaseRecyclePreviewSpec, grant saasintegration.ProvisionGrant, authorize func() bool) (saasintegration.DatabaseRecyclePreview, error) {
	var none saasintegration.DatabaseRecyclePreview
	policy := a.saasDatabaseRecyclePolicy.Load()
	if policy == nil || authorize == nil || !authorize() || !spec.Valid() || a.Executor == nil {
		return none, saasintegration.ErrActivationDenied
	}
	site, db, err := a.Store.SaaSDatabaseRecycleBaseline(ctx, key, resource, spec.Version, spec.Stopped)
	if err != nil {
		return none, err
	}
	instance := db.Config.String("instanceId")
	if !slices.Contains(instances, instance) {
		return none, saasintegration.ErrActivationMissing
	}
	authorized := func() bool {
		return ctx.Err() == nil && a.saasDatabaseRecyclePolicy.Load() == policy && authorize() &&
			saasintegration.AuthorizeDatabaseMutation(policy.Allowlist, key, resource, site.Config.String("domains"), instance, saasintegration.DatabaseRecycleScope, grant)
	}
	if !authorized() {
		return none, saasintegration.ErrActivationDenied
	}
	out, err := a.Executor.Execute(ctx, model.Operation{Name: "dbadmin.saas-recycle-preflight", Resource: db, Params: model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request,
		"stoppedSite": site, "saasNodeAddresses": policy.Addresses,
	}}, func(string) {})
	if !authorized() {
		return none, saasintegration.ErrActivationDenied
	}
	if err != nil || out.String("state") != "ready" {
		return none, saasintegration.ErrActivationConflict
	}
	token, expiry, err := a.Store.IssueSaaSDatabaseRecyclePreflight(ctx, key, site, db, out.String("proof"), authorized)
	if err != nil {
		return none, err
	}
	return saasintegration.DatabaseRecyclePreview{Node: key.Node, Site: key.Site, Request: key.Request, DatabaseName: db.Name,
		DatabaseRecyclePreviewSpec: spec, Token: token, ExpiresAt: expiry.Format(time.RFC3339)}, nil
}

func (a *App) SetSaaSDatabaseRestorePolicy(path string, addresses []netip.Addr) {
	if path == "" {
		a.saasDatabaseRestorePolicy.Store(nil)
		return
	}
	a.saasDatabaseRestorePolicy.Store(&saasActivationPolicy{Allowlist: path, Addresses: slices.Clone(addresses)})
}

func (a *App) SetSaaSDatabasePurgePolicy(path string, addresses []netip.Addr) {
	if path == "" || len(addresses) == 0 {
		a.saasDatabasePurgePolicy.Store(nil)
		return
	}
	a.saasDatabasePurgePolicy.Store(&saasActivationPolicy{Allowlist: path, Addresses: slices.Clone(addresses)})
}

func (a *App) PreflightSaaSDatabasePurge(ctx context.Context, key saasintegration.ActivationKey, resource string, instances []string,
	spec saasintegration.DatabaseRestoreSpec, grant saasintegration.ProvisionGrant, authorize func() bool) (saasintegration.DatabasePurgePreview, error) {
	var none saasintegration.DatabasePurgePreview
	policy := a.saasDatabasePurgePolicy.Load()
	if policy == nil || authorize == nil || !authorize() || !spec.Valid() || a.Executor == nil {
		return none, saasintegration.ErrActivationDenied
	}
	site, db, source, artifact, err := a.Store.SaaSDatabasePurgeBaseline(ctx, key, resource, spec)
	if err != nil {
		return none, err
	}
	instance := db.Config.String("instanceId")
	if !slices.Contains(instances, instance) {
		return none, saasintegration.ErrActivationMissing
	}
	authorized := func() bool {
		return ctx.Err() == nil && a.saasDatabasePurgePolicy.Load() == policy && authorize() &&
			saasintegration.AuthorizeDatabaseMutation(policy.Allowlist, key, resource, site.Config.String("domains"), instance, saasintegration.DatabasePurgeScope, grant)
	}
	if !authorized() {
		return none, saasintegration.ErrActivationDenied
	}
	out, err := a.Executor.Execute(ctx, model.Operation{Name: "dbadmin.saas-purge-preflight", Resource: db, Params: model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request,
		"stoppedSite": site, "saasNodeAddresses": policy.Addresses, "recycleTask": source, "recycleRequest": spec.RecycleRequest, "recycleArchive": spec.ArchiveSHA256,
	}}, func(string) {})
	if !authorized() {
		return none, saasintegration.ErrActivationDenied
	}
	if err != nil || out.String("state") != "ready" {
		return none, saasintegration.ErrActivationConflict
	}
	token, expiry, err := a.Store.IssueSaaSDatabasePurgePreflight(ctx, key, site, db, spec, source, out.String("proof"), authorized)
	if err != nil {
		return none, err
	}
	return saasintegration.DatabasePurgePreview{Node: key.Node, Site: key.Site, Request: key.Request, DatabaseName: db.Name, DatabaseRestoreSpec: spec,
		Backup: *artifact, RemoveRecycleArchive: true, RemoveDedicatedAccount: true, Token: token, ExpiresAt: expiry.Format(time.RFC3339)}, nil
}

func (a *App) SetSaaSDatabaseMigrationPolicy(path string, addresses []netip.Addr) {
	if path == "" || len(addresses) == 0 {
		a.saasDatabaseMigrationPolicy.Store(nil)
		return
	}
	a.saasDatabaseMigrationPolicy.Store(&saasActivationPolicy{Allowlist: path, Addresses: slices.Clone(addresses)})
}

func (a *App) PreflightSaaSDatabaseMigration(ctx context.Context, key saasintegration.ActivationKey, resource string, instances []string,
	spec saasintegration.DatabaseMigrationPreviewSpec, grant saasintegration.ProvisionGrant, authorize func() bool) (saasintegration.DatabaseMigrationPreview, error) {
	var none saasintegration.DatabaseMigrationPreview
	policy := a.saasDatabaseMigrationPolicy.Load()
	if policy == nil || authorize == nil || !authorize() || !spec.Valid(key.Site, key.Request) || a.Executor == nil {
		return none, saasintegration.ErrActivationDenied
	}
	site, db, baseline, err := a.Store.SaaSDatabaseMigrationBaseline(ctx, key, resource, spec, instances)
	if err != nil {
		return none, err
	}
	source := db.Config.String("instanceId")
	authorized := func() bool {
		return ctx.Err() == nil && a.saasDatabaseMigrationPolicy.Load() == policy && authorize() &&
			saasintegration.AuthorizeDatabaseMutation(policy.Allowlist, key, resource, site.Config.String("domains"), source, saasintegration.DatabaseMigrationScope, grant) &&
			saasintegration.AuthorizeDatabaseMutation(policy.Allowlist, key, resource, site.Config.String("domains"), spec.TargetInstance, saasintegration.DatabaseMigrationScope, grant)
	}
	if !authorized() {
		return none, saasintegration.ErrActivationDenied
	}
	out, err := a.Executor.Execute(ctx, model.Operation{Name: "dbadmin.saas-migrate-preflight", Resource: db, Params: model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request,
		"stoppedSite": site, "saasNodeAddresses": policy.Addresses, "targetInstance": spec.TargetInstance, "targetLabel": spec.TargetLabel,
	}}, func(string) {})
	if !authorized() {
		return none, saasintegration.ErrActivationDenied
	}
	if err != nil || out.String("state") != "ready" {
		return none, saasintegration.ErrActivationConflict
	}
	token, expiry, err := a.Store.IssueSaaSDatabaseMigrationPreflight(ctx, key, resource, spec, instances, baseline, out.String("proof"), authorized)
	if err != nil {
		return none, err
	}
	name, _ := saasintegration.MigrationDatabaseNames(key.Site, spec.TargetLabel, key.Request)
	return saasintegration.DatabaseMigrationPreview{Node: key.Node, Site: key.Site, Request: key.Request, SourceInstance: source,
		SourceName: db.Name, TargetName: name, DatabaseMigrationPreviewSpec: spec, Token: token, ExpiresAt: expiry.Format(time.RFC3339)}, nil
}

func (a *App) SetSaaSDatabaseMigrationCleanupPolicy(path string, addresses []netip.Addr) {
	if path == "" || len(addresses) == 0 {
		a.saasDatabaseMigrationCleanupPolicy.Store(nil)
		return
	}
	a.saasDatabaseMigrationCleanupPolicy.Store(&saasActivationPolicy{Allowlist: path, Addresses: slices.Clone(addresses)})
}

func (a *App) PreflightSaaSDatabaseMigrationCleanup(ctx context.Context, key saasintegration.ActivationKey, resource string, instances []string,
	spec saasintegration.DatabaseMigrationCleanupPreviewSpec, grant saasintegration.ProvisionGrant, authorize func() bool) (saasintegration.DatabaseMigrationCleanupPreview, error) {
	var none saasintegration.DatabaseMigrationCleanupPreview
	policy := a.saasDatabaseMigrationCleanupPolicy.Load()
	if policy == nil || authorize == nil || !authorize() || !spec.Valid(key.Request) || a.Executor == nil {
		return none, saasintegration.ErrActivationDenied
	}
	site, db, src, err := a.Store.SaaSMigrationCleanupBaseline(ctx, key, resource, spec, instances)
	if err != nil {
		return none, err
	}
	authorized := func() bool {
		return ctx.Err() == nil && a.saasDatabaseMigrationCleanupPolicy.Load() == policy && authorize() &&
			saasintegration.AuthorizeDatabaseMutation(policy.Allowlist, key, resource, site.Config.String("domains"), src.Instance, saasintegration.DatabaseMigrationCleanupScope, grant) &&
			saasintegration.AuthorizeDatabaseMutation(policy.Allowlist, key, resource, site.Config.String("domains"), src.ActiveInstance, saasintegration.DatabaseMigrationCleanupScope, grant)
	}
	if !authorized() {
		return none, saasintegration.ErrActivationDenied
	}
	out, err := a.Executor.Execute(ctx, model.Operation{Name: "dbadmin.saas-migrate-cleanup-preflight", Resource: db, Params: model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request,
		"stoppedSite": site, "saasNodeAddresses": policy.Addresses, "moveTask": src.Task, "moveRequest": src.Request, "moveArchive": spec.ArchiveSHA256,
	}}, func(string) {})
	if !authorized() {
		return none, saasintegration.ErrActivationDenied
	}
	if err != nil || out.String("state") != "ready" {
		return none, saasintegration.ErrActivationConflict
	}
	token, expiry, err := a.Store.IssueSaaSMigrationCleanupPreflight(ctx, key, resource, spec, instances, site, db, src, out.String("proof"), authorized)
	if err != nil {
		return none, err
	}
	return saasintegration.DatabaseMigrationCleanupPreview{Node: key.Node, Site: key.Site, Request: key.Request, SourceInstance: src.Instance,
		SourceName: src.Name, ActiveInstance: src.ActiveInstance, Backup: src.Backup, DatabaseMigrationCleanupPreviewSpec: spec, Token: token, ExpiresAt: expiry.Format(time.RFC3339)}, nil
}

func (a *App) runSaaSDatabaseMutation(ctx context.Context, task model.Task, op model.Operation, emit func(string)) {
	p := op.Params
	key := saasintegration.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	currentPolicy := &a.saasDatabaseGrantPolicy
	scope, executor, code := saasintegration.DatabaseGrantScope, "dbadmin.saas-grant", "DATABASE_GRANT_"
	rotation := op.Name == "dbadmin.saas-rotate-job"
	backup := op.Name == "dbadmin.saas-backup-job"
	recycle := op.Name == "dbadmin.saas-recycle-job"
	restore := op.Name == "dbadmin.saas-restore-job"
	purge := op.Name == "dbadmin.saas-purge-job"
	migration := op.Name == "dbadmin.saas-migrate-job"
	cleanup := op.Name == "dbadmin.saas-migrate-cleanup-job"
	stoppedPolicy := &a.saasDatabaseRecyclePolicy
	if rotation {
		currentPolicy = &a.saasDatabaseRotationPolicy
		scope, executor, code = saasintegration.DatabaseRotationScope, "dbadmin.saas-rotate", "DATABASE_ROTATION_"
	} else if backup {
		currentPolicy = &a.saasDatabaseBackupPolicy
		scope, executor, code = saasintegration.DatabaseBackupScope, "dbadmin.saas-backup", "DATABASE_BACKUP_"
	} else if recycle {
		scope, executor, code = saasintegration.DatabaseRecycleScope, "dbadmin.saas-recycle", "DATABASE_RECYCLE_"
	} else if restore {
		stoppedPolicy = &a.saasDatabaseRestorePolicy
		scope, executor, code = saasintegration.DatabaseRestoreScope, "dbadmin.saas-restore", "DATABASE_RESTORE_"
	} else if purge {
		stoppedPolicy = &a.saasDatabasePurgePolicy
		scope, executor, code = saasintegration.DatabasePurgeScope, "dbadmin.saas-purge", "DATABASE_PURGE_"
	} else if migration {
		stoppedPolicy = &a.saasDatabaseMigrationPolicy
		scope, executor, code = saasintegration.DatabaseMigrationScope, "dbadmin.saas-migrate", "DATABASE_MIGRATION_"
	} else if cleanup {
		stoppedPolicy = &a.saasDatabaseMigrationCleanupPolicy
		scope, executor, code = saasintegration.DatabaseMigrationCleanupScope, "dbadmin.saas-migrate-cleanup", "DATABASE_MIGRATION_CLEANUP_"
	}
	policy := currentPolicy.Load()
	ingressPolicy := stoppedPolicy.Load()
	grant := saasintegration.ProvisionGrant{Fingerprint: p.String("saasCertificate"), Expires: int64(p.Int("saasCertificateExpiry"))}
	resource := p.String("siteResource")
	finish := func(state, reason string) {
		save, cancel := context.WithTimeout(context.WithoutCancel(ctx), 4*time.Second)
		defer cancel()
		if err := a.Store.FinishSaaSDatabaseMutation(save, task.ID, op.Name, state, reason); err != nil {
			log.Printf("SaaS database mutation receipt pending task=%s: %v", task.ID, err)
		}
		emit(reason)
	}
	site, err := a.Store.ResourceContext(ctx, resource)
	if err != nil || site.Kind != "site" {
		finish("interrupted", code+"BASELINE_CHANGED")
		return
	}
	authorized := func() bool {
		if recycle || restore || purge || migration || cleanup {
			return ctx.Err() == nil && ingressPolicy != nil && stoppedPolicy.Load() == ingressPolicy &&
				saasintegration.AuthorizeDatabaseMutation(ingressPolicy.Allowlist, key, resource, site.Config.String("domains"), op.Resource.Config.String("instanceId"), scope, grant) &&
				(!migration || saasintegration.AuthorizeDatabaseMutation(ingressPolicy.Allowlist, key, resource, site.Config.String("domains"), p.String("targetInstance"), scope, grant)) &&
				(!cleanup || saasintegration.AuthorizeDatabaseMutation(ingressPolicy.Allowlist, key, resource, site.Config.String("domains"), p.String("sourceInstance"), scope, grant))
		}
		return ctx.Err() == nil && policy != nil && currentPolicy.Load() == policy &&
			saasintegration.AuthorizeDatabaseMutation(*policy, key, resource, site.Config.String("domains"), op.Resource.Config.String("instanceId"), scope, grant)
	}
	if !authorized() || a.Executor == nil {
		finish("interrupted", "AUTHORIZATION_CHANGED")
		return
	}
	db, err := a.Store.CheckSaaSDatabaseMutation(ctx, task, op, key)
	if err != nil {
		finish("interrupted", code+"BASELINE_CHANGED")
		return
	}
	params := p
	if rotation {
		password, err := a.Store.SaaSDatabaseRotationSecret(ctx, task.ID)
		if err != nil {
			finish("interrupted", code+"RESULT_UNCONFIRMED")
			return
		}
		params = model.Config{"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request, "siteResource": resource, "candidate": password}
	}
	limit := 45 * time.Second
	if backup || recycle || restore || purge || migration || cleanup {
		limit = 10 * time.Minute
		params["task"] = task.ID
	}
	if recycle || restore || purge || migration || cleanup {
		params["stoppedSite"] = site
		params["saasNodeAddresses"] = ingressPolicy.Addresses
	}
	run, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(250 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-run.Done():
				return
			case <-t.C:
				if !authorized() {
					cancel()
					return
				}
			}
		}
	}()
	out, err := a.Executor.Execute(run, model.Operation{Name: executor, Resource: db, Params: params}, emit)
	stopped := run.Err() != nil
	cancel()
	<-done
	if !authorized() {
		finish("interrupted", "AUTHORIZATION_CHANGED")
		return
	}
	if stopped || err != nil {
		finish("interrupted", code+"RESULT_UNCONFIRMED")
		return
	}
	if out.String("state") == "blocked" && out.String("blocker") == code+"BASELINE_CHANGED" {
		finish("failed", code+"BASELINE_CHANGED")
		return
	}
	var artifact *saasintegration.DatabaseArtifact
	if backup || recycle || migration {
		artifact = &saasintegration.DatabaseArtifact{SHA256: out.String("sha256"), Bytes: int64(out.Int("bytes")), CreatedAt: out.String("created_at")}
	}
	if cleanup {
		if err := a.Store.CompleteSaaSMigrationCleanup(ctx, task, op, key, out, authorized); err != nil {
			finish("interrupted", code+"RESULT_UNCONFIRMED")
		}
		return
	}
	if migration {
		if err := a.Store.CompleteSaaSDatabaseMigration(ctx, task, op, key, out, artifact, authorized); err != nil {
			finish("interrupted", code+"RESULT_UNCONFIRMED")
		}
		return
	}
	if out.String("state") != "ready" || out.String("request_id") != key.Request ||
		a.Store.CompleteSaaSDatabaseMutation(ctx, task, op, key, out.String("privilege"), artifact, authorized) != nil {
		finish("interrupted", code+"RESULT_UNCONFIRMED")
	}
}
