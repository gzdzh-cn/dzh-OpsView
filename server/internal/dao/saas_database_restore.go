package dao

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/security"
)

const (
	saasDatabaseRestoreOperation = "dbadmin.saas-restore-job"
	saasDatabasePurgeOperation   = "dbadmin.saas-purge-job"
)

func usesRecycledDatabase(op string) bool {
	return op == saasDatabaseRestoreOperation || op == saasDatabasePurgeOperation
}

func (s *Store) SaaSDedicatedDatabaseRestore(ctx context.Context, key saasintegration.ActivationKey, resource string, instances []string, action string, in *saasintegration.DatabaseRestoreSpec, grant saasintegration.ProvisionGrant, ip string, authorized func() bool) (saasintegration.DatabaseTaskReceipt, error) {
	return s.saasRecycledDatabaseAction(ctx, key, resource, instances, action, saasDatabaseRestoreOperation, in, "", grant, ip, authorized)
}

func (s *Store) SaaSDedicatedDatabasePurge(ctx context.Context, key saasintegration.ActivationKey, resource string, instances []string, action string, in *saasintegration.DatabasePurgeSpec, grant saasintegration.ProvisionGrant, ip string, authorized func() bool) (saasintegration.DatabaseTaskReceipt, error) {
	var spec *saasintegration.DatabaseRestoreSpec
	var token string
	if in != nil && in.Valid() {
		spec, token = &in.DatabaseRestoreSpec, in.Token
	}
	return s.saasRecycledDatabaseAction(ctx, key, resource, instances, action, saasDatabasePurgeOperation, spec, token, grant, ip, authorized)
}

func (s *Store) saasRecycledDatabaseAction(ctx context.Context, key saasintegration.ActivationKey, resource string, instances []string, action, operation string, in *saasintegration.DatabaseRestoreSpec, token string, grant saasintegration.ProvisionGrant, ip string, authorized func() bool) (saasintegration.DatabaseTaskReceipt, error) {
	var none saasintegration.DatabaseTaskReceipt
	if !usesRecycledDatabase(operation) || !key.Valid() || authorized == nil || !authorized() {
		return none, saasintegration.ErrActivationDenied
	}
	var digest string
	if action == "submit" {
		if in == nil || !in.Valid() || key.Request == in.RecycleRequest {
			return none, saasintegration.ErrActivationConflict
		}
		b, _ := json.Marshal(in)
		if operation == saasDatabasePurgeOperation {
			digest = security.Hash(string(b) + ":" + token)
		} else {
			digest = security.Hash(string(b))
		}
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return none, err
	}
	defer tx.Rollback()
	db, err := s.saasDedicatedDatabaseBindingTx(ctx, tx, saasintegration.ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site}, resource, true)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !slices.Contains(instances, db.Config.String("instanceId")) {
		return none, saasintegration.ErrActivationMissing
	}
	if err != nil {
		return none, err
	}
	row, err := saasDatabaseMutationRecord(ctx, tx, key)
	if err == nil {
		if row.operation != operation || row.Site != key.Site || row.siteResource != resource || row.database != db.ID {
			if action == "submit" {
				return none, saasintegration.ErrActivationConflict
			}
			return none, saasintegration.ErrActivationMissing
		}
		switch action {
		case "submit":
			if row.expected != digest {
				return none, saasintegration.ErrActivationConflict
			}
			return row.DatabaseTaskReceipt, nil
		case "status":
			return row.DatabaseTaskReceipt, nil
		case "cancel":
			if err := s.cancelQueuedSaaSTask(ctx, tx, row.Task, db.ID, row.operation, "saas."+databaseTaskScope(operation)+".cancel", row.State, row.started, ip, authorized); err != nil {
				return none, err
			}
			row.State, row.CanCancel = "cancelled", false
			return row.DatabaseTaskReceipt, nil
		case "continue":
			if !row.CanContinue || db.Status != "recycled" || db.Revision != row.BaseVersion {
				return none, saasintegration.ErrActivationConflict
			}
			return s.continueSaaSDatabaseRecycle(ctx, tx, key, row, grant, ip, authorized)
		default:
			return none, saasintegration.ErrActivationConflict
		}
	}
	if !errors.Is(err, saasintegration.ErrActivationMissing) || action != "submit" {
		return none, err
	}
	site, db, err := s.saasDatabaseRecycleAvailable(ctx, tx, key, resource, in.Version, in.Stopped, true)
	if err != nil {
		return none, err
	}
	original, err := saasDatabaseRestoreSource(ctx, tx, key, site.ID, db, in.RecycleRequest, in.ArchiveSHA256)
	if err != nil {
		return none, err
	}
	var proof string
	if operation == saasDatabasePurgeOperation {
		proof, err = saasDatabasePreflightProof(ctx, tx, key, site.ID, db.ID, purgeBaseline(site, db, original), token)
		if err != nil {
			return none, err
		}
	}
	op := model.Operation{Name: operation,
		Resource: model.Resource{ID: db.ID, Name: db.Name, Kind: db.Kind, Revision: db.Revision, Config: model.Config{"instanceId": db.Config.String("instanceId")}},
		Params: model.Config{"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request,
			"siteResource": resource, "siteVersion": site.Revision, "policyVersion": in.Stopped.PolicyVersion, "installedRevision": in.Stopped.Installed,
			"baseline": saasDatabaseRecycleBaselineHash(site, db), "expected": digest, "recycleRequest": original.Request, "recycleTask": original.Task, "recycleArchive": original.Backup.SHA256,
			"saasCertificate": grant.Fingerprint, "saasCertificateExpiry": grant.Expires}}
	if operation == saasDatabasePurgeOperation {
		op.Params["purgeProof"] = proof
		if err := activationWriteOne(tx.ExecContext(ctx, `DELETE FROM saas_database_recycle_preflights WHERE token_hash=? AND expires_at>?`, security.Hash(token), time.Now().Unix())); err != nil {
			return none, err
		}
	}
	task, err := s.enqueueTxWithRecycleHold(tx, op, site.ID, db.ID)
	if err != nil {
		return none, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO saas_database_mutations(node_id,principal,site_id,request_id,site_resource,database_id,task_id,base_version,expected,target,operation)
 VALUES(?,?,?,?,?,?,?,?,?,'',?)`, key.Node, key.Principal, key.Site, key.Request, resource, db.ID, task.ID, db.Revision, digest, op.Name); err != nil {
		return none, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES(?,?,?,?)`, "saas."+databaseTaskScope(operation)+".submit", db.ID, ip, Now()); err != nil {
		return none, err
	}
	if !authorized() {
		return none, saasintegration.ErrActivationDenied
	}
	if err := tx.Commit(); err != nil {
		return none, err
	}
	return saasintegration.DatabaseTaskReceipt{Node: key.Node, Site: key.Site, Request: key.Request, Task: task.ID,
		BaseVersion: db.Revision, Version: db.Revision, State: "queued", CanCancel: true}, nil
}

func saasDatabaseRestoreSource(ctx context.Context, q queryRower, key saasintegration.ActivationKey, site string, db model.Resource, request, digest string) (saasDatabaseMutationRow, error) {
	source := key
	source.Request = request
	if !source.Valid() || source == key || request != db.Config.String("saasRecycleRequest") || !activationDigest.MatchString(digest) {
		return saasDatabaseMutationRow{}, saasintegration.ErrActivationConflict
	}
	row, err := saasDatabaseMutationRecord(ctx, q, source)
	if err != nil {
		return row, err
	}
	if row.operation != saasDatabaseRecycleOperation || row.Site != key.Site || row.siteResource != site || row.database != db.ID ||
		row.State != "succeeded" || row.Version != db.Revision || row.BaseVersion+1 != row.Version || !row.Backup.Valid() || row.Backup.SHA256 != digest {
		return row, saasintegration.ErrActivationConflict
	}
	return row, nil
}

func (s *Store) saasDatabaseRestoreTaskSite(ctx context.Context, tx *sql.Tx, key saasintegration.ActivationKey, row saasDatabaseMutationRow, op model.Operation) (model.Resource, error) {
	p := op.Params
	stopped := saasintegration.SitePolicySpec{ResourceVersion: p.Int("siteVersion"), PolicyVersion: p.Int("policyVersion"), Installed: p.String("installedRevision"), Mode: "disabled"}
	site, db, err := s.saasDatabaseRecycleBaseline(ctx, tx, key, row.siteResource, row.BaseVersion, stopped, true)
	if err != nil {
		return model.Resource{}, err
	}
	if db.ID != row.database || row.expected != p.String("expected") || saasDatabaseRecycleBaselineHash(site, db) != p.String("baseline") ||
		op.Name == saasDatabasePurgeOperation && !activationDigest.MatchString(p.String("purgeProof")) {
		return model.Resource{}, saasintegration.ErrActivationConflict
	}
	original, err := saasDatabaseRestoreSource(ctx, tx, key, site.ID, db, p.String("recycleRequest"), p.String("recycleArchive"))
	if err != nil || original.Task != p.String("recycleTask") {
		return model.Resource{}, saasintegration.ErrActivationConflict
	}
	return site, nil
}

func purgeBaseline(site, db model.Resource, original saasDatabaseMutationRow) string {
	return security.Hash("purge:" + saasDatabaseRecycleBaselineHash(site, db) + ":" + original.Task + ":" + original.Backup.SHA256)
}

func (s *Store) SaaSDatabasePurgeBaseline(ctx context.Context, key saasintegration.ActivationKey, resource string, spec saasintegration.DatabaseRestoreSpec) (site, db model.Resource, source string, artifact *saasintegration.DatabaseArtifact, err error) {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return site, db, "", nil, err
	}
	defer tx.Rollback()
	site, db, err = s.saasDatabaseRecycleAvailable(ctx, tx, key, resource, spec.Version, spec.Stopped, true)
	if err != nil {
		return site, db, "", nil, err
	}
	original, err := saasDatabaseRestoreSource(ctx, tx, key, resource, db, spec.RecycleRequest, spec.ArchiveSHA256)
	if err != nil {
		return site, db, "", nil, err
	}
	return site, db, original.Task, original.Backup, tx.Commit()
}

func (s *Store) IssueSaaSDatabasePurgePreflight(ctx context.Context, key saasintegration.ActivationKey, observedSite, observedDB model.Resource,
	spec saasintegration.DatabaseRestoreSpec, sourceTask, proof string, authorized func() bool) (string, time.Time, error) {
	if !activationDigest.MatchString(proof) || !spec.Valid() || authorized == nil || !authorized() {
		return "", time.Time{}, saasintegration.ErrActivationDenied
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", time.Time{}, err
	}
	defer tx.Rollback()
	site, db, err := s.saasDatabaseRecycleAvailable(ctx, tx, key, observedSite.ID, spec.Version, spec.Stopped, true)
	if err != nil {
		return "", time.Time{}, err
	}
	original, err := saasDatabaseRestoreSource(ctx, tx, key, site.ID, db, spec.RecycleRequest, spec.ArchiveSHA256)
	if err != nil {
		return "", time.Time{}, err
	}
	if original.Task != sourceTask || saasDatabaseRecycleBaselineHash(site, db) != saasDatabaseRecycleBaselineHash(observedSite, observedDB) {
		return "", time.Time{}, saasintegration.ErrActivationConflict
	}
	token, expiry, err := issueSaaSDatabasePreflight(ctx, tx, key, site.ID, db.ID, purgeBaseline(site, db, original), proof)
	if err != nil {
		return "", time.Time{}, err
	}
	if !authorized() {
		return "", time.Time{}, saasintegration.ErrActivationDenied
	}
	return token, expiry, tx.Commit()
}
