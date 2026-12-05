package dao

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	api "opsview/internal/saasintegration"
	"opsview/internal/security"
)

func (s *Store) migrateV27() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`
CREATE TABLE IF NOT EXISTS saas_target_handoffs (
  node_id TEXT NOT NULL, principal TEXT NOT NULL, site_id TEXT NOT NULL, request_id TEXT NOT NULL,
  resource_id TEXT NOT NULL UNIQUE, receipt_id TEXT NOT NULL UNIQUE,
  binding TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('reserved','staged','activated')),
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  PRIMARY KEY(node_id,principal,request_id)
);
PRAGMA user_version=27;`)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) migrateV29() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`
CREATE TABLE IF NOT EXISTS saas_target_handoff_databases (
  receipt_id TEXT PRIMARY KEY REFERENCES saas_target_handoffs(receipt_id),
  database_id TEXT NOT NULL UNIQUE,
  database_version INTEGER NOT NULL CHECK(database_version>0)
);
PRAGMA user_version=29;`)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func readTargetHandoff(ctx context.Context, q queryRower, key api.ActivationKey, resource string) (api.TargetHandoffReceipt, api.SaaSTargetHandoffBinding, error) {
	var binding api.SaaSTargetHandoffBinding
	receipt := api.TargetHandoffReceipt{Node: key.Node, Site: key.Site, Request: key.Request}
	var raw, database string
	var version int
	err := q.QueryRowContext(ctx, `SELECT h.receipt_id,h.state,h.binding,COALESCE(d.database_id,''),COALESCE(d.database_version,0)
 FROM saas_target_handoffs h LEFT JOIN saas_target_handoff_databases d ON d.receipt_id=h.receipt_id
 WHERE h.node_id=? AND h.principal=? AND h.site_id=? AND h.request_id=? AND h.resource_id=?`,
		key.Node, key.Principal, key.Site, key.Request, resource).Scan(&receipt.Receipt, &receipt.State, &raw, &database, &version)
	if errors.Is(err, sql.ErrNoRows) {
		return api.TargetHandoffReceipt{}, binding, api.ErrActivationMissing
	}
	if err != nil {
		return api.TargetHandoffReceipt{}, binding, err
	}
	if err := json.Unmarshal([]byte(raw), &binding); err != nil || !binding.For(key, resource) ||
		database != binding.Database || version != binding.DatabaseVersion {
		return api.TargetHandoffReceipt{}, api.SaaSTargetHandoffBinding{}, api.ErrActivationConflict
	}
	proof := binding.Stage()
	receipt.ResourceVersion, receipt.Bytes, receipt.SHA256 = binding.Version, proof.Bytes, proof.SHA256
	receipt.MySQLDumpSHA256, receipt.MySQLContentSHA256, receipt.MySQLInstance = proof.MySQLDumpSHA256, proof.MySQLContentSHA256, binding.MySQL.Database.TargetServer
	return receipt, binding, nil
}

func (s *Store) TargetHandoff(ctx context.Context, key api.ActivationKey, resource string) (api.TargetHandoffReceipt, api.SaaSTargetHandoffBinding, error) {
	if !key.Valid() {
		return api.TargetHandoffReceipt{}, api.SaaSTargetHandoffBinding{}, api.ErrActivationMissing
	}
	return readTargetHandoff(ctx, s.DB, key, resource)
}

// TargetHandoffBinding takes the internal resource and ingress fingerprint from
// the original machine-owned preparation, never from transfer input.
func (s *Store) TargetHandoffBinding(ctx context.Context, key api.ActivationKey, resource string, version int, attest api.HandoffAttestation) (api.SaaSTargetHandoffBinding, error) {
	return s.targetHandoffBinding(ctx, s.DB, key, resource, api.SaaSTargetHandoffBinding{Version: version, Attestation: attest})
}

// TargetMySQLHandoffBinding is internal. Resolve the dedicated target from
// the original provision and the independently registered database binding.
// The source proof never specifies a target database or credentials.
func (s *Store) TargetMySQLHandoffBinding(ctx context.Context, key api.ActivationKey, resource string, version int, attest api.MySQLHandoffAttestation) (api.SaaSTargetHandoffBinding, error) {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return api.SaaSTargetHandoffBinding{}, err
	}
	defer tx.Rollback()
	return s.targetHandoffBinding(ctx, tx, key, resource, api.SaaSTargetHandoffBinding{Version: version, MySQL: attest})
}

func (s *Store) targetHandoffBinding(ctx context.Context, q queryRower, key api.ActivationKey, resource string, spec api.SaaSTargetHandoffBinding) (api.SaaSTargetHandoffBinding, error) {
	var none api.SaaSTargetHandoffBinding
	if spec.IsDomainGroup() {
		tx, ok := q.(*sql.Tx)
		if !ok {
			return none, api.ErrActivationConflict
		}
		current, err := s.targetDomainPayload(ctx, tx, key, func(api.TargetHandoffDomainInput, api.ProvisionSpec) bool { return true })
		if err != nil || current.Binding != spec || current.Binding.Resource != resource {
			return none, errors.Join(err, api.ErrActivationConflict)
		}
		return current.Binding, nil
	}
	if err := fenceSaaSDomainPreparation(ctx, q, resource); err != nil {
		return none, err
	}

	var domain, provision string
	var prepared int
	var withDatabase bool
	err := q.QueryRowContext(ctx, `SELECT p.domain,p.prepared_revision,p.mysql_requested,p.request_id FROM saas_provisions p
 JOIN tasks t ON t.id=p.task_id AND t.resource_id=p.resource_id AND t.operation='site.saas-prepare' AND t.state='succeeded'
 WHERE p.node_id=? AND p.principal=? AND p.site_id=? AND p.resource_id=?`, key.Node, key.Principal, key.Site, resource).
		Scan(&domain, &prepared, &withDatabase, &provision)
	if errors.Is(err, sql.ErrNoRows) {
		return none, api.ErrActivationMissing
	}
	if err != nil {
		return none, err
	}
	site, err := s.activationResource(ctx, q, resource)
	if err != nil {
		return none, err
	}
	if site.Kind != "site" || site.Revision != spec.Version || prepared <= 0 || prepared > spec.Version ||
		withDatabase != spec.IsMySQL() || site.Status != "stopped" || !site.Config.Bool("disabled") || !activationSiteAvailable(site) ||
		site.Config.String("domains") != domain || site.Config.String("saasManagedRevision") != "" ||
		site.Config.Bool("saasMySQLMessages") != spec.MySQL.Database.Messages {
		return none, api.ErrActivationConflict
	}
	binding := api.SaaSTargetHandoffBinding{Attestation: spec.Attestation, MySQL: spec.MySQL, Principal: key.Principal, Resource: resource,
		Version: spec.Version, Ingress: site.Config.String("configHash")}
	if spec.IsMySQL() {
		if provision != key.Request || site.Config.String("saasMySQLTargetRequest") != key.Request || !site.Config.Bool("tls") {
			return none, api.ErrActivationConflict
		}
		owner := api.ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site}
		db, err := s.saasDedicatedDatabaseBindingTx(ctx, q, owner, resource, false)
		if err != nil || db.Config.String("instanceId") != spec.MySQL.Database.TargetServer ||
			db.Config.String("saasMySQLTargetRequest") != key.Request || db.Config.String("privilege") != spec.MySQL.Database.Privilege ||
			db.Config.String("encoding") != spec.MySQL.Database.Charset || db.Config.String("collation") != spec.MySQL.Database.Collation ||
			db.Config.Bool("saasMySQLMessages") != spec.MySQL.Database.Messages {
			return none, errors.Join(api.ErrActivationConflict, err)
		}
		if pending, err := databaseMigrationPending(ctx, q, resource); err != nil {
			return none, err
		} else if pending {
			return none, api.ErrActivationBusy
		}
		if pending, err := databaseMutationPending(ctx, q, db.ID); err != nil {
			return none, err
		} else if pending {
			return none, api.ErrActivationBusy
		}
		binding.Database, binding.DatabaseVersion = db.ID, db.Revision
	} else if site.Config.String("databaseId") != "" {
		return none, api.ErrActivationConflict
	}
	if !binding.For(key, resource) {
		return none, api.ErrActivationConflict
	}
	return binding, nil
}

func (s *Store) ReserveTargetHandoff(ctx context.Context, key api.ActivationKey, binding api.SaaSTargetHandoffBinding, ip string, authorize func() bool) (api.TargetHandoffReceipt, error) {
	var none api.TargetHandoffReceipt
	resource := binding.Resource
	if authorize == nil || !authorize() {
		return none, api.ErrActivationDenied
	}
	if !binding.For(key, resource) {
		return none, api.ErrActivationConflict
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return none, err
	}
	defer tx.Rollback()
	previous, old, err := readTargetHandoff(ctx, tx, key, resource)
	if err == nil {
		if old != binding {
			return none, api.ErrActivationConflict
		}
		return previous, nil
	}
	if !errors.Is(err, api.ErrActivationMissing) {
		return none, err
	}
	current, err := s.targetHandoffBinding(ctx, tx, key, resource, binding)
	if err != nil {
		return none, err
	}
	if current != binding {
		return none, api.ErrActivationConflict
	}
	for _, id := range []string{resource, binding.Database} {
		if id == "" {
			continue
		}
		for _, fence := range []func(context.Context, queryRower, string) error{fenceSaaSSiteDetached, fenceSaaSSiteLifecycle, fenceSaaSDatabaseRecycle} {
			if err := fence(ctx, tx, id); err != nil {
				return none, err
			}
		}
		if err := fenceSaaSDomainSiteExceptPreparation(ctx, tx, id, binding.IsDomainGroup()); err != nil {
			return none, err
		}
	}
	var blocked bool
	if err := tx.QueryRowContext(ctx, `SELECT
 EXISTS(SELECT 1 FROM task_resource_locks l JOIN tasks t ON t.id=l.task_id WHERE l.resource_key IN (?,?) AND t.state IN ('queued','running'))
 OR EXISTS(SELECT 1 FROM tasks WHERE resource_id IN (?,?) AND state IN ('queued','running','interrupted'))
 OR EXISTS(SELECT 1 FROM saas_activations WHERE resource_id=?)
 OR EXISTS(SELECT 1 FROM saas_target_handoffs WHERE node_id=? AND principal=? AND request_id=? OR resource_id=?)`,
		resource, binding.Database, resource, binding.Database, resource, key.Node, key.Principal, key.Request, resource).Scan(&blocked); err != nil {
		return none, err
	}
	if blocked {
		return none, api.ErrActivationBusy
	}
	raw, err := json.Marshal(binding)
	if err != nil {
		return none, err
	}
	id, now := security.ID(), Now()
	if _, err := tx.ExecContext(ctx, `INSERT INTO saas_target_handoffs VALUES(?,?,?,?,?,?,?,'reserved',?,?)`,
		key.Node, key.Principal, key.Site, key.Request, resource, id, string(raw), now, now); err != nil {
		return none, err
	}
	if binding.IsMySQL() {
		if _, err := tx.ExecContext(ctx, `INSERT INTO saas_target_handoff_databases VALUES(?,?,?)`, id, binding.Database, binding.DatabaseVersion); err != nil {
			return none, err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES('saas.site.handoff.target.reserve',?,?,?)`, resource, ip, now); err != nil {
		return none, err
	}
	if !authorize() {
		return none, api.ErrActivationDenied
	}
	receipt, _, err := readTargetHandoff(ctx, tx, key, resource)
	if err != nil {
		return none, err
	}
	return receipt, tx.Commit()
}

// Record only after the private executor checks the immutable ciphertext and
// the actual stopped site. Lost responses are reconciled against the same hold.
func (s *Store) RecordTargetHandoff(ctx context.Context, key api.ActivationKey, binding api.SaaSTargetHandoffBinding, proof api.SaaSTargetHandoffStage, ip string, authorize func() bool) (api.TargetHandoffReceipt, error) {
	var none api.TargetHandoffReceipt
	if authorize == nil || !authorize() {
		return none, api.ErrActivationDenied
	}
	if !binding.For(key, binding.Resource) || proof != binding.Stage() {
		return none, api.ErrActivationConflict
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return none, err
	}
	defer tx.Rollback()
	receipt, old, err := readTargetHandoff(ctx, tx, key, binding.Resource)
	if err != nil {
		return none, err
	}
	if old != binding || receipt.State == "activated" {
		return none, api.ErrActivationConflict
	}
	current, err := s.targetHandoffBinding(ctx, tx, key, binding.Resource, binding)
	if err != nil {
		return none, err
	}
	if current != old {
		return none, api.ErrActivationConflict
	}
	if receipt.State == "staged" {
		return receipt, nil
	}
	now := Now()
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_target_handoffs SET state='staged',updated_at=?
 WHERE receipt_id=? AND state='reserved'`, now, receipt.Receipt)); err != nil {
		return none, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES('saas.site.handoff.target.stage',?,?,?)`, binding.Resource, ip, now); err != nil {
		return none, err
	}
	if !authorize() {
		return none, api.ErrActivationDenied
	}
	receipt.State = "staged"
	return receipt, tx.Commit()
}

// Only called from activation admission with the same transaction as the
// task and resource lock. An existing hold cannot be bypassed by omitting
// or replacing the receipt.
func (s *Store) validateTargetHandoffActivation(ctx context.Context, q queryRower, key api.ActivationKey, resource string, spec api.ActivationSpec) (api.SaaSTargetHandoffBinding, error) {
	if spec.TargetHandoff == "" {
		if spec.Expected == "" {
			site, err := s.activationResource(ctx, q, resource)
			if err != nil || site.Config.String("saasMySQLTargetRequest") != "" {
				return api.SaaSTargetHandoffBinding{}, errors.Join(api.ErrActivationConflict, err)
			}
		}
		return api.SaaSTargetHandoffBinding{}, fenceSaaSSiteLifecycle(ctx, q, resource)
	}
	receipt, binding, err := readTargetHandoff(ctx, q, key, resource)
	if err != nil {
		return api.SaaSTargetHandoffBinding{}, err
	}
	if receipt.Receipt != spec.TargetHandoff || receipt.State != "staged" || !binding.ForActivation(key, resource, spec) {
		return api.SaaSTargetHandoffBinding{}, api.ErrActivationConflict
	}
	if binding.IsMySQL() {
		fresh, err := s.targetHandoffBinding(ctx, q, key, resource, binding)
		if err != nil || fresh != binding {
			return api.SaaSTargetHandoffBinding{}, errors.Join(api.ErrActivationConflict, err)
		}
	}

	return binding, nil
}
