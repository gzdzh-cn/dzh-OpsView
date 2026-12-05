package dao

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"opsview/internal/saasintegration"
	"opsview/internal/security"
)

func (s *Store) migrateV13() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`
CREATE TABLE IF NOT EXISTS saas_database_notes(
 node_id TEXT NOT NULL, principal TEXT NOT NULL, site_id TEXT NOT NULL, request_id TEXT NOT NULL,
 database_id TEXT NOT NULL, payload_sha256 TEXT NOT NULL, base_version INTEGER NOT NULL, result_version INTEGER NOT NULL,
 PRIMARY KEY(node_id,principal,request_id)
);
PRAGMA user_version=13;`); err != nil {
		return err
	}
	return tx.Commit()
}

// The note only changes panel metadata. Record the original result in the
// same commit, so there is no unknown external side effect after a timeout.
func (s *Store) SaaSDedicatedDatabaseNote(ctx context.Context, key saasintegration.ActivationKey, resource string, instances []string, in *saasintegration.DatabaseNoteSpec, ip string, authorized func() bool) (saasintegration.DatabaseNoteReceipt, error) {
	var none saasintegration.DatabaseNoteReceipt
	if !key.Valid() || in != nil && !in.Valid() || authorized == nil || !authorized() {
		return none, saasintegration.ErrActivationDenied
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return none, err
	}
	defer tx.Rollback()
	db, err := s.saasDedicatedDatabaseTx(ctx, tx, saasintegration.ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site}, resource)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !slices.Contains(instances, db.Config.String("instanceId")) {
		return none, saasintegration.ErrActivationMissing
	}
	if err != nil {
		return none, err
	}
	out := saasintegration.DatabaseNoteReceipt{Node: key.Node, Site: key.Site, Request: key.Request}
	var originalSite, originalDatabase, digest string
	err = tx.QueryRowContext(ctx, `SELECT site_id,database_id,payload_sha256,base_version,result_version FROM saas_database_notes
 WHERE node_id=? AND principal=? AND request_id=?`, key.Node, key.Principal, key.Request).
		Scan(&originalSite, &originalDatabase, &digest, &out.BaseVersion, &out.Version)
	if err == nil {
		if originalSite != key.Site || originalDatabase != db.ID {
			if in == nil {
				return none, saasintegration.ErrActivationMissing
			}
			return none, saasintegration.ErrActivationConflict
		}
		if in != nil && databaseNoteDigest(*in) != digest {
			return none, saasintegration.ErrActivationConflict
		}
		return out, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return none, err
	}
	if in == nil {
		return none, saasintegration.ErrActivationMissing
	}
	if err := fenceSaaSSiteLifecycle(ctx, tx, db.ID); err != nil {
		return none, err
	}
	if in.Version != db.Revision {
		return none, saasintegration.ErrActivationConflict
	}
	pending, err := databaseMutationPending(ctx, tx, db.ID)
	if err != nil {
		return none, err
	}
	if pending {
		return none, saasintegration.ErrActivationBusy
	}
	var inUse bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_resource_locks l JOIN tasks t ON t.id=l.task_id
 WHERE l.resource_key IN (?,?) AND t.state IN ('queued','running'))`, db.ID, db.Config.String("instanceId")).Scan(&inUse); err != nil {
		return none, err
	}
	if inUse {
		return none, saasintegration.ErrActivationBusy
	}
	db.Config["note"] = *in.Note
	now := Now()
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE resources SET config=?,revision=revision+1,updated_at=? WHERE id=? AND kind='database' AND revision=?`,
		s.encode(db.Config), now, db.ID, in.Version)); err != nil {
		return none, err
	}
	out.BaseVersion, out.Version = in.Version, in.Version+1
	if _, err := tx.ExecContext(ctx, `INSERT INTO saas_database_notes VALUES(?,?,?,?,?,?,?,?)`,
		key.Node, key.Principal, key.Site, key.Request, db.ID, databaseNoteDigest(*in), out.BaseVersion, out.Version); err != nil {
		return none, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES('saas.database.note',?,?,?)`, db.ID, ip, now); err != nil {
		return none, err
	}
	if !authorized() {
		return none, saasintegration.ErrActivationDenied
	}
	return out, tx.Commit()
}

func databaseNoteDigest(spec saasintegration.DatabaseNoteSpec) string {
	raw, _ := json.Marshal(spec)
	return security.Hash(string(raw))
}
