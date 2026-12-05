package dao

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
)

func (s *Store) migrateV32() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`
CREATE TABLE IF NOT EXISTS saas_target_handoff_domain_claims (
 node_id TEXT NOT NULL, principal TEXT NOT NULL, request_id TEXT NOT NULL, site_id TEXT NOT NULL UNIQUE,
 nginx_id TEXT NOT NULL, nginx_revision INTEGER NOT NULL CHECK(nginx_revision>0), specification BLOB NOT NULL,
 created_at TEXT NOT NULL, PRIMARY KEY(node_id,principal,request_id)
);
CREATE TABLE IF NOT EXISTS saas_target_handoff_domain_names (
 domain TEXT PRIMARY KEY, node_id TEXT NOT NULL, principal TEXT NOT NULL, request_id TEXT NOT NULL,
 FOREIGN KEY(node_id,principal,request_id) REFERENCES saas_target_handoff_domain_claims(node_id,principal,request_id)
);
CREATE INDEX IF NOT EXISTS saas_handoff_domain_names_request ON saas_target_handoff_domain_names(node_id,principal,request_id);
PRAGMA user_version=32;`); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) migrateV33() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM pragma_table_info('saas_target_handoff_domain_claims') WHERE name='admission_sha256')").Scan(&exists); err != nil {
		return err
	}
	if !exists {
		if _, err := tx.Exec("ALTER TABLE saas_target_handoff_domain_claims ADD COLUMN admission_sha256 TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
	}
	if _, err := tx.Exec("PRAGMA user_version=33"); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) migrateV34() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// NULL identifies old private holds with no recorded MySQL authorization
	// context. They continue blocking names and cannot authorize API readback.
	var exists bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM pragma_table_info('saas_target_handoff_domain_claims') WHERE name='mysql_target_id')").Scan(&exists); err != nil {
		return err
	}
	if !exists {
		if _, err := tx.Exec("ALTER TABLE saas_target_handoff_domain_claims ADD COLUMN mysql_target_id TEXT"); err != nil {
			return err
		}
	}
	if _, err := tx.Exec("PRAGMA user_version=34"); err != nil {
		return err
	}
	return tx.Commit()
}

// ReadSaaSHandoffDomainReservation looks up only the original owning
// principal and exact site. It also verifies the persisted name set before
// returning anything that can serve as a receipt.
func (s *Store) ReadSaaSHandoffDomainReservation(ctx context.Context, key api.ActivationKey,
	authorize func(api.TargetHandoffDomainInput, string) bool) (api.TargetHandoffDomainReservation, error) {
	var out api.TargetHandoffDomainReservation
	if !key.Valid() || authorize == nil {
		return out, api.ErrActivationDenied
	}
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	out, _, err = readSaaSHandoffDomainReservationTx(ctx, tx, key, authorize)
	return out, err
}

func readSaaSHandoffDomainReservationTx(ctx context.Context, tx *sql.Tx, key api.ActivationKey,
	authorize func(api.TargetHandoffDomainInput, string) bool) (api.TargetHandoffDomainReservation, api.TargetHandoffDomainInput, error) {
	var out api.TargetHandoffDomainReservation
	var in api.TargetHandoffDomainInput
	var spec []byte
	var mysql sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT nginx_id,nginx_revision,specification,admission_sha256,mysql_target_id
 FROM saas_target_handoff_domain_claims WHERE node_id=? AND principal=? AND site_id=? AND request_id=?`,
		key.Node, key.Principal, key.Site, key.Request).Scan(&out.Nginx, &out.NginxRevision, &spec, &out.ProofSHA, &mysql)
	if errors.Is(err, sql.ErrNoRows) {
		return out, in, api.ErrActivationMissing
	}
	if err != nil {
		return out, in, err
	}
	if !mysql.Valid || json.Unmarshal(spec, &in) != nil || !in.Valid(key) || !authorize(in, mysql.String) {
		return api.TargetHandoffDomainReservation{}, api.TargetHandoffDomainInput{}, api.ErrActivationDenied
	}
	rows, err := tx.QueryContext(ctx, `SELECT domain FROM saas_target_handoff_domain_names WHERE node_id=? AND principal=? AND request_id=?`,
		key.Node, key.Principal, key.Request)
	if err != nil {
		return out, in, err
	}
	defer rows.Close()
	names := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return out, in, err
		}
		names[name] = true
	}
	if err := rows.Err(); err != nil {
		return out, in, err
	}
	expected := in.Domains.Names()
	if len(names) != len(expected) {
		return out, in, api.ErrActivationConflict
	}
	for _, name := range expected {
		if !names[name] {
			return out, in, api.ErrActivationConflict
		}
	}
	out.Node, out.Site, out.Request = key.Node, key.Site, key.Request
	out.Source, out.Archive, out.Release, out.DomainsSHA, out.Bytes = in.Source, in.Archive, in.Release, in.DomainsSHA, in.Bytes
	out.MySQLInstance, out.State = mysql.String, "domains_reserved"
	out.SiteExpiresAt = in.SiteExpiresAt
	if !out.Valid(key, in) {
		return api.TargetHandoffDomainReservation{}, api.TargetHandoffDomainInput{}, api.ErrActivationConflict
	}
	if !authorize(in, mysql.String) {
		return api.TargetHandoffDomainReservation{}, api.TargetHandoffDomainInput{}, api.ErrActivationDenied
	}
	return out, in, nil
}

// ReserveSaaSHandoffDomains is the persistence gate for attested target
// admission. Its caller must authenticate the source and verify current destination
// readiness. The read-only HTTP preflight deliberately does not call it. A claim
// blocks other writes; it cannot by itself authorize provisioning or activation.
func (s *Store) ReserveSaaSHandoffDomains(ctx context.Context, key api.ActivationKey, nginx string, revision int,
	in api.TargetHandoffDomainInput, admissionSHA, mysqlTarget, ip string, taken func(model.Config, int, string) (bool, bool), authorize func() bool) error {
	if !in.Valid(key) || !activationDigest.MatchString(admissionSHA) || taken == nil || authorize == nil {
		return api.ErrActivationConflict
	}
	spec, err := json.Marshal(in)
	if err != nil {
		return err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if !authorize() {
		return api.ErrActivationDenied
	}
	var existing []byte
	var site, originalNginx, originalProof string
	var originalRevision int
	var originalMySQL sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT site_id,nginx_id,nginx_revision,specification,admission_sha256,mysql_target_id FROM saas_target_handoff_domain_claims
 WHERE node_id=? AND principal=? AND request_id=?`, key.Node, key.Principal, key.Request).
		Scan(&site, &originalNginx, &originalRevision, &existing, &originalProof, &originalMySQL)
	if err == nil {
		if site != key.Site || originalNginx != nginx || originalRevision != revision || originalProof != admissionSHA ||
			!originalMySQL.Valid || originalMySQL.String != mysqlTarget || !bytes.Equal(existing, spec) {
			return api.ErrActivationConflict
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	deadline, _ := api.DomainHandoffDeadline(in.SiteExpiresAt)
	if !deadline.After(time.Now()) {
		return api.ErrActivationConflict
	}
	if _, err = s.checkFreshSaaSHandoffDomainsTx(ctx, tx, key, nginx, revision, in.Domains, taken); err != nil {
		return err
	}
	if !authorize() {
		return api.ErrActivationDenied
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO saas_target_handoff_domain_claims
 (node_id,principal,request_id,site_id,nginx_id,nginx_revision,specification,created_at,admission_sha256,mysql_target_id) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		key.Node, key.Principal, key.Request, key.Site, nginx, revision, spec, Now(), admissionSHA, mysqlTarget); err != nil {
		return err
	}
	for _, name := range in.Domains.Names() {
		if _, err = tx.ExecContext(ctx, `INSERT INTO saas_target_handoff_domain_names VALUES(?,?,?,?)`,
			name, key.Node, key.Principal, key.Request); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES(?,?,?,?)`,
		"saas.handoff.target.domains.reserve", key.Site, ip, Now()); err != nil {
		return err
	}
	if !authorize() {
		return api.ErrActivationDenied
	}
	return tx.Commit()
}
