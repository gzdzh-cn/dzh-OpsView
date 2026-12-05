package dao

import (
	"context"
	"database/sql"
	"errors"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

// SaaSPreparedTLS is checked before running the ordinary panel certificate
// operation. An administrator can equip a newly prepared site with HTTPS,
// but cannot use that action to acknowledge unrelated configuration drift.
func (s *Store) SaaSPreparedTLS(ctx context.Context, ref model.Resource) (bool, error) {
	var revision int
	var domain string
	err := s.DB.QueryRowContext(ctx, `SELECT prepared_revision,domain FROM saas_provisions WHERE resource_id=?`, ref.ID).Scan(&revision, &domain)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	current, err := s.activationResource(ctx, s.DB, ref.ID)
	if err != nil {
		return true, err
	}
	if !samePreparedTLSBaseline(ref, current, revision, domain) {
		return true, saasintegration.ErrActivationConflict
	}
	return true, nil
}

func samePreparedTLSBaseline(ref, current model.Resource, revision int, domain string) bool {
	return revision > 0 && current.ID == ref.ID && current.Revision == revision && ref.Revision == revision &&
		ref.Kind == "site" && ref.Status == "stopped" && current.Status == "stopped" && ref.Config.Bool("disabled") && current.Config.Bool("disabled") &&
		current.Config.String("type") == "static" && ref.Config.String("domains") == domain && current.Config.String("domains") == domain &&
		ref.Config.String("instanceId") == current.Config.String("instanceId") && ref.Config.String("configHash") == current.Config.String("configHash") &&
		activationDigest.MatchString(ref.Config.String("configHash"))
}

// CompleteSaaSPreparedTLS advances only the TLS properties of the still
// disabled site and commits the updated preparation fence with the task.
func (s *Store) CompleteSaaSPreparedTLS(ctx context.Context, ref model.Resource, task string, result model.Config) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.applyPreparedTLSTx(ctx, tx, ref, result); err != nil {
		return err
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state='succeeded',error='',updated_at=? WHERE id=? AND resource_id=? AND state='running' AND operation IN ('site.certificate','site.renew')`, Now(), task, ref.ID)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) applyPreparedTLSTx(ctx context.Context, tx *sql.Tx, ref model.Resource, result model.Config) error {
	if !result.Bool("tls") || result.String("runtimeStatus") != "stopped" || !result.Bool("disabled") ||
		!activationDigest.MatchString(result.String("configHash")) || result.Bool("expirySuspended") {
		return saasintegration.ErrActivationConflict
	}
	var revision int
	var domain string
	if err := tx.QueryRowContext(ctx, `SELECT prepared_revision,domain FROM saas_provisions WHERE resource_id=?`, ref.ID).Scan(&revision, &domain); err != nil {
		return err
	}
	current, err := s.activationResource(ctx, tx, ref.ID)
	if err != nil {
		return err
	}
	if !samePreparedTLSBaseline(ref, current, revision, domain) {
		return saasintegration.ErrActivationConflict
	}
	for _, k := range []string{"tls", "certificateExpires", "certificateNotBefore", "certificateProvider", "configHash"} {
		current.Config[k] = result[k]
	}
	if request := result.String("certificate_request_id"); request != "" {
		current.Config["saasCertificateRequest"] = request
	}
	now := Now()
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE resources SET config=?,revision=revision+1,updated_at=? WHERE id=? AND revision=?`, s.encode(current.Config), now, ref.ID, revision)); err != nil {
		return err
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_provisions SET prepared_revision=? WHERE resource_id=? AND prepared_revision=?`, revision+1, ref.ID, revision)); err != nil {
		return err
	}
	return nil
}
