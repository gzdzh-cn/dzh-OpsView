package dao

import (
	"context"
	"database/sql"

	"opsview/internal/saasintegration"
)

// Only cancel queued work which the executor has never claimed. The
// reservation and original request stay durable for idempotent retries.
// A resumed task may be queued but can already have changed the live site.
func (s *Store) cancelQueuedSaaSTask(ctx context.Context, tx *sql.Tx, task, resource, operation, action, state string, started bool, ip string, authorize func() bool) error {
	if authorize == nil || !authorize() {
		return saasintegration.ErrActivationDenied
	}
	if started || (state != "queued" && state != "cancelled") {
		return saasintegration.ErrActivationConflict
	}
	if state == "cancelled" {
		return nil
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state='cancelled',error='',updated_at=?
 WHERE id=? AND resource_id=? AND operation=? AND state='queued'`, Now(), task, resource, operation)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES(?,?,?,?)`, action, resource, ip, Now()); err != nil {
		return err
	}
	if !authorize() {
		return saasintegration.ErrActivationDenied
	}
	return tx.Commit()
}

func (s *Store) CancelSaaSActivation(ctx context.Context, key saasintegration.ActivationKey, resource, ip string, authorize func() bool) (saasintegration.ActivationRecord, error) {
	var none saasintegration.ActivationRecord
	if !key.Valid() || resource == "" || authorize == nil || !authorize() {
		return none, saasintegration.ErrActivationDenied
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return none, err
	}
	defer tx.Rollback()
	record, bound, _, err := readActivation(ctx, tx, key)
	if err != nil {
		return none, err
	}
	if bound != resource {
		return none, saasintegration.ErrActivationMissing
	}
	if record.DomainSwitch {
		return none, saasintegration.ErrActivationConflict
	}
	if err := s.cancelQueuedSaaSTask(ctx, tx, record.Task, bound, saasActivationOperation, "saas.activation.cancel", record.State, record.Started, ip, authorize); err != nil {
		return none, err
	}
	record.State = "cancelled"
	return record, nil
}

func (s *Store) CancelSaaSCertificate(ctx context.Context, key saasintegration.ActivationKey, resource string, renew, imported bool, ip string, authorize func() bool) (saasintegration.CertificateReceipt, error) {
	var none saasintegration.CertificateReceipt
	if !key.Valid() || resource == "" || authorize == nil || !authorize() {
		return none, saasintegration.ErrActivationDenied
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return none, err
	}
	defer tx.Rollback()
	record, bound, err := readCertificate(ctx, tx, key)
	if err != nil {
		return none, err
	}
	if bound != resource || !certificateKindMatches(record, renew, imported) {
		return none, saasintegration.ErrActivationMissing
	}
	if imported && record.State == "queued" && !record.Claimed {
		if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_certificates SET import_envelope='' WHERE task_id=?`, record.Task)); err != nil {
			return none, err
		}
	}
	if err := s.cancelQueuedSaaSTask(ctx, tx, record.Task, bound, certificateOperation(renew), "saas.certificate.cancel", record.State, record.Claimed, ip, authorize); err != nil {
		return none, err
	}
	record.State = "cancelled"
	return record, nil
}
