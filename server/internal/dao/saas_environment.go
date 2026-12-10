package dao

import (
	"database/sql"
	"errors"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

const SaaSEnvironmentActive = "saas-environment-active"

func (s *Store) SaveSaaSEnvironmentJob(key string, value any, latest, active, action, binding string) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	expected := key
	if action == "saas.environment.queue" {
		expected = ""
	}
	if err = s.checkSaaSEnvironmentSlot(tx, expected); err != nil {
		return err
	}
	if err = s.setTx(tx, key, value); err != nil {
		return err
	}
	if err = s.setTx(tx, latest, key); err != nil {
		return err
	}
	if err = s.setTx(tx, SaaSEnvironmentActive, active); err != nil {
		return err
	}
	if action != "" {
		if _, err = tx.Exec("INSERT INTO audit(action,resource_id,ip,created_at) VALUES(?,?,'',?)", action, binding, Now()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) checkSaaSEnvironmentSlot(tx *sql.Tx, expected string) error {
	var raw, actual string
	err := tx.QueryRow("SELECT value FROM settings WHERE key=?", SaaSEnvironmentActive).Scan(&raw)
	if err == nil {
		if err = s.decode(raw, &actual); err != nil {
			return err
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if actual != expected {
		return saasintegration.ErrEnvironmentConflict
	}
	return nil
}

func (s *Store) SaveSaaSEnvironmentCertificate(email, termsKey string, accept bool, binding string) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if email != "" {
		var raw string
		panel := model.Config{}
		if err = tx.QueryRow("SELECT value FROM settings WHERE key='panel'").Scan(&raw); err == nil {
			if err = s.decode(raw, &panel); err != nil {
				return err
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		current := panel.String("certificateEmail")
		if saasintegration.ValidACMEContact(current) && current != email {
			return ErrRevision
		}
		if current != email {
			if err = s.noPendingTx(tx); err != nil {
				return err
			}
			var revision int
			err = tx.QueryRow("SELECT revision FROM setting_revisions WHERE key='panel'").Scan(&revision)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if _, _, err = s.patchTx(tx, "panel", revision, model.Config{"certificateEmail": email}, "saas.environment.email", ""); err != nil {
				return err
			}
		}
	}
	if accept {
		if err = s.setTx(tx, termsKey, true); err != nil {
			return err
		}
		if _, err = tx.Exec("INSERT INTO audit(action,resource_id,ip,created_at) VALUES('saas.environment.acme_authorize',?,'',?)", binding, Now()); err != nil {
			return err
		}
	}
	return tx.Commit()
}
