package dao

import (
	"context"
	"errors"

	"opsview/internal/model"
)

func (s *Store) ApplyCertificateDeletion(ctx context.Context, result model.Config, sites []model.Config) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	taskID := result.String("taskId")
	if taskID != "" {
		var state, payload string
		if err := tx.QueryRowContext(ctx, `SELECT state,payload FROM tasks WHERE id=? AND operation='ssl.delete'`, taskID).Scan(&state, &payload); err != nil {
			return err
		}
		var op model.Operation
		if err := s.decode(payload, &op); err != nil {
			return err
		}
		revision := op.Params.String("revision")
		if op.Resource.ID != result.String("certificateId") ||
			(revision != "" || len(sites) > 0) && revision != result.String("operationRevision") {
			return errors.New("证书删除回执与原任务不一致")
		}
		switch state {
		case "succeeded":
			return nil
		case "running", "interrupted", "failed", "cancelled":
		default:
			return errors.New("证书删除任务未执行")
		}
	}
	for _, change := range sites {
		id := change.String("siteId")
		var config model.Config
		var encoded string
		if err := tx.QueryRowContext(ctx, `SELECT config FROM resources WHERE id=? AND kind='site'`, id).Scan(&encoded); err != nil {
			return err
		}
		if err := s.decode(encoded, &config); err != nil {
			return err
		}
		if config.String("configHash") == change.String("configHash") {
			continue
		}
		if config.String("configHash") != change.String("previousConfigHash") {
			return errors.New("有站点配置已更新，请核对原删除任务")
		}
		for _, field := range []string{"configHash", "tls", "tlsMode", "redirectHTTPS", "certificateDisabledDomains", "probeToken"} {
			config[field] = change[field]
		}
		if !change.Bool("tls") {
			for _, field := range []string{"certificateId", "certificateFingerprint", "certificateProvider",
				"certificateExpires", "certificateNotBefore", "acceptACMETerms"} {
				delete(config, field)
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE resources SET config=?,revision=revision+1,updated_at=? WHERE id=?`, s.encode(config), Now(), id); err != nil {
			return err
		}
	}
	if taskID != "" {
		if err := s.setTx(tx, "task-result:"+taskID, result); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE tasks SET state='succeeded',error='',updated_at=? WHERE id=?`, Now(), taskID); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES('ssl.delete.completed',?,'local-task',?)`, result.String("certificateId"), Now()); err != nil {
		return err
	}
	return tx.Commit()
}
