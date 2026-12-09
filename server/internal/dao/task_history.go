package dao

import (
	"context"
	"errors"
)

var ErrTaskHistoryActive = errors.New("task is not finished")

func (s *Store) migrateV40() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`CREATE TABLE IF NOT EXISTS hidden_task_history (task_id TEXT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE);
		PRAGMA user_version=40;`); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) HideTaskHistory(ctx context.Context, id, ip string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	result, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO hidden_task_history(task_id) SELECT id FROM tasks WHERE id=?
		AND state IN ('succeeded','failed','interrupted','cancelled')`, id)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count == 0 {
		var hidden bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM hidden_task_history WHERE task_id=tasks.id) FROM tasks WHERE id=?`, id).Scan(&hidden); err != nil {
			return err
		}
		if hidden {
			return nil
		}
		return ErrTaskHistoryActive
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES(?,?,?,?)`,
		"task.history.delete", id, ip, Now()); err != nil {
		return err
	}
	return tx.Commit()
}
