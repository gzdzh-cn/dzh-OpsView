package dao

import (
	"database/sql"
	"errors"
	"opsview/internal/model"
	"opsview/internal/security"
)

func (s *Store) QueueInstanceInstall(r *model.Resource, retryID string, revision int) (model.Task, error) {
	return s.queueInstanceInstall(r, retryID, revision, "", nil)
}

// QueueSaaSEnvironmentInstall records the child task before it can be claimed.
func (s *Store) QueueSaaSEnvironmentInstall(r *model.Resource, retryID string, revision int, key string, checkpoint func(model.Task) any) (model.Task, error) {
	return s.queueInstanceInstall(r, retryID, revision, key, func(tx *sql.Tx, task model.Task) error {
		return s.setTx(tx, key, checkpoint(task))
	})
}

func (s *Store) QueueSaaSEnvironmentStart(resource model.Resource, key string, checkpoint func(model.Task) any) (model.Task, error) {
	tx, err := s.DB.Begin()
	if err != nil {
		return model.Task{}, err
	}
	defer tx.Rollback()
	if err = s.checkSaaSEnvironmentSlot(tx, key); err != nil {
		return model.Task{}, err
	}
	var revision int
	var status string
	if err = tx.QueryRow("SELECT status,revision FROM resources WHERE kind='instance' AND id=?", resource.ID).Scan(&status, &revision); err != nil {
		return model.Task{}, err
	}
	if status != "stopped" || revision != resource.Revision {
		return model.Task{}, ErrRevision
	}
	task, err := s.enqueueTx(tx, model.Operation{Name: "instance.start", Resource: resource, Params: model.Config{"saasEnvironmentJob": key}})
	if err != nil {
		return task, err
	}
	if err = s.setTx(tx, key, checkpoint(task)); err != nil {
		return task, err
	}
	return task, tx.Commit()
}

func (s *Store) queueInstanceInstall(r *model.Resource, retryID string, revision int, key string, checkpoint func(*sql.Tx, model.Task) error) (model.Task, error) {
	tx, err := s.DB.Begin()
	if err != nil {
		return model.Task{}, err
	}
	defer tx.Rollback()
	if key != "" {
		if err := s.checkSaaSEnvironmentSlot(tx, key); err != nil {
			return model.Task{}, err
		}
	}
	r.Status, r.UpdatedAt = "pending", Now()
	if retryID == "" {
		r.ID, r.Revision, r.CreatedAt = security.ID(), 1, r.UpdatedAt
		if err = s.createResourceTx(tx, r); err != nil {
			return model.Task{}, err
		}
	} else {
		var current model.Resource
		var encoded string
		err = tx.QueryRow(`SELECT id, status, config, revision, created_at FROM resources WHERE id=? AND kind='instance'`, retryID).
			Scan(&current.ID, &current.Status, &encoded, &current.Revision, &current.CreatedAt)
		if err != nil {
			return model.Task{}, err
		}
		if current.Revision != revision {
			return model.Task{}, ErrRevision
		}
		if err = s.decode(encoded, &current.Config); err != nil {
			return model.Task{}, err
		}
		sw, ver := instanceVersion(r)
		oldSW, oldVer := instanceVersion(&model.Resource{Kind: "instance", Config: current.Config})
		if current.Installed() || current.Status == "uninstalled" || current.Config.Bool("retainedData") || sw != oldSW || ver != oldVer {
			return model.Task{}, errors.New("只能重试同版本尚未成功安装的实例")
		}
		if err = s.checkWebServerUninstall(tx, retryID); err != nil {
			return model.Task{}, err
		}
		r.ID, r.Revision, r.CreatedAt = retryID, revision+1, current.CreatedAt
		if _, err = tx.Exec(`UPDATE resources SET config=?, status=?, revision=?, updated_at=? WHERE id=? AND revision=?`,
			s.encode(r.Config), r.Status, r.Revision, r.UpdatedAt, r.ID, revision); err != nil {
			return model.Task{}, err
		}
	}
	op := model.Operation{Name: "instance.install", Resource: *r}
	if key != "" {
		op.Params = model.Config{"saasEnvironmentJob": key}
	}
	task, err := s.enqueueTx(tx, op)
	if err != nil {
		return model.Task{}, err
	}
	if checkpoint != nil {
		if err = checkpoint(tx, task); err != nil {
			return task, err
		}
	}
	return task, tx.Commit()
}
