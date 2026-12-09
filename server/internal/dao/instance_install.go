package dao

import (
	"errors"
	"opsview/internal/model"
	"opsview/internal/security"
)

func (s *Store) QueueInstanceInstall(r *model.Resource, retryID string, revision int) (model.Task, error) {
	tx, err := s.DB.Begin()
	if err != nil {
		return model.Task{}, err
	}
	defer tx.Rollback()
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
	task, err := s.enqueueTx(tx, model.Operation{Name: "instance.install", Resource: *r})
	if err != nil {
		return model.Task{}, err
	}
	return task, tx.Commit()
}
