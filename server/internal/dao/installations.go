package dao

import (
	"context"
	"database/sql"
	"errors"
	"opsview/internal/model"
	"opsview/internal/security"
)

type ActiveInstallation struct {
	model.Task
	Software string `json:"software,omitempty"`
	Version  string `json:"version,omitempty"`
	PluginID string `json:"pluginId,omitempty"`
}

func (s *Store) ActiveInstallations(ctx context.Context) ([]ActiveInstallation, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT t.id,t.resource_id,t.operation,t.state,t.created_at,t.updated_at,
		       COALESCE(r.name,''),COALESCE(r.config,'')
		FROM tasks t LEFT JOIN resources r ON r.id=t.resource_id
		WHERE t.state IN ('queued','running')
		  AND t.operation IN ('instance.install','plugin.install','system.install-docker','system.start-docker','instance.uninstall','plugin.uninstall')
		ORDER BY t.rowid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	active := []ActiveInstallation{}
	for rows.Next() {
		var item ActiveInstallation
		var name, encoded string
		if err := rows.Scan(&item.ID, &item.ResourceID, &item.Operation, &item.State,
			&item.CreatedAt, &item.UpdatedAt, &name, &encoded); err != nil {
			return nil, err
		}
		if encoded != "" {
			var config model.Config
			if err := s.decode(encoded, &config); err != nil {
				return nil, err
			}
			switch item.Operation {
			case "instance.install", "instance.uninstall":
				item.Software, item.Version = config.String("software"), config.String("version")
			case "plugin.install", "plugin.uninstall":
				item.PluginID = config.String("pluginId")
				if item.PluginID == "" {
					item.PluginID = name
				}
			}
		}
		active = append(active, item)
	}
	return active, rows.Err()
}

func (s *Store) QueuePluginInstall(r *model.Resource, revision int) (model.Task, error) {
	tx, err := s.DB.Begin()
	if err != nil {
		return model.Task{}, err
	}
	defer tx.Rollback()

	var current model.Resource
	var encoded string
	now := Now()
	err = tx.QueryRow(`SELECT id,status,config,revision,created_at FROM resources WHERE kind='plugin' AND name=?`, r.Name).
		Scan(&current.ID, &current.Status, &encoded, &current.Revision, &current.CreatedAt)
	switch {
	case errors.Is(err, sql.ErrNoRows) && revision == 0:
		r.ID, r.Status, r.Revision, r.CreatedAt, r.UpdatedAt = security.ID(), "pending", 1, now, now
		err = s.createResourceTx(tx, r)
	case err == nil:
		if current.Revision != revision {
			return model.Task{}, ErrRevision
		}
		if err = s.decode(encoded, &current.Config); err != nil {
			return model.Task{}, err
		}
		if current.Config.Bool("builtin") != r.Config.Bool("builtin") ||
			(current.Config.String("pluginId") != "" && current.Config.String("pluginId") != r.Name) {
			return model.Task{}, errors.New("插件来源或标识已变更")
		}
		security.PreserveMasked(r.Config, current.Config)
		// Preserve the installation metadata used for availability until the worker finishes.
		for _, key := range []string{"installedAt", "installationIncomplete", "version", "pluginType", "lastCheck"} {
			if value, ok := current.Config[key]; ok {
				r.Config[key] = value
			}
		}
		r.ID, r.Status, r.Revision, r.CreatedAt, r.UpdatedAt = current.ID, current.Status, revision+1, current.CreatedAt, now
		if !current.Installed() {
			r.Status = "pending"
		}
		_, err = tx.Exec(`UPDATE resources SET status=?,config=?,revision=?,updated_at=? WHERE id=?`,
			r.Status, s.encode(r.Config), r.Revision, r.UpdatedAt, r.ID)
	case errors.Is(err, sql.ErrNoRows):
		err = ErrRevision
	}
	if err != nil {
		return model.Task{}, err
	}
	task, err := s.enqueueTx(tx, model.Operation{Name: "plugin.install", Resource: *r})
	if err != nil {
		return model.Task{}, err
	}
	return task, tx.Commit()
}

// CompleteUninstall is reached only after the executor has confirmed success.
// Releasing the version and finishing the task must be visible together.
func (s *Store) CompleteUninstall(taskID string, resource model.Resource) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var state, operation, resourceID string
	if err := tx.QueryRow(`SELECT state,operation,resource_id FROM tasks WHERE id=?`, taskID).
		Scan(&state, &operation, &resourceID); err != nil {
		return err
	}
	if state != "running" || resourceID != resource.ID ||
		(operation != "instance.uninstall" && operation != "plugin.uninstall") ||
		operation != resource.Kind+".uninstall" {
		return errors.New("卸载任务状态已变更")
	}
	if err := s.checkUninstallReferences(tx, resource); err != nil {
		return err
	}
	if err := s.deleteResourceTx(tx, resource.ID); err != nil {
		return err
	}
	now := Now()
	if _, err := tx.Exec(`UPDATE tasks SET state='succeeded',error='',updated_at=? WHERE id=?`, now, taskID); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO events(task_id,message,created_at) VALUES(?,?,?)`, taskID, "卸载完成，已清除记录，业务数据保留", now); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO audit(action,resource_id,ip,created_at) VALUES(?,?,'local-task',?)`, "uninstall.completed", resource.ID, now); err != nil {
		return err
	}
	return tx.Commit()
}
