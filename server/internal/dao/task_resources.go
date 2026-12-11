package dao

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"opsview/internal/model"
	"opsview/internal/scheduling"
	"opsview/internal/security"
)

func (s *Store) checkUninstallReferences(tx *sql.Tx, resource model.Resource) error {
	if resource.Kind == "instance" && model.IsWebServer(resource.Config.String("software")) {
		if err := s.checkWebServerUninstall(tx, resource.ID); err != nil {
			return err
		}
	}
	rows, err := tx.Query(`SELECT name,config FROM resources WHERE id<>? ORDER BY name,id`, resource.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name, encoded string
		if err := rows.Scan(&name, &encoded); err != nil {
			return err
		}
		var config model.Config
		if err := s.decode(encoded, &config); err != nil {
			return err
		}
		for _, key := range []string{"instanceId", "phpInstanceId", "sessionRedisInstanceId", "targetId", "storageId"} {
			if config.String(key) == resource.ID {
				names = append(names, name)
				break
			}
		}
		if slices.Contains(scheduling.TargetIDs(config), resource.ID) {
			names = append(names, name)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(names) != 0 {
		return fmt.Errorf("资源仍被以下配置使用：%s", strings.Join(slices.Compact(names), "、"))
	}
	return nil
}

func (s *Store) checkWebServerUninstall(tx *sql.Tx, id string) error {
	rows, err := tx.Query(`SELECT name,config FROM resources WHERE kind='site' ORDER BY name,id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name, raw string
		var config model.Config
		if err := rows.Scan(&name, &raw); err != nil {
			return err
		}
		if err := s.decode(raw, &config); err != nil {
			return err
		}
		if config.String("instanceId") == id {
			names = append(names, name)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	claims, err := tx.Query(`SELECT DISTINCT n.domain
 FROM saas_target_handoff_domain_claims c
 JOIN saas_target_handoff_domain_names n USING(node_id,principal,request_id)
 WHERE c.nginx_id=? ORDER BY n.domain`, id)
	if err != nil {
		return err
	}
	defer claims.Close()
	for claims.Next() {
		var domain string
		if err := claims.Scan(&domain); err != nil {
			return err
		}
		names = append(names, domain+"（SaaS 交接）")
	}
	if err := claims.Err(); err != nil {
		return err
	}
	if len(names) != 0 {
		return fmt.Errorf("资源仍被以下配置使用：%s", strings.Join(slices.Compact(names), "、"))
	}
	return nil
}

func (s *Store) taskKeys(tx *sql.Tx, op model.Operation) []string {
	keys := map[string]bool{}
	add := func(id string) {
		if id != "" {
			keys[id] = true
		}
	}
	var visit func(model.Resource, int)
	visit = func(r model.Resource, depth int) {
		if depth > 2 {
			return
		}
		add(r.ID)
		if r.Kind == "site" || r.Kind == "instance" && model.IsWebServer(r.Config.String("software")) {
			add("nginx-entry")
		}
		ids := []string{r.Config.String("instanceId"), r.Config.String("phpInstanceId"), r.Config.String("databaseId")}
		ids = append(ids, scheduling.TargetIDs(r.Config)...)
		for _, id := range ids {
			if id == "" {
				continue
			}
			add(id)
			var cfg string
			var other model.Resource
			if tx.QueryRow(`SELECT id,kind,config FROM resources WHERE id=?`, id).Scan(&other.ID, &other.Kind, &cfg) == nil && s.decode(cfg, &other.Config) == nil {
				visit(other, depth+1)
			}
		}
	}
	if op.Name == "sites.delete" {
		add("nginx-entry")
		raw, _ := json.Marshal(op.Params["lockIds"])
		var ids []string
		_ = json.Unmarshal(raw, &ids)
		for _, id := range ids {
			add(id)
		}
	}
	if strings.HasPrefix(op.Name, "ssl.") && op.Name != "ssl.list" {
		add("ssl-library")
		if op.Name == "ssl.delete" || op.Name == "ssl.scan" || op.Name == "ssl.renew" || op.Name == "ssl.dns-continue" || op.Name == "ssl.issue" && op.Params.String("method") == "http" || op.Name == "ssl.edit" && op.Params.String("fingerprint") != "" {
			add("nginx-entry")
		}
		if op.Name == "ssl.issue" {
			add(op.Params.String("siteId"))
		}
	}
	if op.Name == "site.certificate" {
		add(op.Params.String("certificateId"))
	}
	if op.Name == "system.panel-certificate" {
		add("nginx-entry")
	}

	add(op.Params.String("scheduleId"))
	visit(op.Resource, 0)
	if op.Name == saasDatabaseMigrationOperation {
		add(op.Params.String("targetInstance"))
	} else if op.Name == saasDatabaseMigrationCleanupOperation {
		add(op.Params.String("sourceInstance"))
	}
	if op.Name == saasDatabaseRecycleOperation || usesRecycledDatabase(op.Name) || op.Name == saasDatabaseMigrationOperation || op.Name == saasDatabaseMigrationCleanupOperation {
		// This operation is minted only after matching the original provision
		// and consumed preflight. Use the registered site for the lock graph.
		var site model.Resource
		var cfg string
		if tx.QueryRow(`SELECT id,kind,config FROM resources WHERE id=? AND kind='site'`, op.Params.String("siteResource")).Scan(&site.ID, &site.Kind, &cfg) == nil &&
			s.decode(cfg, &site.Config) == nil && site.Config.String("databaseId") == op.Resource.ID {
			visit(site, 0)
		}
	}
	// Exported params cannot supply locks; compute the set exclusively from registered resource relations.
	if op.Name == "panel.backup" || strings.HasPrefix(op.Name, "panel.archive-") || op.Name == "schedule.execute" && op.Resource.Config.String("operation") == "panel" {
		add("panel-backup")
	}
	out := []string{}
	for k := range keys {
		out = append(out, k)
	}
	return out
}
func (s *Store) backfillScheduleRuns() error {
	rows, err := s.DB.Query(`SELECT tasks.id,settings.value,tasks.created_at FROM tasks JOIN settings ON settings.key='schedule-task:'||tasks.id WHERE NOT EXISTS(SELECT 1 FROM schedule_runs WHERE task_id=tasks.id)`)
	if err != nil {
		return err
	}
	type entry struct{ id, schedule, created string }
	entries := []entry{}
	for rows.Next() {
		var e entry
		var enc string
		if err = rows.Scan(&e.id, &enc, &e.created); err != nil {
			rows.Close()
			return err
		}
		if err = s.decode(enc, &e.schedule); err != nil {
			rows.Close()
			return err
		}
		entries = append(entries, e)
	}
	err = rows.Close()
	if err != nil {
		return err
	}
	for _, e := range entries {
		if _, err = s.DB.Exec(`INSERT OR IGNORE INTO schedule_runs(task_id,schedule_id,created_at) VALUES(?,?,?)`, e.id, e.schedule, e.created); err != nil {
			return err
		}
	}
	return nil
}

// Skipped ticks are independent terminal history entries and never enter the work queue.
func (s *Store) RecordSkippedSchedule(id, reason string) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	tid, now := security.ID(), Now()
	if _, err = tx.Exec(`INSERT INTO tasks(id,resource_id,operation,state,error,created_at,updated_at,payload) VALUES(?,?,?,'skipped',?,?,?,?)`, tid, id, "schedule.execute", reason, now, now, s.encode(model.Operation{})); err != nil {
		return err
	}
	if _, err = tx.Exec(`INSERT INTO schedule_runs(task_id,schedule_id,created_at) VALUES(?,?,?)`, tid, id, now); err != nil {
		return err
	}
	return tx.Commit()
}
