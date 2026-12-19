package dao

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/security"
)

func (s *Store) migrateV7() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`
 CREATE TABLE IF NOT EXISTS saas_provision_preflights (
  token_hash TEXT PRIMARY KEY, node_id TEXT NOT NULL, principal TEXT NOT NULL, site_id TEXT NOT NULL,
  payload_sha256 TEXT NOT NULL, nginx_id TEXT NOT NULL, nginx_revision INTEGER NOT NULL,
  mysql_revision INTEGER NOT NULL, expires_at INTEGER NOT NULL
 );
 CREATE INDEX IF NOT EXISTS saas_provision_preflight_expiry ON saas_provision_preflights(expires_at);
 CREATE TABLE IF NOT EXISTS saas_provisions (
  node_id TEXT NOT NULL, principal TEXT NOT NULL, site_id TEXT NOT NULL UNIQUE, request_id TEXT NOT NULL,
  payload_sha256 TEXT NOT NULL, domain TEXT NOT NULL UNIQUE, resource_id TEXT NOT NULL UNIQUE,
  task_id TEXT NOT NULL UNIQUE, prepared_revision INTEGER NOT NULL DEFAULT 0, execution_started INTEGER NOT NULL DEFAULT 0, mysql_requested INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (node_id,principal,request_id)
 );
 CREATE INDEX IF NOT EXISTS saas_provisions_owner_site ON saas_provisions(node_id,principal,site_id);
 PRAGMA user_version=7;`)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func provisionPayload(spec saasintegration.ProvisionSpec) string {
	b, _ := json.Marshal(spec)
	return security.Hash(string(b))
}

// The preflight is short-lived and may be consumed only by the transaction
// that reserves the exact site, domain, and instance revisions it checked.
func (s *Store) IssueSaaSProvision(ctx context.Context, key saasintegration.ProvisionKey, spec saasintegration.ProvisionSpec, nginx string, revision, mysqlRevision int, authorize func() bool) (string, time.Time, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", time.Time{}, err
	}
	defer tx.Rollback()
	if detached, err := isSaaSSiteDetached(ctx, tx, key.Node, key.Site, ""); err != nil || detached {
		return "", time.Time{}, errors.Join(saasintegration.ErrProvisionDenied, err)
	}
	now := time.Now()
	if _, err = tx.ExecContext(ctx, `DELETE FROM saas_provision_preflights WHERE expires_at<=?`, now.Unix()); err != nil {
		return "", time.Time{}, err
	}
	var total, issued int
	err = tx.QueryRowContext(ctx, `SELECT COUNT(*),COALESCE(SUM(node_id=? AND principal=?),0) FROM saas_provision_preflights`, key.Node, key.Principal).Scan(&total, &issued)
	if err != nil {
		return "", time.Time{}, err
	}
	if total >= 2048 || issued >= 128 {
		return "", time.Time{}, saasintegration.ErrProvisionBusy
	}
	if !authorize() {
		return "", time.Time{}, saasintegration.ErrProvisionDenied
	}
	token, deadline := security.ID(), now.Add(2*time.Minute).UTC().Truncate(time.Second)
	_, err = tx.ExecContext(ctx, `INSERT INTO saas_provision_preflights VALUES(?,?,?,?,?,?,?,?,?)`,
		security.Hash(token), key.Node, key.Principal, key.Site, provisionPayload(spec), nginx, revision, mysqlRevision, deadline.Unix())
	if err != nil {
		return "", time.Time{}, err
	}
	return token, deadline, tx.Commit()
}

type queryRower interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func readSaaSProvision(ctx context.Context, q queryRower, key saasintegration.ProvisionKey) (saasintegration.ProvisionReceipt, string, string, error) {
	result := saasintegration.ProvisionReceipt{Node: key.Node, Site: key.Site, Request: key.Request}
	var site, digest, updated string
	var current int
	var started, withMySQL bool
	err := q.QueryRowContext(ctx, `SELECT p.site_id,p.payload_sha256,p.task_id,COALESCE(t.state,'interrupted'),p.prepared_revision,COALESCE(r.revision,0),p.execution_started,p.mysql_requested,COALESCE(t.updated_at,'')
  FROM saas_provisions p LEFT JOIN tasks t ON t.id=p.task_id LEFT JOIN resources r ON r.id=p.resource_id
  WHERE p.node_id=? AND p.principal=? AND p.request_id=?`, key.Node, key.Principal, key.Request).
		Scan(&site, &digest, &result.Task, &result.State, &result.Revision, &current, &started, &withMySQL, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		err = saasintegration.ErrProvisionMissing
	}
	if err != nil {
		return result, "", "", err
	}
	result.Fault = saasintegration.NewTaskFault(result.Task, result.State, "provision", "PROVISION_FAILED", "", updated)
	result.Reconcile = result.State == "interrupted" || result.State == "failed" || result.State == "cancelled" || current == 0
	if result.State == "succeeded" && (result.Revision == 0 || current != result.Revision) {
		result.Reconcile = true
	}
	result.CanResume = result.State == "interrupted" && !started && current > 0
	result.CanReconcile = started && !withMySQL && current > 0 && (result.State == "interrupted" || result.State == "failed" || result.State == "cancelled")
	if result.Revision == 0 {
		result.Revision = current
	}
	return result, site, digest, nil
}

func (s *Store) SaaSProvisionStatus(ctx context.Context, key saasintegration.ProvisionKey) (saasintegration.ProvisionReceipt, error) {
	receipt, site, _, err := readSaaSProvision(ctx, s.DB, key)
	if err == nil && site != key.Site {
		err = saasintegration.ErrProvisionMissing
	}
	if err == nil {
		held, e := domainPreparationExists(ctx, s.DB, key)
		if e != nil || held {
			return saasintegration.ProvisionReceipt{}, errors.Join(e, saasintegration.ErrProvisionMissing)
		}
	}
	return receipt, err
}

func (s *Store) SubmitSaaSProvision(ctx context.Context, key saasintegration.ProvisionKey, spec saasintegration.ProvisionSpec, token string, grant saasintegration.ProvisionGrant, ip string, authorize func() bool, authorityTaken func(model.Config, int, string) (bool, bool)) (saasintegration.ProvisionReceipt, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return saasintegration.ProvisionReceipt{}, err
	}
	defer tx.Rollback()
	if !authorize() {
		return saasintegration.ProvisionReceipt{}, saasintegration.ErrProvisionDenied
	}
	if detached, err := isSaaSSiteDetached(ctx, tx, key.Node, key.Site, ""); err != nil || detached {
		return saasintegration.ProvisionReceipt{}, errors.Join(saasintegration.ErrProvisionDenied, err)
	}
	if abandoned, err := isSaaSProvisionAbandoned(ctx, tx, key); err != nil {
		return saasintegration.ProvisionReceipt{}, err
	} else if abandoned {
		return saasintegration.ProvisionReceipt{}, saasintegration.ErrProvisionAbandoned
	}
	existing, site, original, err := readSaaSProvision(ctx, tx, key)
	digest := provisionPayload(spec)
	if err == nil {
		if held, err := domainPreparationExists(ctx, tx, key); err != nil || held {
			return saasintegration.ProvisionReceipt{}, errors.Join(err, saasintegration.ErrProvisionConflict)
		}
		if site != key.Site || digest != original {
			return saasintegration.ProvisionReceipt{}, saasintegration.ErrProvisionConflict
		}
		return existing, nil
	}
	if !errors.Is(err, saasintegration.ErrProvisionMissing) {
		return existing, err
	}
	var nginx string
	var nginxRevision, mysqlRevision int
	err = tx.QueryRowContext(ctx, `SELECT nginx_id,nginx_revision,mysql_revision FROM saas_provision_preflights
  WHERE token_hash=? AND node_id=? AND principal=? AND site_id=? AND payload_sha256=? AND expires_at>?`,
		security.Hash(token), key.Node, key.Principal, key.Site, digest, time.Now().Unix()).Scan(&nginx, &nginxRevision, &mysqlRevision)
	if errors.Is(err, sql.ErrNoRows) {
		return existing, saasintegration.ErrProvisionPreflight
	}
	if err != nil {
		return existing, err
	}
	var domainTaken, otherConflict bool
	if err = tx.QueryRowContext(ctx, `SELECT
 EXISTS(SELECT 1 FROM saas_provisions WHERE domain=? AND site_id<>?),
 EXISTS(SELECT 1 FROM saas_provisions WHERE site_id=?)
 OR EXISTS(SELECT 1 FROM saas_target_handoff_domain_claims WHERE site_id=? OR (node_id=? AND principal=? AND request_id=?))`,
		spec.Domain, key.Site, key.Site, key.Site, key.Node, key.Principal, key.Request).Scan(&domainTaken, &otherConflict); err != nil {
		return existing, err
	}
	if domainTaken {
		return existing, errors.Join(saasintegration.ErrProvisionConflict, saasintegration.ErrDomainTaken)
	}
	if otherConflict {
		return existing, saasintegration.ErrProvisionConflict
	}
	instance, err := s.saasProvisionInstance(ctx, tx, nginx, "", nginxRevision)
	if err != nil {
		return existing, err
	}
	if spec.MySQL != "" {
		if _, err = s.saasProvisionInstance(ctx, tx, spec.MySQL, "mysql", mysqlRevision); err != nil {
			return existing, err
		}
	}
	if err = s.checkSaaSAuthority(ctx, tx, instance.Config.Int("port"), spec.Domain, "", authorityTaken); err != nil {
		return existing, err
	}
	existing, err = s.insertSaaSProvisionTx(ctx, tx, key, spec, nginx, nginxRevision, mysqlRevision, grant, ip, authorize, nil)
	if err != nil {
		return existing, err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM saas_provision_preflights WHERE token_hash=?`, security.Hash(token)); err != nil {
		return existing, err
	}
	if !authorize() {
		return existing, saasintegration.ErrProvisionDenied
	}
	return existing, tx.Commit()
}

// Exactly one verified group may be supplied by the dedicated preparation
// transaction. Ordinary provisioning passes nil and cannot claim the names.
func (s *Store) insertSaaSProvisionTx(ctx context.Context, tx *sql.Tx, key saasintegration.ProvisionKey,
	spec saasintegration.ProvisionSpec, nginx string, nginxRevision, mysqlRevision int, grant saasintegration.ProvisionGrant,
	ip string, authorize func() bool, prepared *domainPreparation) (saasintegration.ProvisionReceipt, error) {
	var existing saasintegration.ProvisionReceipt
	// The site root is derived by the executor within its own per-site tree.
	// No client string becomes a path, configuration fragment or credential.
	resource := model.Resource{ID: security.ID(), Kind: "site", Name: spec.Domain, Config: model.Config{
		"type": "static", "domains": spec.Domain, "instanceId": nginx, "category": "默认分类", "note": spec.Name, "disabled": true,
	}}
	if spec.PlatformPublic {
		resource.Config["saasPlatformPublic"] = true
	}
	if spec.MessageStorage == "mysql" {
		resource.Config["saasMySQLMessages"] = true
	}
	var db *model.Resource
	if spec.MySQL != "" {
		name, username := saasintegration.ProvisionDatabaseNames(key.Site)
		if name == "" {
			return existing, saasintegration.ErrProvisionDenied
		}
		db = &model.Resource{Kind: "database", Name: name, Config: model.Config{
			"instanceId": spec.MySQL, "username": username, "password": security.ID() + security.ID(), "source": "127.0.0.1", "encoding": "utf8mb4", "collation": "utf8mb4_unicode_ci",
		}}
		if spec.MessageStorage == "mysql" {
			db.Config["saasMySQLMessages"] = true
		}
	}
	params := model.Config{"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request,
		"saasCertificate": grant.Fingerprint, "saasCertificateExpiry": grant.Expires, "saasBytes": spec.Bytes, "saasName": spec.Name,
		"saasProof": security.ID() + security.ID(), "saasMySQL": spec.MySQL, "saasMessageStorage": spec.MessageStorage, "saasNginxRevision": nginxRevision, "saasMySQLRevision": mysqlRevision}
	if r := spec.RestoreMySQL; r != nil {
		if db == nil || !r.Valid(spec.MessageStorage == "mysql") {
			return existing, saasintegration.ErrProvisionConflict
		}
		resource.Config["saasMySQLTargetRequest"] = key.Request
		db.Config["saasMySQLTargetRequest"] = key.Request
		db.Config["encoding"], db.Config["collation"], db.Config["privilege"] = r.Charset, r.Collation, r.Privilege
		params["saasRestoreCharset"], params["saasRestoreCollation"], params["saasRestorePrivilege"] = r.Charset, r.Collation, r.Privilege
	}
	if !authorize() {
		return existing, saasintegration.ErrProvisionDenied
	}
	if prepared != nil {
		params["saasDomainAdmission"] = prepared.Admission
		resource.Config["expiresAt"] = prepared.Admission.SiteExpiresAt
	}
	var claim *saasintegration.ProvisionKey
	if prepared != nil {
		claim = &key
	}
	task, err := s.insertSiteProvisionWithClaim(tx, &resource, db, "site.saas-prepare", params, claim)
	if err != nil {
		return existing, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO saas_provisions(node_id,principal,site_id,request_id,payload_sha256,domain,resource_id,task_id,mysql_requested) VALUES(?,?,?,?,?,?,?,?,?)`, key.Node, key.Principal, key.Site, key.Request, provisionPayload(spec), spec.Domain, resource.ID, task.ID, spec.MySQL != ""); err != nil {
		return existing, err
	}

	action := "saas.site.provision:"
	if prepared != nil {
		action = "saas.handoff.target.domains.prepare:"
		if _, err := tx.ExecContext(ctx, `INSERT INTO saas_target_handoff_domain_preparations(node_id,principal,site_id,request_id,resource_id,database_id,task_id,admission_sha256) VALUES(?,?,?,?,?,?,?,?)`,
			key.Node, key.Principal, key.Site, key.Request, resource.ID, resource.Config.String("databaseId"), task.ID, prepared.Proof); err != nil {
			return existing, err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES(?,?,?,?)`, action+key.Principal, resource.ID, ip, Now()); err != nil {
		return existing, err
	}
	return saasintegration.ProvisionReceipt{Node: key.Node, Site: key.Site, Request: key.Request, Task: task.ID, State: task.State, Revision: resource.Revision}, nil
}

func (s *Store) saasProvisionInstance(ctx context.Context, q queryRower, id, software string, revision int) (model.Resource, error) {
	var resource model.Resource
	var enc string
	err := q.QueryRowContext(ctx, `SELECT id,kind,config,status,revision FROM resources WHERE id=?`, id).Scan(&resource.ID, &resource.Kind, &enc, &resource.Status, &resource.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		return resource, saasintegration.ErrProvisionPreflight
	}
	if err != nil {
		return resource, err
	}
	if err = s.decode(enc, &resource.Config); err != nil {
		return resource, err
	}
	actual := resource.Config.String("software")
	matchesSoftware := actual == software
	if software == "" {
		matchesSoftware = model.IsWebServer(actual) && resource.Config.String("mode") == "native"
	}
	if resource.Kind != "instance" || resource.Revision != revision || !matchesSoftware ||
		resource.Config.Bool("installationIncomplete") || (resource.Status != "ready" && resource.Status != "running") {
		return resource, saasintegration.ErrProvisionPreflight
	}
	return resource, nil
}

func (s *Store) checkSaaSAuthority(ctx context.Context, tx *sql.Tx, port int, domain, exclude string, check func(model.Config, int, string) (bool, bool)) error {
	return s.checkSaaSAuthorityExceptClaim(ctx, tx, port, domain, exclude, check, nil)
}

func (s *Store) checkSaaSAuthorityExceptClaim(ctx context.Context, tx *sql.Tx, port int, domain, exclude string, check func(model.Config, int, string) (bool, bool), own *saasintegration.ProvisionKey) error {
	var reserved bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT 1 FROM saas_site_alias_requests WHERE domain=? AND state IN ('reserved','started')
 UNION ALL SELECT 1 FROM saas_site_alias_bindings WHERE domain=? )`, domain, domain).Scan(&reserved)
	if err != nil {
		return err
	}
	if reserved {
		return errors.Join(saasintegration.ErrProvisionConflict, saasintegration.ErrDomainTaken)
	}
	return s.checkSaaSRegisteredAuthorityExceptClaim(ctx, tx, port, domain, exclude, check, own)
}

func (s *Store) checkSaaSRegisteredAuthority(ctx context.Context, tx *sql.Tx, port int, domain, exclude string, check func(model.Config, int, string) (bool, bool)) error {
	return s.checkSaaSRegisteredAuthorityExceptClaim(ctx, tx, port, domain, exclude, check, nil)
}

func (s *Store) checkSaaSRegisteredAuthorityExceptClaim(ctx context.Context, tx *sql.Tx, port int, domain, exclude string, check func(model.Config, int, string) (bool, bool), own *saasintegration.ProvisionKey) error {
	var key saasintegration.ProvisionKey
	if own != nil {
		key = *own
	}
	var reserved bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT 1 FROM saas_domain_switches WHERE reserved=1 AND new_domain=? AND resource_id!=?
 UNION ALL SELECT 1 FROM saas_target_handoff_domain_names WHERE domain=? AND NOT(node_id=? AND principal=? AND request_id=?)
 )`, domain, exclude, domain, key.Node, key.Principal, key.Request).Scan(&reserved); err != nil {
		return err
	}
	if reserved {
		return errors.Join(saasintegration.ErrProvisionConflict, saasintegration.ErrDomainTaken)
	}
	rows, err := tx.QueryContext(ctx, `SELECT config FROM resources WHERE kind='site' AND id!=?`, exclude)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var enc string
		var c model.Config
		if err = rows.Scan(&enc); err != nil {
			return err
		}
		if err = s.decode(enc, &c); err != nil {
			return err
		}
		taken, valid := check(c, port, domain)
		if !valid {
			return saasintegration.ErrProvisionConflict
		}
		if taken {
			return errors.Join(saasintegration.ErrProvisionConflict, saasintegration.ErrDomainTaken)
		}
	}
	return rows.Err()
}

// Re-check a reserved task immediately before applying anything. An operator
// edit invalidates the reservation instead of being overwritten by the queue.
func (s *Store) ValidateSaaSPrepare(ctx context.Context, task model.Task, op model.Operation, check func(model.Config, int, string) (bool, bool)) (model.Resource, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return model.Resource{}, err
	}
	defer tx.Rollback()
	return s.validateSaaSPrepareTx(ctx, tx, task, op, check)
}

func (s *Store) validateSaaSPrepareTx(ctx context.Context, tx *sql.Tx, task model.Task, op model.Operation, check func(model.Config, int, string) (bool, bool)) (model.Resource, error) {
	var id, domain, enc, digest string
	var site model.Resource
	err := tx.QueryRowContext(ctx, `SELECT p.resource_id,p.domain,r.kind,r.name,r.status,r.config,r.revision,r.created_at,r.updated_at,p.payload_sha256
  FROM saas_provisions p JOIN resources r ON r.id=p.resource_id WHERE p.task_id=? AND p.node_id=? AND p.principal=? AND p.site_id=? AND p.request_id=?`,
		task.ID, op.Params.String("saasNode"), op.Params.String("saasPrincipal"), op.Params.String("saasSite"), op.Params.String("saasRequest")).
		Scan(&id, &domain, &site.Kind, &site.Name, &site.Status, &enc, &site.Revision, &site.CreatedAt, &site.UpdatedAt, &digest)
	if err != nil {
		return site, err
	}
	site.ID = id
	if err = s.decode(enc, &site.Config); err != nil {
		return site, err
	}
	spec := SaaSProvisionSpecFor(op)
	targetRequest := ""
	if spec.RestoreMySQL != nil {
		targetRequest = op.Params.String("saasRequest")
	}
	if provisionPayload(spec) != digest || site.Config.String("saasMySQLTargetRequest") != targetRequest ||
		id != op.Resource.ID || site.Kind != "site" || site.Revision != op.Resource.Revision || site.Status != "pending" ||
		site.Config.String("type") != "static" || !site.Config.Bool("disabled") || site.Config.String("domains") != domain ||
		site.Config.String("instanceId") != op.Resource.Config.String("instanceId") || site.Config.String("databaseId") != op.Resource.Config.String("databaseId") ||
		site.Config.Bool("saasMySQLMessages") != (op.Params.String("saasMessageStorage") == "mysql") {
		return site, ErrRevision
	}
	key := saasintegration.ProvisionKey{Node: op.Params.String("saasNode"), Principal: op.Params.String("saasPrincipal"),
		Site: op.Params.String("saasSite"), Request: op.Params.String("saasRequest")}
	p, err := s.validateDomainPreparationTx(ctx, tx, activationKeyForPrepare(key), task.ID, op)
	if err != nil {
		return site, err
	}
	inst, err := s.saasProvisionInstance(ctx, tx, site.Config.String("instanceId"), "", op.Params.Int("saasNginxRevision"))
	if err != nil {
		return site, err
	}
	if mysql := op.Params.String("saasMySQL"); mysql != "" {
		if _, err = s.saasProvisionInstance(ctx, tx, mysql, "mysql", op.Params.Int("saasMySQLRevision")); err != nil {
			return site, err
		}
		var dbInstance, dbName, databaseState, dbConfig string
		var dbRevision int
		err = tx.QueryRowContext(ctx, `SELECT b.instance_id,b.database_name,r.status,r.revision,r.config FROM database_bindings b JOIN resources r ON r.id=b.resource_id AND r.kind='database' WHERE b.resource_id=?`, site.Config.String("databaseId")).Scan(&dbInstance, &dbName, &databaseState, &dbRevision, &dbConfig)
		if err != nil {
			return site, err
		}
		expectedState, expectedRevision := "pending", 1
		if p != nil {
			var phase int
			if err := tx.QueryRowContext(ctx, `SELECT effect_stage FROM saas_target_handoff_domain_preparations WHERE task_id=?`, task.ID).Scan(&phase); err != nil {
				return site, err
			}
			if phase >= DomainPrepareDatabaseReady {
				expectedState, expectedRevision = "ready", 2
			}
		}
		if dbInstance != mysql || dbName != "saas_"+op.Params.String("saasSite") || databaseState != expectedState || dbRevision != expectedRevision {
			return site, ErrRevision
		}
		if r := spec.RestoreMySQL; r != nil {
			var db model.Config
			if err := s.decode(dbConfig, &db); err != nil || db.String("saasMySQLTargetRequest") != targetRequest ||
				db.String("encoding") != r.Charset || db.String("collation") != r.Collation || db.String("privilege") != r.Privilege {
				return site, errors.Join(ErrRevision, err)
			}
		}
	}
	if p == nil {
		return site, s.checkSaaSAuthority(ctx, tx, inst.Config.Int("port"), domain, id, check)
	}
	if inst.Config.Int("port") != 80 {
		return site, saasintegration.ErrProvisionPreflight
	}
	for _, name := range p.Admission.Domains.Names() {
		if err := s.checkSaaSAuthorityExceptClaim(ctx, tx, 80, name, id, check, &key); err != nil {
			return site, err
		}
	}
	return site, nil
}

// Both the resource revision and successful task receipt become visible at
// the same commit. A crash before that leaves a task to reconcile, not success.
func (s *Store) CompleteSaaSPrepare(task string, site model.Resource) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := Now()
	r, err := tx.Exec(`UPDATE resources SET status='stopped',config=?,revision=revision+1,updated_at=? WHERE id=? AND revision=? AND status='pending'
 AND NOT EXISTS(SELECT 1 FROM saas_target_handoff_domain_preparations p WHERE p.resource_id=resources.id AND (p.task_id<>? OR p.effect_stage<>3))`, s.encode(site.Config), now, site.ID, site.Revision, task)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n != 1 {
		return ErrRevision
	}
	r, err = tx.Exec(`UPDATE tasks SET state='succeeded',error='',updated_at=? WHERE id=? AND resource_id=? AND operation='site.saas-prepare' AND state='running'`, now, task, site.ID)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n != 1 {
		return ErrRevision
	}
	r, err = tx.Exec(`UPDATE saas_provisions SET prepared_revision=? WHERE task_id=? AND resource_id=? AND prepared_revision=0`, site.Revision+1, task, site.ID)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n != 1 {
		return ErrRevision
	}
	return tx.Commit()
}

// Reconstruct the same request for both worker authorization and continuation.
func SaaSProvisionSpecFor(op model.Operation) saasintegration.ProvisionSpec {
	spec := saasintegration.ProvisionSpec{Domain: op.Resource.Config.String("domains"), Name: op.Params.String("saasName"), Bytes: int64(op.Params.Int("saasBytes")), MySQL: op.Params.String("saasMySQL"), MessageStorage: op.Params.String("saasMessageStorage"), PlatformPublic: op.Resource.Config.Bool("saasPlatformPublic")}
	r := saasintegration.MySQLHandoffPreparation{Charset: op.Params.String("saasRestoreCharset"), Collation: op.Params.String("saasRestoreCollation"), Privilege: op.Params.String("saasRestorePrivilege")}
	if r != (saasintegration.MySQLHandoffPreparation{}) {
		spec.RestoreMySQL = &r
	}
	return spec
}

// Continue the exact request. Claimed work may only observe existing state;
// the read-only executor is currently supported for preparations without MySQL.
func (s *Store) ContinueSaaSProvision(ctx context.Context, key saasintegration.ProvisionKey, grant saasintegration.ProvisionGrant, ip string, verify bool, authorize func(saasintegration.ProvisionSpec) bool, check func(model.Config, int, string) (bool, bool)) (saasintegration.ProvisionReceipt, error) {
	return s.continueSaaSProvision(ctx, key, grant, ip, verify, authorize, check, nil)
}

func (s *Store) ContinueSaaSHandoffDomainPreparation(ctx context.Context, key saasintegration.ActivationKey, in saasintegration.TargetHandoffDomainAdmission,
	grant saasintegration.ProvisionGrant, ip string, verify bool, authorize func() bool, check func(model.Config, int, string) (bool, bool)) (saasintegration.ProvisionReceipt, error) {
	proof, ok := in.Digest(key)
	if !ok || authorize == nil {
		return saasintegration.ProvisionReceipt{}, saasintegration.ErrProvisionDenied
	}
	return s.continueSaaSProvision(ctx, domainPrepareKey(key), grant, ip, verify, func(saasintegration.ProvisionSpec) bool { return authorize() }, check,
		&domainPreparation{in, proof})
}

func (s *Store) continueSaaSProvision(ctx context.Context, key saasintegration.ProvisionKey, grant saasintegration.ProvisionGrant, ip string, verify bool, authorize func(saasintegration.ProvisionSpec) bool, check func(model.Config, int, string) (bool, bool), expected *domainPreparation) (saasintegration.ProvisionReceipt, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return saasintegration.ProvisionReceipt{}, err
	}
	defer tx.Rollback()
	if detached, err := isSaaSSiteDetached(ctx, tx, key.Node, key.Site, ""); err != nil || detached {
		return saasintegration.ProvisionReceipt{}, errors.Join(saasintegration.ErrProvisionDenied, err)
	}
	receipt, site, digest, err := readSaaSProvision(ctx, tx, key)
	if err != nil {
		return receipt, err
	}
	if site != key.Site {
		return receipt, saasintegration.ErrProvisionMissing
	}
	var enc string
	if err = tx.QueryRowContext(ctx, `SELECT payload FROM tasks WHERE id=? AND operation='site.saas-prepare'`, receipt.Task).Scan(&enc); err != nil {
		return receipt, err
	}
	var op model.Operation
	if err = s.decode(enc, &op); err != nil {
		return receipt, err
	}
	spec := SaaSProvisionSpecFor(op)
	p, err := s.validateDomainPreparationTx(ctx, tx, activationKeyForPrepare(key), receipt.Task, op)
	if err != nil || (p == nil) != (expected == nil) || p != nil && p.Proof != expected.Proof {
		return saasintegration.ProvisionReceipt{}, errors.Join(err, saasintegration.ErrProvisionConflict)
	}
	if provisionPayload(spec) != digest || !authorize(spec) {
		return receipt, saasintegration.ErrProvisionDenied
	}
	if p != nil {
		if err := readDomainPreparationContinuation(ctx, tx, &receipt); err != nil {
			return saasintegration.ProvisionReceipt{}, err
		}
		receipt.DomainAdmission = p.Proof
	}
	// Responses lost after this operation can be checked against the same task.
	if receipt.State == "queued" || receipt.State == "running" || (receipt.State == "succeeded" && !receipt.Reconcile) {
		return receipt, nil
	}
	if (verify && !receipt.CanReconcile) || (!verify && !receipt.CanResume) {
		return receipt, saasintegration.ErrProvisionConflict
	}
	if _, err = s.validateSaaSPrepareTx(ctx, tx, model.Task{ID: receipt.Task}, op, check); err != nil {
		if errors.Is(err, ErrRevision) || errors.Is(err, sql.ErrNoRows) {
			err = saasintegration.ErrProvisionPreflight
		}
		return receipt, err
	}
	var locked bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_resource_locks original JOIN task_resource_locks active ON original.resource_key=active.resource_key
  JOIN tasks t ON active.task_id=t.id WHERE original.task_id=? AND t.state IN ('queued','running'))`, receipt.Task).Scan(&locked); err != nil {
		return receipt, err
	}
	if locked {
		return receipt, saasintegration.ErrProvisionBusy
	}
	op.Params["saasCertificate"], op.Params["saasCertificateExpiry"] = grant.Fingerprint, grant.Expires
	op.Params["saasVerifyOnly"] = verify
	if p != nil {
		// Claim uses this bit to distinguish resume from observation. The
		// durable effect stage, checked above, decides which is safe.
		if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_provisions SET execution_started=? WHERE task_id=?`, verify, receipt.Task)); err != nil {
			return receipt, err
		}
	}
	action := "resume"
	if verify {
		action = "reconcile"
	}
	result, err := tx.ExecContext(ctx, `UPDATE tasks SET state='queued',error='',payload=?,updated_at=? WHERE id=? AND state=?`, s.encode(op), Now(), receipt.Task, receipt.State)
	if err != nil {
		return receipt, err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return receipt, saasintegration.ErrProvisionConflict
	}
	prefix := "saas.site.provision."
	if p != nil {
		prefix = "saas.handoff.target.domains.prepare."
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES(?,?,?,?)`, prefix+action+":"+key.Principal, op.Resource.ID, ip, Now()); err != nil {
		return receipt, err
	}
	if !authorize(spec) {
		return receipt, saasintegration.ErrProvisionDenied
	}
	if err = tx.Commit(); err != nil {
		return receipt, err
	}
	receipt.State, receipt.CanResume, receipt.CanReconcile, receipt.Reconcile = "queued", false, false, false
	return receipt, nil
}

func (s *Store) ResolveSaaSProvision(ctx context.Context, key saasintegration.ProvisionKey) (string, error) {
	var resource string
	err := s.DB.QueryRowContext(ctx, `SELECT p.resource_id FROM saas_provisions p WHERE p.node_id=? AND p.principal=? AND p.site_id=?
 AND NOT EXISTS(SELECT 1 FROM saas_target_handoff_domain_preparations h WHERE h.resource_id=p.resource_id
    AND NOT EXISTS(SELECT 1 FROM saas_target_handoff_domain_adoptions d WHERE d.resource_id=h.resource_id))
 AND NOT EXISTS(SELECT 1 FROM saas_site_detachments d WHERE d.resource_id=p.resource_id)`, key.Node, key.Principal, key.Site).Scan(&resource)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return resource, err
}

func (s *Store) ListSaaSProvisions(ctx context.Context, key saasintegration.ProvisionKey, after string, limit int) ([]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT p.site_id FROM saas_provisions p JOIN resources r ON r.id=p.resource_id
  WHERE p.node_id=? AND p.principal=? AND p.site_id>?
    AND NOT EXISTS(SELECT 1 FROM saas_target_handoff_domain_preparations h WHERE h.resource_id=p.resource_id
    AND NOT EXISTS(SELECT 1 FROM saas_target_handoff_domain_adoptions d WHERE d.resource_id=h.resource_id))
    AND NOT EXISTS(SELECT 1 FROM saas_site_detachments d WHERE d.resource_id=p.resource_id)
  ORDER BY p.site_id LIMIT ?`, key.Node, key.Principal, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *Store) IsOwnedPreparedSaaSProvision(ctx context.Context, key saasintegration.ProvisionKey) (bool, error) {
	var owned bool
	err := s.DB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_provisions p JOIN resources r ON r.id=p.resource_id
  WHERE p.node_id=? AND p.principal=? AND p.site_id=? AND p.prepared_revision>0
  AND NOT EXISTS(SELECT 1 FROM saas_target_handoff_domain_preparations h WHERE h.resource_id=p.resource_id
    AND NOT EXISTS(SELECT 1 FROM saas_target_handoff_domain_adoptions d WHERE d.resource_id=h.resource_id))
  AND NOT EXISTS(SELECT 1 FROM saas_site_detachments d WHERE d.resource_id=p.resource_id) AND ((r.revision=p.prepared_revision AND r.status='stopped') OR
    (r.status='ready' AND EXISTS (SELECT 1 FROM saas_activations a JOIN tasks t ON t.id=a.task_id
      WHERE a.node_id=p.node_id AND a.principal=p.principal AND a.site_id=p.site_id AND a.resource_id=p.resource_id AND a.result_version=r.revision AND t.state='succeeded'))))`, key.Node, key.Principal, key.Site).Scan(&owned)
	return owned, err
}

func (s *Store) IsAvailableSaaSManualBinding(ctx context.Context, site, resource string) (bool, error) {
	var available bool
	err := s.DB.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM saas_provisions WHERE site_id=? OR resource_id=?
 UNION ALL SELECT 1 FROM saas_site_detachments WHERE site_id=? OR resource_id=?
 UNION ALL SELECT 1 FROM saas_target_handoff_domain_claims WHERE site_id=?)`, site, resource, site, resource, site).Scan(&available)
	return available, err
}
