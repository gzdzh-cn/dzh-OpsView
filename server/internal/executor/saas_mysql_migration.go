package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

const (
	saasMySQLMigrationOperation   = "dbadmin.saas-migrate"
	saasMySQLMigrationPreflight   = "dbadmin.saas-migrate-preflight"
	saasDatabaseMigrationLocked   = "本站 MySQL 源账号已锁定，正在核对停写"
	saasDatabaseMigrationMoved    = "本站 MySQL 候选数据已迁入，正在核对"
	saasDatabaseMigrationSwitched = "本站 MySQL 执行器已切换登记，正在核对原回执"
)

type saasMySQLMigrationBaseline struct {
	Key                                      saasintegration.ActivationKey
	Target                                   saasMySQLMigrationTarget
	Snapshot                                 saasMySQLDatabaseSnapshot
	DB, Name, Account, Grant, Stopped, Label string
	Version                                  int
}

type saasMySQLMigrationJournal struct {
	Baseline                               saasMySQLMigrationBaseline
	Task, Phase, Stage, Marker, NewAccount string
	Archive                                saasintegration.DatabaseArtifact
	TargetSnapshot                         saasMySQLDatabaseSnapshot
}

func (b saasMySQLMigrationBaseline) proof() string {
	bits, _ := json.Marshal(b)
	return saasHash(bits)
}

func (e *Engine) saasMySQLMigrationSource(ctx context.Context, key saasintegration.ActivationKey, db, from model.Resource) (saasMySQLRecycleObservation, error) {
	current, err := e.saasMySQLObserveRecycle(ctx, from, db, key.Site)
	if err != nil || !current.Present || e.saasMySQLIsolatedRecycle(ctx, from, db) != nil {
		return current, errSaaSConflict
	}
	n, err := e.saasMySQLRecycleSessions(ctx, from, db)
	if err != nil || n != 0 {
		return current, errSaaSConflict
	}
	return current, ctx.Err()
}

func (e *Engine) saasMySQLMigrationReadBaseline(ctx context.Context, key saasintegration.ActivationKey, source, from, to model.Resource, revision int, stopped, label string) (saasMySQLMigrationBaseline, error) {
	if source.Config.Bool("saasMySQLMessages") && (!saasLocalMySQLMessageInstance(from) || !saasLocalMySQLMessageInstance(to)) {
		return saasMySQLMigrationBaseline{}, errSaaSConflict
	}

	var none saasMySQLMigrationBaseline
	target, err := e.saasMySQLCheckMigrationTarget(ctx, key, source, from, to, label)
	if err != nil {
		return none, err
	}
	current, err := e.saasMySQLMigrationSource(ctx, key, source, from)
	if err != nil || current.Locked || current.Server != target.Source.UUID ||
		e.saasProbeMySQLAccount(ctx, from, source.Name, source.Config.String("username"), source.Config.String("password")) != "verified" {
		return none, errSaaSConflict
	}
	snapshot, err := e.saasMySQLRecycleSnapshot(ctx, from, source)
	if err != nil {
		return none, err
	}
	return saasMySQLMigrationBaseline{Key: key, Target: target, Snapshot: snapshot, DB: source.ID, Name: source.Name,
		Account: current.Account, Grant: current.Level, Stopped: stopped, Label: label, Version: revision}, ctx.Err()
}

type saasMySQLMigrationAccount struct {
	Fingerprint, Owner string
	Locked             bool
}

func (e *Engine) saasMySQLReadMigrationAccount(ctx context.Context, i model.Resource, user string) (*saasMySQLMigrationAccount, error) {
	q := "SELECT JSON_OBJECT('owner',COALESCE(JSON_UNQUOTE(JSON_EXTRACT(User_attributes,'$.metadata.opsview_move')),'')," +
		"'locked',account_locked,'fingerprint',SHA2(CONCAT_WS(':',plugin,authentication_string,password_last_changed),256)," +
		"'valid',CAST((password_expired='N' AND plugin='caching_sha2_password' AND " +
		"COALESCE(JSON_CONTAINS_PATH(User_attributes,'one','$.additional_password','$.multi_factor_authentication','$.Password_locking'),0)=0) AS UNSIGNED)," +
		"'host',Host) FROM mysql.user WHERE User=" + sqlLiteral(user) + " LIMIT 2;"
	rows, err := dbJSONRows(e, ctx, i, "", q)
	if err != nil || len(rows) > 1 {
		return nil, errSaaSConflict
	}
	if len(rows) == 0 {
		return nil, ctx.Err()
	}
	value := rows[0]
	if value.Int("valid") != 1 || value.String("host") != "127.0.0.1" || !saasDigest.MatchString(value.String("fingerprint")) ||
		value.String("locked") != "Y" && value.String("locked") != "N" {
		return nil, errSaaSConflict
	}
	return &saasMySQLMigrationAccount{Fingerprint: value.String("fingerprint"), Owner: value.String("owner"), Locked: value.String("locked") == "Y"}, ctx.Err()
}

// Executes only under the Linux stopped-ingress, site and database locks.
// The source remains permanently separate, with its old account locked. The
// caller must hold the panel's old and new binding reservations until it
// commits the successful executor receipt.
func (e *Engine) saasMySQLMigrationLocked(ctx context.Context, op model.Operation, stopped string, verifyStopped func() error, emit func(string)) (_ model.Config, retErr error) {
	ref, p := op.Resource, op.Params
	key := saasintegration.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	label, task, dstID, proof := p.String("targetLabel"), p.String("task"), p.String("targetInstance"), p.String("moveProof")
	schema, user := saasintegration.MigrationDatabaseNames(key.Site, label, key.Request)
	preview := op.Name == saasMySQLMigrationPreflight
	if !key.Valid() || !saasID.MatchString(ref.ID) || !saasID.MatchString(dstID) || !saasDigest.MatchString(stopped) || ref.Revision < 1 ||
		schema == "" || !validDBPassword(ref.Config.String("password")) || verifyStopped == nil ||
		!preview && (op.Name != saasMySQLMigrationOperation || !saasID.MatchString(task) || !saasDigest.MatchString(proof)) {
		return nil, errSaaSConflict
	}
	if err := verifyStopped(); err != nil {
		return nil, err
	}
	to, err := e.load(dstID)
	if err != nil {
		return nil, err
	}
	source, from, sourceOK := e.saasMySQLLocalDatabase(ref, key.Site)
	if preview {
		if !sourceOK || source.Config.String("password") != ref.Config.String("password") {
			return nil, errSaaSConflict
		}
		b, err := e.saasMySQLMigrationReadBaseline(ctx, key, source, from, to, ref.Revision, stopped, label)
		if err != nil {
			return nil, err
		}
		return model.Config{"state": "ready", "proof": b.proof()}, ctx.Err()
	}
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	dir := filepath.Join("saas-db-moves", ref.ID)
	for _, path := range []string{"saas-db-moves", dir} {
		if err := saasMkdir(root, path, 0700); err != nil {
			return nil, err
		}
	}
	journal := filepath.Join(dir, key.Request+".json")
	var record saasMySQLMigrationJournal
	defer func() {
		if retErr != nil && record.Phase != "" {
			switch record.Phase {
			case "prepared", "backed_up", "staged", "creating_target", "moving", "creating_account", "granting", "unlocking", "done":
				retErr = fmt.Errorf("MySQL migration at %s: %w", record.Phase, retErr)
			}
		}
	}()
	load := saasLoad(root, journal, &record)
	save := func(phase string) error { record.Phase = phase; return saasJSON(root, journal, record) }
	blocked := model.Config{"state": "blocked", "blocker": "DATABASE_MIGRATION_BASELINE_CHANGED"}
	if errors.Is(load, os.ErrNotExist) {
		if !sourceOK || source.Config.String("password") != ref.Config.String("password") {
			return blocked, nil
		}
		base, err := e.saasMySQLMigrationReadBaseline(ctx, key, source, from, to, ref.Revision, stopped, label)
		if err != nil || base.proof() != proof {
			return blocked, nil
		}
		record = saasMySQLMigrationJournal{Baseline: base, Task: task}
		if err := save("prepared"); err != nil {
			return nil, err
		}
	} else if load != nil || record.Task != task || record.Baseline.proof() != proof || record.Baseline.Key != key ||
		record.Baseline.DB != ref.ID || record.Baseline.Name != ref.Name || record.Baseline.Label != label || record.Baseline.Stopped != stopped ||
		record.Baseline.Version != ref.Revision || record.Baseline.Target.Target.Instance != dstID || record.Baseline.Target.Schema != schema ||
		record.Baseline.Target.Account != user || record.Baseline.Target.Source.Instance != ref.Config.String("instanceId") {
		return nil, errSaaSConflict
	}
	base := record.Baseline
	oldID := "saas-db-src-" + task
	if !sourceOK {
		// e.save(target) can commit before the original executor receipt. The
		// source is then readable only via the same original sealed journal.
		if record.Phase != "unlocking" && record.Phase != "done" {
			return nil, errSaaSConflict
		}
		targetNow, err := e.load(ref.ID)
		if err != nil || targetNow.Name != schema || targetNow.Config.String("username") != user ||
			targetNow.Config.String("instanceId") != dstID || targetNow.Config.String("saasMigrationRequest") != key.Request ||
			targetNow.Config.String("saasMigrationLabel") != label || targetNow.Config.String("password") != ref.Config.String("password") {
			return nil, errSaaSConflict
		}
		source, err = e.load(oldID)
		if err != nil || source.Kind != "migration-source" || source.Config.String("saasMoveRequest") != key.Request ||
			source.Config.String("saasMoveDatabaseId") != ref.ID || source.Name != ref.Name || source.Config.String("instanceId") != base.Target.Source.Instance {
			return nil, errSaaSConflict
		}
		source.ID, source.Kind = ref.ID, ref.Kind
		from, err = e.load(source.Config.String("instanceId"))
		if err != nil {
			return nil, err
		}
	}
	if source.Config.String("password") != ref.Config.String("password") {
		return nil, errSaaSConflict
	}
	serversMatch := func() bool {
		a, err := e.saasMySQLMigrationServer(ctx, from, true)
		if err != nil || a != base.Target.Source {
			return false
		}
		if from.ID == to.ID {
			return a == base.Target.Target
		}
		b, err := e.saasMySQLMigrationServer(ctx, to, true)
		return err == nil && b == base.Target.Target
	}
	sourceAccount := func() (saasMySQLRecycleObservation, error) {
		if !serversMatch() {
			return saasMySQLRecycleObservation{}, errSaaSConflict
		}
		a, err := e.saasMySQLMigrationSource(ctx, key, source, from)
		if err != nil || a.Account != base.Account || a.Level != base.Grant || a.Server != base.Target.Source.UUID {
			return a, errSaaSConflict
		}
		return a, ctx.Err()
	}
	sourceFrozen := func() bool {
		a, err := sourceAccount()
		if err != nil || !a.Locked {
			return false
		}
		s, err := e.saasMySQLRecycleSnapshot(ctx, from, source)
		return err == nil && s == base.Snapshot
	}
	if record.Phase == "prepared" {
		a, err := sourceAccount()
		if err != nil || verifyStopped() != nil {
			return nil, errSaaSConflict
		}
		if !a.Locked {
			if t, err := e.saasMySQLCheckMigrationTarget(ctx, key, source, from, to, label); err != nil || t != base.Target {
				return nil, errSaaSConflict
			}
			actual, err := e.saasMySQLRecycleSnapshot(ctx, from, source)
			if err != nil || actual != base.Snapshot {
				return nil, errSaaSConflict
			}
			if err := e.dbRun(ctx, from, "", "ALTER USER "+sqlLiteral(source.Config.String("username"))+"@'127.0.0.1' ACCOUNT LOCK;"); err != nil {
				return nil, err
			}
			emit(saasDatabaseMigrationLocked)
		}
		if !sourceFrozen() {
			return nil, errSaaSConflict
		}
		b, err := e.saasMySQLBackupLocked(ctx, op, emit)
		if err != nil || b.String("state") != "ready" || b.String("request_id") != key.Request {
			return nil, errSaaSConflict
		}
		record.Archive = saasintegration.DatabaseArtifact{SHA256: b.String("sha256"), Bytes: int64(b.Int("bytes")), CreatedAt: b.String("created_at")}
		if !record.Archive.Valid() || !sourceFrozen() {
			return nil, errSaaSConflict
		}
		if err := save("backed_up"); err != nil {
			return nil, err
		}
	}
	backup, err := e.load("saas-db-" + task)
	if err != nil || backup.Kind != "backup" || !backup.Config.Bool("saasMigrationArchive") || !backup.Config.Bool("recycleOnly") ||
		backup.Config.String("targetId") != ref.ID || backup.Config.String("saasInstance") != from.ID || backup.Config.Int("saasVersion") != ref.Revision ||
		backup.Config.String("saasNode") != key.Node || backup.Config.String("saasPrincipal") != key.Principal ||
		backup.Config.String("saasSite") != key.Site || backup.Config.String("saasRequest") != key.Request {
		return nil, errSaaSConflict
	}
	artifact, err := saasVerifyMySQLArchive(ctx, root, filepath.Join("backups", backup.ID), backup)
	if err != nil || *artifact != record.Archive {
		return nil, errSaaSConflict
	}
	if record.Phase == "backed_up" {
		if !sourceFrozen() || verifyStopped() != nil {
			return nil, errSaaSConflict
		}
		if err := e.saasMySQLStageRecycleContents(ctx, root, to, backup, base.Snapshot, *artifact, func(stage string, snap saasMySQLDatabaseSnapshot) error {
			record.Stage, record.TargetSnapshot = stage, snap
			return save("staged")
		}); err != nil {
			return nil, err
		}
	}
	if !saasRestoreStageName.MatchString(record.Stage) || !record.TargetSnapshot.valid() || record.TargetSnapshot.Content != base.Snapshot.Content {
		return nil, errSaaSConflict
	}
	marker := "ovmove" + task
	exact := func(name string) bool {
		snap, err := e.saasMySQLRecycleSnapshot(ctx, to, model.Resource{Name: name})
		return err == nil && snap == record.TargetSnapshot
	}
	onlyMarker := func(name string) bool {
		tables, err := e.saasMySQLRestoreTables(ctx, to, name)
		if err != nil || !slices.Equal(tables, []string{marker}) {
			return false
		}
		id, err := e.saasMySQLRestoreMarker(ctx, to, name, marker)
		return err == nil && (record.Marker == "" || id == record.Marker)
	}
	if record.Phase == "staged" {
		if !sourceFrozen() || !exact(record.Stage) || verifyStopped() != nil {
			return nil, errSaaSConflict
		}
		if err := save("creating_target"); err != nil {
			return nil, err
		}
	}
	if record.Phase == "creating_target" {
		candidate := model.Resource{Name: schema, Config: model.Config{"username": user}}
		vacant := e.databaseVacant(ctx, to, candidate)
		if !serversMatch() || e.saasMySQLMigrationNoHeldGrants(ctx, to, schema, user) != nil {
			return nil, errSaaSConflict
		}
		if vacant == nil {
			name := dbQuote(schema, false)
			if err := e.dbRun(ctx, to, "", "CREATE DATABASE "+name+" CHARACTER SET "+base.Snapshot.Charset+" COLLATE "+base.Snapshot.Collation+";\nCREATE TABLE "+name+"."+dbQuote(marker, false)+" (id INT PRIMARY KEY) ENGINE=InnoDB;"); err != nil {
				return nil, err
			}
		} else if !errors.Is(vacant, errDatabasePresent) {
			return nil, vacant
		}
		existing, err := e.saasMySQLReadMigrationAccount(ctx, to, user)
		if err != nil || existing != nil || !onlyMarker(schema) || !exact(record.Stage) {
			return nil, errSaaSConflict
		}
		record.Marker, err = e.saasMySQLRestoreMarker(ctx, to, schema, marker)
		if err != nil {
			return nil, err
		}
		if err := save("moving"); err != nil {
			return nil, err
		}
	}
	if record.Phase == "moving" {
		existing, err := e.saasMySQLReadMigrationAccount(ctx, to, user)
		if err != nil || existing != nil || record.Marker == "" || !serversMatch() || verifyStopped() != nil ||
			e.saasMySQLMigrationNoHeldGrants(ctx, to, schema, user) != nil {
			return nil, errSaaSConflict
		}
		if onlyMarker(schema) {
			if !exact(record.Stage) {
				return nil, errSaaSConflict
			}
			if err := e.saasMySQLMoveStagedTables(ctx, to, record.Stage, schema, marker); err != nil {
				return nil, err
			}
			emit(saasDatabaseMigrationMoved)
		}
		if !onlyMarker(record.Stage) || !exact(schema) {
			return nil, errSaaSConflict
		}
		if err := save("creating_account"); err != nil {
			return nil, err
		}
	}
	// Preserve the original private credential; the new account name is
	// distinct, and the source account remains locked.
	target := source
	target.Name, target.Config = schema, mapClone(source.Config)
	target.Config["username"], target.Config["owner"], target.Config["instanceId"] = user, user, to.ID
	target.Config["saasMigrationRequest"], target.Config["saasMigrationLabel"] = key.Request, label
	target.Config["encoding"], target.Config["collation"] = base.Snapshot.Charset, base.Snapshot.Collation
	target.Config["privilege"] = base.Grant
	account := sqlLiteral(user) + "@'127.0.0.1'"
	getAccount := func() (*saasMySQLMigrationAccount, error) {
		c, err := e.saasMySQLReadMigrationAccount(ctx, to, user)
		if err != nil || c != nil && (c.Owner != task || record.NewAccount != "" && c.Fingerprint != record.NewAccount) {
			return nil, errSaaSConflict
		}
		return c, ctx.Err()
	}
	if record.Phase == "creating_account" {
		if !onlyMarker(record.Stage) || !exact(schema) || !serversMatch() || verifyStopped() != nil {
			return nil, errSaaSConflict
		}
		a, err := getAccount()
		if err != nil {
			return nil, err
		}
		if a == nil {
			if e.saasMySQLMigrationNoHeldGrants(ctx, to, schema, user) != nil {
				return nil, errSaaSConflict
			}
			attr := `{"opsview_move":"` + task + `"}`
			if err := e.dbRun(ctx, to, "", "CREATE USER "+account+" IDENTIFIED WITH caching_sha2_password BY "+sqlLiteral(ref.Config.String("password"))+" ACCOUNT LOCK ATTRIBUTE "+sqlLiteral(attr)+";"); err != nil {
				return nil, err
			}
			a, err = getAccount()
		}
		if err != nil || a == nil || !a.Locked || e.saasReadMySQLGrant(ctx, to, key.Site, target) != "none" {
			return nil, errSaaSConflict
		}
		record.NewAccount = a.Fingerprint
		if err := save("granting"); err != nil {
			return nil, err
		}
	}
	if record.Phase == "granting" {
		a, err := getAccount()
		if err != nil || a == nil || !a.Locked || record.NewAccount == "" || !exact(schema) || !onlyMarker(record.Stage) || !serversMatch() || verifyStopped() != nil {
			return nil, errSaaSConflict
		}
		level := e.saasReadMySQLGrant(ctx, to, key.Site, target)
		if level == "none" {
			literal, known := e.saasMySQLLiteralGrants(ctx, to)
			grant := saasMySQLGrantForResource(key.Site, target, literal)
			if !known || grant == "" || e.saasMySQLIsolatedRecycle(ctx, to, target) != nil {
				return nil, errSaaSConflict
			}
			if err := e.dbRun(ctx, to, "", "GRANT "+saasMySQLPrivilegeSQL(base.Grant)+" ON "+grant+".* TO "+account+";"); err != nil {
				return nil, err
			}
		}
		if e.saasReadMySQLGrant(ctx, to, key.Site, target) != base.Grant || e.saasMySQLIsolatedRecycle(ctx, to, target) != nil {
			return nil, errSaaSConflict
		}
		if err := save("unlocking"); err != nil {
			return nil, err
		}
	}
	if record.Phase != "unlocking" && record.Phase != "done" {
		return nil, errSaaSConflict
	}
	if !sourceFrozen() || !exact(schema) || verifyStopped() != nil || record.NewAccount == "" || record.Marker == "" ||
		record.Phase == "unlocking" && !onlyMarker(record.Stage) || e.saasReadMySQLGrant(ctx, to, key.Site, target) != base.Grant ||
		e.saasMySQLIsolatedRecycle(ctx, to, target) != nil {
		return nil, errSaaSConflict
	}
	actual, err := getAccount()
	if err != nil || actual == nil {
		return nil, errSaaSConflict
	}
	if actual.Locked {
		if record.Phase != "unlocking" || !sourceOK {
			return nil, errSaaSConflict
		}
		if err := e.dbRun(ctx, to, "", "ALTER USER "+account+" ACCOUNT UNLOCK;"); err != nil {
			return nil, err
		}
	}
	if e.saasProbeMySQLAccount(ctx, to, schema, user, ref.Config.String("password")) != "verified" || verifyStopped() != nil {
		return nil, errSaaSConflict
	}
	if err := e.saasRefreshMySQLMessageCredential(ctx, op.Params.String("siteResource"), key.Site, ref, from, target, to); err != nil {
		return nil, err
	}
	if sourceOK {
		old := source
		old.ID, old.Kind, old.Status = oldID, "migration-source", "stopped"
		old.Config = mapClone(source.Config)
		old.Config["saasMoveRequest"], old.Config["saasMoveDatabaseId"] = key.Request, ref.ID
		if err := e.save(old); err != nil {
			return nil, err
		}
		if err := saasSyncDir(root, "state"); err != nil {
			return nil, err
		}
		if err := e.save(target); err != nil {
			return nil, err
		}
		if err := saasSyncDir(root, "state"); err != nil {
			return nil, err
		}
		emit(saasDatabaseMigrationSwitched)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := save("done"); err != nil {
		return nil, err
	}
	if onlyMarker(record.Stage) {
		if err := e.dbRun(ctx, to, "", "DROP DATABASE "+dbQuote(record.Stage, false)+";"); err != nil {
			return nil, err
		}
	}
	return model.Config{"state": "ready", "request_id": key.Request, "target_instance_id": to.ID, "target_name": schema,
		"privilege": base.Grant, "encoding": base.Snapshot.Charset, "collation": base.Snapshot.Collation, "sha256": artifact.SHA256,
		"bytes": int(artifact.Bytes), "created_at": artifact.CreatedAt}, ctx.Err()
}
