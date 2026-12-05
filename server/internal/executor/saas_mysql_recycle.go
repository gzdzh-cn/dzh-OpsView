package executor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

const (
	saasMySQLRecycleOperation  = "dbadmin.saas-recycle"
	saasMySQLRecyclePreflight  = "dbadmin.saas-recycle-preflight"
	saasDatabaseRecycleReady   = "本站 MySQL 已停写并核验回收备份"
	saasDatabaseRecycleDropped = "本站 MySQL 已删除在线库，正在核对原回执"
)

type saasMySQLRecycleTarget struct {
	Key      saasintegration.ActivationKey
	Database string
	Instance string
	Task     string
	Version  int
	Port     int
	Server   string
	Account  string
	Level    string
	Proof    string
	Stopped  string
}

type saasMySQLRecycleReceipt struct {
	Target   saasMySQLRecycleTarget
	Snapshot saasMySQLDatabaseSnapshot
	Archive  saasintegration.DatabaseArtifact
	Phase    string
}

type saasMySQLRecycleObservation struct {
	Server, Account, Level string
	Locked, Present        bool
}

func saasMySQLRecycleProof(target saasMySQLRecycleTarget, snapshot saasMySQLDatabaseSnapshot) string {
	// The task ID does not exist during preflight. Bind the original request
	// and scope, and require the task ID separately when executing it.
	target.Task, target.Proof = "", ""
	b, _ := json.Marshal(struct {
		Target   saasMySQLRecycleTarget
		Snapshot saasMySQLDatabaseSnapshot
	}{target, snapshot})
	return saasHash(b)
}

func (e *Engine) saasMySQLObserveRecycle(ctx context.Context, instance, db model.Resource, site string) (saasMySQLRecycleObservation, error) {
	var out saasMySQLRecycleObservation
	var username = sqlLiteral(db.Config.String("username"))
	q := "SELECT JSON_OBJECT('server',@@server_uuid,'locked',account_locked,'fingerprint',SHA2(CONCAT_WS(':',plugin,authentication_string,password_last_changed),256)) " +
		"FROM mysql.user WHERE User=" + username + " AND Host='127.0.0.1' AND password_expired='N' " +
		"AND @@VERSION REGEXP '^8[.]4[.][0-9]+([-+].*)?$' AND @@GLOBAL.mandatory_roles='' " +
		"AND plugin IN ('caching_sha2_password','mysql_native_password') AND " +
		"COALESCE(JSON_CONTAINS_PATH(User_attributes,'one','$.additional_password','$.multi_factor_authentication','$.Password_locking'),0)=0 " +
		"AND (SELECT COUNT(*) FROM mysql.user AS copies WHERE copies.User=" + username + ")=1;"
	rows, err := dbJSONRows(e, ctx, instance, "", q)
	if err != nil || len(rows) != 1 || !saasDigest.MatchString(rows[0].String("fingerprint")) ||
		!saasID.MatchString(strings.ReplaceAll(rows[0].String("server"), "-", "")) ||
		(rows[0].String("locked") != "N" && rows[0].String("locked") != "Y") {
		return out, errSaaSConflict
	}
	out = saasMySQLRecycleObservation{Server: rows[0].String("server"), Account: rows[0].String("fingerprint"),
		Locked: rows[0].String("locked") == "Y", Level: e.saasReadMySQLGrant(ctx, instance, site, db)}
	if saasMySQLPrivilegeSQL(out.Level) == "" {
		return out, errSaaSConflict
	}
	schema := sqlLiteral(db.Name)
	count, err := e.scalar(ctx, instance, "", "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME="+schema+";")
	if err != nil || count > 1 {
		return out, errSaaSConflict
	}
	out.Present = count == 1
	return out, nil
}

// Verify there are no other schema/table/column/routine grants on this
// dedicated schema. The administrator connection remains a trusted operator.
func (e *Engine) saasMySQLIsolatedRecycle(ctx context.Context, instance, db model.Resource) error {
	schema, user := sqlLiteral(db.Name), sqlLiteral(db.Config.String("username"))
	literal, known := e.saasMySQLLiteralGrants(ctx, instance)
	if !known {
		return errSaaSConflict
	}
	match := schema + " LIKE Db"
	if literal {
		match = schema + " = Db"
	}
	q := "SELECT (SELECT COUNT(*) FROM mysql.db WHERE " + match + " AND NOT(User=" + user + " AND Host='127.0.0.1'))" +
		"+(SELECT COUNT(*) FROM mysql.tables_priv WHERE Db=" + schema + ")" +
		"+(SELECT COUNT(*) FROM mysql.columns_priv WHERE Db=" + schema + ")" +
		"+(SELECT COUNT(*) FROM mysql.procs_priv WHERE Db=" + schema + ");"
	count, err := e.scalar(ctx, instance, "", q)
	if err != nil || count != 0 {
		return errSaaSConflict
	}
	return nil
}

func (e *Engine) saasMySQLRecycleSessions(ctx context.Context, instance, db model.Resource) (int64, error) {
	return e.scalar(ctx, instance, "", "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE ID<>CONNECTION_ID() AND (USER="+
		sqlLiteral(db.Config.String("username"))+" OR DB="+sqlLiteral(db.Name)+");")
}

type saasMySQLRecycleTable struct {
	Name, Definition, Checksum string
	Rows                       int64
}

type saasMySQLDatabaseSnapshot struct {
	Charset, Collation, Content, Identity string
}

func (s saasMySQLDatabaseSnapshot) valid() bool {
	return logicSQLName(s.Charset) && logicSQLName(s.Collation) && saasDigest.MatchString(s.Content) && saasDigest.MatchString(s.Identity)
}

var mysqlExplicitColumnCharset = regexp.MustCompile(` CHARACTER SET ([a-z0-9_]+) COLLATE ([a-z0-9_]+)`)

// A dump can restore an inherited collation as an explicit collation. The
// collation still determines the same charset. Ignore the redundant clause
// in the portable digest, but preserve quoted comments/defaults and retain
// the exact DDL separately in the original schema's identity digest.
func saasMySQLPortableDDL(ddl string) string {
	var out strings.Builder
	appendCode := func(code string) {
		end := 0
		for _, m := range mysqlExplicitColumnCharset.FindAllStringSubmatchIndex(code, -1) {
			if strings.HasPrefix(code[m[4]:m[5]], code[m[2]:m[3]]+"_") {
				out.WriteString(code[end:m[0]])
				out.WriteString(code[m[3]:m[1]])
				end = m[1]
			}
		}
		out.WriteString(code[end:])
	}
	cursor := 0
	for i := 0; i < len(ddl); {
		quote := ddl[i]
		if quote != '\'' && quote != '"' && quote != '`' {
			i++
			continue
		}
		appendCode(ddl[cursor:i])
		start := i
		for i++; i < len(ddl); i++ {
			if ddl[i] == '\\' && quote != '`' && i+1 < len(ddl) {
				i++
				continue
			}
			if ddl[i] == quote {
				i++
				if i == len(ddl) || ddl[i] != quote {
					break
				}
			}
		}
		out.WriteString(ddl[start:i])
		cursor = i
	}
	appendCode(ddl[cursor:])
	return out.String()
}

// Fixed probes on the exact dedicated schema. Detect nontransactional tables,
// routines and other objects that require a separate stop/restore strategy.
func (e *Engine) saasMySQLRecycleSnapshot(ctx context.Context, instance, db model.Resource) (saasMySQLDatabaseSnapshot, error) {
	var out saasMySQLDatabaseSnapshot
	schema := sqlLiteral(db.Name)
	q := "SELECT (SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=" + schema + " AND (ENGINE IS NULL OR ENGINE<>'InnoDB'))" +
		"+(SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=" + schema + ")" +
		"+(SELECT COUNT(*) FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA=" + schema + ")" +
		"+(SELECT COUNT(*) FROM information_schema.EVENTS WHERE EVENT_SCHEMA=" + schema + ")" +
		"+(SELECT COUNT(*) FROM information_schema.KEY_COLUMN_USAGE WHERE REFERENCED_TABLE_SCHEMA IS NOT NULL AND " +
		"((TABLE_SCHEMA=" + schema + " AND REFERENCED_TABLE_SCHEMA<>" + schema + ") OR (TABLE_SCHEMA<>" + schema + " AND REFERENCED_TABLE_SCHEMA=" + schema + ")));"
	n, err := e.scalar(ctx, instance, "", q)
	if err != nil || n != 0 {
		return out, errSaaSConflict
	}
	settings, err := dbJSONRows(e, ctx, instance, "", "SELECT JSON_OBJECT('charset',DEFAULT_CHARACTER_SET_NAME,'collation',DEFAULT_COLLATION_NAME) "+
		"FROM information_schema.SCHEMATA WHERE SCHEMA_NAME="+schema+";")
	if err != nil || len(settings) != 1 {
		return out, errSaaSConflict
	}
	tables, err := dbJSONRows(e, ctx, instance, "", "SELECT JSON_OBJECT('name',t.TABLE_NAME,'id',CAST(i.TABLE_ID AS CHAR)) FROM information_schema.TABLES t "+
		"LEFT JOIN information_schema.INNODB_TABLES i ON BINARY i.NAME=BINARY CONCAT(t.TABLE_SCHEMA,'/',t.TABLE_NAME) WHERE t.TABLE_SCHEMA="+schema+" ORDER BY BINARY t.TABLE_NAME LIMIT 1001;")
	if err != nil || len(tables) > 1000 {
		return out, errSaaSConflict
	}
	registration := struct {
		Charset, Collation, RowsSHA256 string
		Tables                         []saasMySQLRecycleTable
	}{Charset: settings[0].String("charset"), Collation: settings[0].String("collation")}
	identities := make([][3]string, 0, len(tables))
	for _, entry := range tables {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		name, id := entry.String("name"), entry.String("id")
		if !logicSQLName(name) || id == "" {
			return out, errSaaSConflict
		}
		quoted := dbQuote(name, false)
		table := saasMySQLRecycleTable{Name: name}
		var rows int
		truncated := false
		if err := e.sql(ctx, instance, db.Name, strings.NewReader("SET SESSION sql_mode='NO_ENGINE_SUBSTITUTION'; SHOW CREATE TABLE "+quoted+";"), func(line string) {
			if len(line) >= 8192 || len(table.Definition)+len(line)+1 > 128<<10 {
				truncated = true
				return
			}
			rows++
			table.Definition += line + "\n"
		}); err != nil || truncated || rows == 0 || !strings.HasPrefix(table.Definition, name+"\tCREATE TABLE ") {
			return out, errSaaSConflict
		}
		seen := 0
		if err := e.sql(ctx, instance, db.Name, strings.NewReader("CHECKSUM TABLE "+quoted+" EXTENDED;"), func(line string) {
			seen++
			parts := strings.Split(line, "\t")
			if len(parts) == 2 && parts[0] == db.Name+"."+name {
				table.Checksum = parts[1]
			}
		}); err != nil || seen != 1 {
			return out, errSaaSConflict
		}
		if _, err := strconv.ParseUint(table.Checksum, 10, 64); err != nil {
			return out, errSaaSConflict
		}
		table.Rows, err = e.scalar(ctx, instance, db.Name, "SELECT COUNT(*) FROM "+quoted+";")
		if err != nil {
			return out, err
		}
		identities = append(identities, [3]string{name, id, saasHash([]byte(table.Definition))})
		table.Definition = saasMySQLPortableDDL(table.Definition)
		registration.Tables = append(registration.Tables, table)
	}
	registration.RowsSHA256, err = e.saasMySQLRecycleRows(ctx, instance, db.Name)
	if err != nil {
		return out, err
	}
	content, err := json.Marshal(registration)
	if err != nil {
		return out, err
	}
	identity, err := json.Marshal(identities)
	if err != nil {
		return out, err
	}
	out = saasMySQLDatabaseSnapshot{Charset: registration.Charset, Collation: registration.Collation, Content: saasHash(content), Identity: saasHash(identity)}
	if !out.valid() {
		return saasMySQLDatabaseSnapshot{}, errSaaSConflict
	}
	return out, nil
}

// Called while the database and site executor locks are held. verifyStopped
// reconciles the original stopped site baseline before a database mutation.
func (e *Engine) saasMySQLRecycleLocked(ctx context.Context, op model.Operation, stoppedBinding string, verifyStopped func() error, emit func(string)) (model.Config, error) {
	ref, p := op.Resource, op.Params
	key := saasintegration.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	task := p.String("task")
	preflight := op.Name == saasMySQLRecyclePreflight
	proof := p.String("recycleProof")
	if !key.Valid() || ref.Revision < 1 || !saasDigest.MatchString(stoppedBinding) || verifyStopped == nil ||
		(!preflight && (op.Name != saasMySQLRecycleOperation || !saasID.MatchString(task) || !saasDigest.MatchString(proof))) {
		return nil, errSaaSConflict
	}
	if err := verifyStopped(); err != nil {
		return nil, err
	}
	actual, instance, ok := e.saasMySQLLocalDatabase(ref, key.Site)
	if !ok && !preflight {
		actual, instance, ok = e.saasMySQLLocalDatabaseWithState(ref, key.Site, "recycled")
	}
	if !ok || actual.Config.String("password") != ref.Config.String("password") {
		return nil, errSaaSConflict
	}
	if preflight {
		return e.saasMySQLRecyclePreviewLocked(ctx, key, ref, actual, instance, stoppedBinding)
	}
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	dir := filepath.Join("saas-db-recycles", ref.ID)
	for _, path := range []string{"saas-db-recycles", dir} {
		if err := saasMkdir(root, path, 0700); err != nil {
			return nil, err
		}
	}
	journal := filepath.Join(dir, key.Request+".json")
	var record saasMySQLRecycleReceipt
	recordErr := saasLoad(root, journal, &record)
	observed, err := e.saasMySQLObserveRecycle(ctx, instance, actual, key.Site)
	if err != nil {
		return nil, err
	}
	target := saasMySQLRecycleTarget{Key: key, Database: actual.ID, Instance: instance.ID,
		Task: task, Version: ref.Revision, Port: instance.Config.Int("port"), Server: observed.Server, Account: observed.Account, Level: observed.Level,
		Proof: proof, Stopped: stoppedBinding}
	save := func(phase string) error {
		record.Phase = phase
		return saasJSON(root, journal, record)
	}
	sessionsClear := func() error {
		active, err := e.saasMySQLRecycleSessions(ctx, instance, actual)
		if err != nil || active != 0 {
			return errSaaSConflict
		}
		return ctx.Err()
	}
	if err := e.saasMySQLIsolatedRecycle(ctx, instance, actual); err != nil {
		return nil, err
	}
	switch {
	case errors.Is(recordErr, os.ErrNotExist):
		if actual.Status != "ready" || !observed.Present || observed.Locked || sessionsClear() != nil ||
			e.saasProbeMySQLAccount(ctx, instance, actual.Name, actual.Config.String("username"), actual.Config.String("password")) != "verified" {
			return model.Config{"state": "blocked", "blocker": "DATABASE_RECYCLE_BASELINE_CHANGED"}, nil
		}
		snapshot, err := e.saasMySQLRecycleSnapshot(ctx, instance, actual)
		if err != nil || saasMySQLRecycleProof(target, snapshot) != proof {
			return model.Config{"state": "blocked", "blocker": "DATABASE_RECYCLE_BASELINE_CHANGED"}, nil
		}
		record = saasMySQLRecycleReceipt{Target: target, Snapshot: snapshot}
		if err := save("prepared"); err != nil {
			return nil, err
		}
	case recordErr != nil || record.Target != target || !record.Snapshot.valid():
		return nil, errSaaSConflict
	}
	checkObserved := func(present bool) error {
		live, err := e.saasMySQLObserveRecycle(ctx, instance, actual, key.Site)
		if err != nil || live.Server != target.Server || live.Account != target.Account || live.Level != target.Level ||
			!live.Locked || live.Present != present {
			return errSaaSConflict
		}
		return sessionsClear()
	}
	checkSource := func() error {
		if err := checkObserved(true); err != nil {
			return err
		}
		if err := e.saasMySQLIsolatedRecycle(ctx, instance, actual); err != nil {
			return err
		}
		got, err := e.saasMySQLRecycleSnapshot(ctx, instance, actual)
		if err != nil || got != record.Snapshot {
			return errSaaSConflict
		}
		return ctx.Err()
	}
	backupID := "saas-db-" + task
	if record.Phase == "prepared" {
		if actual.Status != "ready" || !observed.Present || sessionsClear() != nil {
			return nil, errSaaSConflict
		}
		if !observed.Locked {
			if err := e.dbRun(ctx, instance, "", "ALTER USER "+sqlLiteral(actual.Config.String("username"))+"@'127.0.0.1' ACCOUNT LOCK;"); err != nil {
				return nil, err
			}
		}
		if err := checkSource(); err != nil {
			return nil, err
		}
		backup, err := e.saasMySQLBackupLocked(ctx, op, emit)
		if err != nil || backup.String("request_id") != key.Request || backup.String("state") != "ready" {
			return nil, errSaaSConflict
		}
		record.Archive = saasintegration.DatabaseArtifact{SHA256: backup.String("sha256"), Bytes: int64(backup.Int("bytes")), CreatedAt: backup.String("created_at")}
		if !record.Archive.Valid() || checkSource() != nil {
			return nil, errSaaSConflict
		}
		if err := save("verifying_archive"); err != nil {
			return nil, err
		}
	}
	backup, err := e.load(backupID)
	if err != nil || backup.Kind != "backup" || !backup.Config.Bool("saasRecycleArchive") || !backup.Config.Bool("recycleOnly") || backup.Config.String("targetId") != actual.ID ||
		backup.Config.String("saasRequest") != key.Request || backup.Config.String("saasSite") != key.Site ||
		backup.Config.String("saasNode") != key.Node || backup.Config.String("saasPrincipal") != key.Principal ||
		backup.Config.String("saasInstance") != instance.ID || backup.Config.Int("saasVersion") != ref.Revision {
		return nil, errSaaSConflict
	}
	got, err := saasVerifyMySQLArchive(ctx, root, filepath.Join("backups", backupID), backup)
	if err != nil || *got != record.Archive {
		return nil, errSaaSConflict
	}
	if record.Phase == "verifying_archive" {
		if actual.Status != "ready" || checkSource() != nil {
			return nil, errSaaSConflict
		}
		if err := e.saasMySQLVerifyRecycleContents(ctx, root, instance, backup, record.Snapshot, record.Archive); err != nil {
			return nil, err
		}
		if err := save("backed_up"); err != nil {
			return nil, err
		}
		emit(saasDatabaseRecycleReady)
	}
	if record.Phase == "backed_up" {
		if actual.Status != "ready" || checkSource() != nil {
			return nil, errSaaSConflict
		}
		if err := verifyStopped(); err != nil {
			return nil, err
		}
		if err := save("deleting"); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := e.dbRun(ctx, instance, "", "DROP DATABASE "+dbQuote(actual.Name, false)+";"); err != nil {
			return nil, err
		}
		emit(saasDatabaseRecycleDropped)
	}
	// After attempting the DDL, only observation can settle the original
	// request. An existing schema may have been recreated by an operator.
	if (record.Phase != "deleting" && record.Phase != "done") || checkObserved(false) != nil {
		return nil, errSaaSConflict
	}
	actual.Status = "recycled"
	actual.Config["saasRecycleRequest"] = key.Request
	actual.Config["recycleBackupId"] = backupID
	delete(actual.Config, "expiresAt")
	if err := e.save(actual); err != nil {
		return nil, err
	}
	if err := saasSyncDir(root, "state"); err != nil {
		return nil, err
	}
	if err := save("done"); err != nil {
		return nil, err
	}
	return model.Config{"state": "ready", "request_id": key.Request, "sha256": got.SHA256,
		"bytes": int(got.Bytes), "created_at": got.CreatedAt}, ctx.Err()
}

func (e *Engine) saasMySQLRecyclePreviewLocked(ctx context.Context, key saasintegration.ActivationKey, ref, actual, instance model.Resource, stop string) (model.Config, error) {
	blocked := model.Config{"state": "blocked", "blocker": "DATABASE_RECYCLE_BASELINE_CHANGED"}
	live, err := e.saasMySQLObserveRecycle(ctx, instance, actual, key.Site)
	if err != nil || !live.Present || live.Locked || e.saasMySQLIsolatedRecycle(ctx, instance, actual) != nil ||
		e.saasProbeMySQLAccount(ctx, instance, actual.Name, actual.Config.String("username"), actual.Config.String("password")) != "verified" {
		return blocked, ctx.Err()
	}
	if count, err := e.saasMySQLRecycleSessions(ctx, instance, actual); err != nil || count != 0 {
		return blocked, ctx.Err()
	}
	snapshot, err := e.saasMySQLRecycleSnapshot(ctx, instance, actual)
	if err != nil {
		return blocked, ctx.Err()
	}
	target := saasMySQLRecycleTarget{Key: key, Database: actual.ID, Instance: instance.ID,
		Version: ref.Revision, Port: instance.Config.Int("port"), Server: live.Server, Account: live.Account, Level: live.Level, Stopped: stop}
	return model.Config{"state": "ready", "proof": saasMySQLRecycleProof(target, snapshot)}, ctx.Err()
}

func saasMySQLReadRecycleReceipt(root *os.Root, ref, instance model.Resource, key saasintegration.ActivationKey, task, digest string) (saasMySQLRecycleReceipt, error) {
	var original saasMySQLRecycleReceipt
	if !key.Valid() || !saasID.MatchString(ref.ID) || !saasID.MatchString(task) {
		return original, errSaaSConflict
	}
	if err := saasLoad(root, filepath.Join("saas-db-recycles", ref.ID, key.Request+".json"), &original); err != nil {
		return original, err
	}
	t := original.Target
	if original.Phase != "done" || t.Key != key || t.Task != task || t.Database != ref.ID || t.Instance != instance.ID ||
		t.Version != ref.Revision-1 || t.Port != instance.Config.Int("port") || !original.Snapshot.valid() || !original.Archive.Valid() ||
		original.Archive.SHA256 != digest {
		return original, errSaaSConflict
	}
	return original, nil
}

func (e *Engine) saasMySQLReadRecycleArchive(t saasMySQLRecycleTarget) (model.Resource, error) {
	backupID := "saas-db-" + t.Task
	backup, err := e.load(backupID)
	if err != nil {
		return model.Resource{}, err
	}
	if backup.Kind != "backup" || backup.ID != backupID || !backup.Config.Bool("saasRecycleArchive") || !backup.Config.Bool("recycleOnly") ||
		backup.Config.String("targetId") != t.Database || backup.Config.String("saasRequest") != t.Key.Request ||
		backup.Config.String("saasSite") != t.Key.Site || backup.Config.String("saasNode") != t.Key.Node || backup.Config.String("saasPrincipal") != t.Key.Principal ||
		backup.Config.String("saasInstance") != t.Instance || backup.Config.Int("saasVersion") != t.Version ||
		backup.Config.String("destination") != "local" || backup.Config.String("storageDirectory") != "" ||
		!saasBackupArtifactName.MatchString(backup.Config.String("artifact")) {
		return model.Resource{}, errSaaSConflict
	}
	return backup, nil
}
