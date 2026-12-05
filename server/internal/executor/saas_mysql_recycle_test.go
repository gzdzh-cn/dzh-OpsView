package executor

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/security"
)

func TestLiveSaaSMySQLRecycleJournal(t *testing.T) {
	e, instance := liveDatabaseWithID(t, "mysql", "mysql:8.4.8", security.ID())
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	create := func(site string) model.Resource {
		t.Helper()
		name, account := saasintegration.ProvisionDatabaseNames(site)
		db := model.Resource{ID: security.ID(), Kind: "database", Name: name, Revision: 1, Config: model.Config{
			"username": account, "password": security.ID() + security.ID(), "source": "127.0.0.1",
			"instanceId": instance.ID, "encoding": "utf8mb4", "collation": "utf8mb4_unicode_ci",
		}}
		if _, err := e.Execute(ctx, model.Operation{Name: "database.create", Resource: db, Params: model.Config{"resume": true, "saasDedicatedSite": site}}, func(string) {}); err != nil {
			t.Fatal(err)
		}
		if err := e.dbRun(ctx, instance, name, "CREATE TABLE contents (id INT NOT NULL AUTO_INCREMENT PRIMARY KEY, value VARCHAR(255)) ENGINE=InnoDB; "+
			"INSERT INTO contents VALUES (42,'original-body');"); err != nil {
			t.Fatal(err)
		}
		return db
	}
	key := saasintegration.ActivationKey{Node: security.ID(), Principal: security.ID(), Site: security.ID(), Request: security.ID()}
	db := create(key.Site)
	other := create(security.ID())
	if err := e.dbRun(ctx, instance, db.Name, `CREATE TABLE types (id INT NOT NULL PRIMARY KEY, payload VARBINARY(20), text_value VARCHAR(100) COMMENT 'preserve CHARACTER SET utf8mb4 COLLATE utf8mb4_bin') ENGINE=InnoDB;
INSERT INTO types VALUES (1,X'0001FF0A',NULL),(2,NULL,'中文'); ALTER TABLE contents AUTO_INCREMENT=101;
CREATE TABLE child (id INT PRIMARY KEY, body INT, CONSTRAINT fk_body FOREIGN KEY (body) REFERENCES contents(id)) ENGINE=InnoDB;
INSERT INTO child VALUES(1,42);`); err != nil {
		t.Fatal(err)
	}
	op := model.Operation{Name: saasMySQLRecycleOperation, Resource: db, Params: model.Config{"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request, "task": security.ID()}}
	stoppedBinding := saasHash([]byte("stopped fixture"))
	verifyStopped := func() error { return nil }
	run := func(action context.Context, op model.Operation, emit func(string)) (model.Config, error) {
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.saasMySQLRecycleLocked(action, op, stoppedBinding, verifyStopped, emit)
	}
	if _, err := e.Execute(ctx, op, func(string) {}); err == nil {
		t.Fatal("executor dispatch allowed recycle without a verified stopped site baseline")
	}

	if err := e.dbRun(ctx, instance, db.Name, "CREATE VIEW contents_view AS SELECT * FROM contents;"); err != nil {
		t.Fatal(err)
	}
	preflight := op
	preflight.Name = saasMySQLRecyclePreflight
	if out, err := run(ctx, preflight, func(string) {}); err != nil || out.String("state") != "blocked" || out.String("proof") != "" {
		t.Fatalf("unsupported schema was not rejected before a database change: %v %v", out, err)
	}
	if err := e.dbRun(ctx, instance, db.Name, "DROP VIEW contents_view;"); err != nil {
		t.Fatal(err)
	}
	preview, err := run(ctx, preflight, func(string) {})
	if err != nil || preview.String("state") != "ready" || !saasDigest.MatchString(preview.String("proof")) {
		t.Fatal("stopped database preflight did not issue a scoped proof", err)
	}
	op.Params["recycleProof"] = preview.String("proof")
	stoppedBinding = saasHash([]byte("a different stopped fixture"))
	if out, err := run(ctx, op, func(string) {}); err != nil || out.String("state") != "blocked" {
		t.Fatal("proof for another stopped baseline was accepted", err)
	}
	stoppedBinding = saasHash([]byte("stopped fixture"))
	cut, stop := context.WithCancel(ctx)
	if _, err := run(cut, op, func(line string) {
		if line == saasDatabaseRecycleReady {
			stop()
		}
	}); err == nil || cut.Err() == nil {
		t.Fatal("simulated interruption did not stop the recycle at the verified backup boundary", err)
	}
	stop()
	live, err := e.saasMySQLObserveRecycle(ctx, instance, db, key.Site)
	if err != nil || !live.Locked || !live.Present {
		t.Fatal("backup boundary did not keep the original schema and locked account", err)
	}

	// Simulate independent administrator drift. The original backup must
	// never authorize dropping a schema with changed table bytes.
	if err := e.dbRun(ctx, instance, db.Name, "UPDATE contents SET value='drift' WHERE id=42;"); err != nil {
		t.Fatal(err)
	}
	{
		// This is still the original valid encrypted backup, but it must
		// fail when the expected rows have changed without a row count change.
		backup, err := e.load("saas-db-" + op.Params.String("task"))
		if err != nil {
			t.Fatal(err)
		}
		root, err := os.OpenRoot(e.Root)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		artifact, err := saasVerifyMySQLArchive(ctx, root, filepath.Join("backups", backup.ID), backup)
		if err != nil {
			t.Fatal(err)
		}
		changed, err := e.saasMySQLRecycleSnapshot(ctx, instance, db)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.saasMySQLVerifyRecycleContents(ctx, root, instance, backup, changed, *artifact); !errors.Is(err, errSaaSConflict) {
			t.Fatal("a valid archive of different rows was accepted or could not be checked", err)
		}
	}
	if _, err := run(ctx, op, func(string) {}); !errors.Is(err, errSaaSConflict) {
		t.Fatal("database drift did not suspend the original request", err)
	}
	if err := e.dbRun(ctx, instance, db.Name, "UPDATE contents SET value='original-body' WHERE id=42;"); err != nil {
		t.Fatal(err)
	}
	stoppedChecks := 0
	verifyStopped = func() error {
		stoppedChecks++
		if stoppedChecks > 1 {
			return errSaaSConflict
		}
		return nil
	}
	if _, err := run(ctx, op, func(string) {}); !errors.Is(err, errSaaSConflict) || stoppedChecks != 2 {
		t.Fatal("the executor did not honor the recheck immediately before dropping the live database", err)
	}
	verifyStopped = func() error { return nil }
	cut, stop = context.WithCancel(ctx)
	if _, err := run(cut, op, func(line string) {
		if line == saasDatabaseRecycleDropped {
			stop()
		}
	}); err == nil || cut.Err() == nil {
		t.Fatal("simulated interruption did not leave an unsettled drop", err)
	}
	stop()
	live, err = e.saasMySQLObserveRecycle(ctx, instance, db, key.Site)
	if err != nil || !live.Locked || live.Present {
		t.Fatal("drop boundary is not observable on real MySQL", err)
	}
	if err := e.dbRun(ctx, instance, "", "CREATE DATABASE "+dbQuote(db.Name, false)+";"); err != nil {
		t.Fatal(err)
	}
	if _, err := run(ctx, op, func(string) {}); !errors.Is(err, errSaaSConflict) {
		t.Fatal("same name recreated after a drop did not suspend reconciliation", err)
	}
	if err := e.dbRun(ctx, instance, "", "DROP DATABASE "+dbQuote(db.Name, false)+";"); err != nil {
		t.Fatal(err)
	}
	result, err := run(ctx, op, func(string) {})
	if err != nil || result.String("state") != "ready" || result.String("request_id") != key.Request || !saasDigest.MatchString(result.String("sha256")) {
		t.Fatalf("could not settle original recycle after MySQL DDL: %v %v", result, err)
	}
	replay, err := run(ctx, op, func(string) {})
	if err != nil || replay.String("sha256") != result.String("sha256") {
		t.Fatalf("retry did not preserve original archive: %v %v", replay, err)
	}
	if state, err := e.load(db.ID); err != nil || state.Status != "recycled" || state.Config.String("saasRecycleRequest") != key.Request {
		t.Fatal("recycled state and original request not persisted", err)
	}
	if got := e.saasProbeMySQLAccount(ctx, instance, other.Name, other.Config.String("username"), other.Config.String("password")); got != "verified" {
		t.Fatal("another site's account could no longer connect")
	}
	if got, err := e.scalar(ctx, instance, other.Name, "SELECT COUNT(*) FROM contents WHERE id=42;"); err != nil || got != 1 {
		t.Fatal("another site lost its data", err)
	}
	archives, err := filepath.Glob(filepath.Join(e.Root, "backups", "saas-db-"+op.Params.String("task"), "*.ovb"))
	if err != nil || len(archives) != 1 {
		t.Fatal("did not preserve one private encrypted archive", err)
	}
	if _, err := run(ctx, model.Operation{Name: op.Name, Resource: other, Params: op.Params}, func(string) {}); err == nil {
		t.Fatal("original request could target a different database")
	}
	backup := model.Resource{ID: "saas-db-" + op.Params.String("task"), Kind: "backup"}
	for _, op := range []model.Operation{
		{Name: "dbadmin.purge", Resource: db, Params: model.Config{"confirmed": true}},
		{Name: "dbadmin.restore", Resource: db},
		{Name: "backup.delete", Resource: backup},
		{Name: "archive.delete", Params: model.Config{"backupId": backup.ID, "file": filepath.Base(archives[0])}},
	} {
		if _, err := e.Execute(ctx, op, func(string) {}); err == nil {
			t.Fatalf("generic %s was allowed to act on the original machine recycle receipt", op.Name)
		}
	}
	// A same-name replacement never becomes the restore destination.
	restoreOp := model.Operation{Name: saasMySQLRestoreOperation, Resource: db, Params: model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": security.ID(), "task": security.ID(),
		"recycleRequest": key.Request, "recycleTask": op.Params.String("task"), "recycleArchive": result.String("sha256"),
	}}
	restoreOp.Resource.Revision++
	restoreOp.Resource.Status = "recycled"
	restoreOp.Resource.Config = maps.Clone(db.Config)
	restoreOp.Resource.Config["saasRecycleRequest"] = key.Request
	restore := func(ctx context.Context, emit func(string)) (model.Config, error) {
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.saasMySQLRestoreLocked(ctx, restoreOp, stoppedBinding, verifyStopped, emit)
	}
	if err := e.dbRun(ctx, instance, "", "CREATE DATABASE "+dbQuote(db.Name, false)+";"); err != nil {
		t.Fatal(err)
	}
	if got, err := restore(ctx, func(string) {}); err != nil || got.String("state") != "blocked" {
		t.Fatal("occupied target was not rejected", err)
	}
	if err := e.dbRun(ctx, instance, "", "DROP DATABASE "+dbQuote(db.Name, false)+";"); err != nil {
		t.Fatal(err)
	}
	for _, phase := range []string{saasDatabaseRestoreStaged, saasDatabaseRestoreMoved, saasDatabaseRestoreUnlocked} {
		cut, stop := context.WithCancel(ctx)
		reached := false
		_, err := restore(cut, func(line string) {
			if line == phase {
				reached = true
				stop()
			}
		})
		stop()
		if err == nil || !reached {
			t.Fatalf("did not suspend at restore boundary %q: %v", phase, err)
		}
		live, err := e.saasMySQLObserveRecycle(ctx, instance, db, key.Site)
		if err != nil || live.Present != (phase != saasDatabaseRestoreStaged) || live.Locked != (phase != saasDatabaseRestoreUnlocked) {
			t.Fatalf("unexpected actual restore state at %q: %+v %v", phase, live, err)
		}
	}
	for i := 0; i < 2; i++ {
		result, err := restore(ctx, func(string) {})
		if err != nil || result.String("state") != "ready" || result.String("request_id") != restoreOp.Params.String("saasRequest") {
			t.Fatalf("did not settle original restore, run %d: %v %v", i, result, err)
		}
	}
	if err := e.dbRun(ctx, instance, db.Name, "INSERT INTO contents(value) VALUES('after restore');"); err != nil {
		t.Fatal(err)
	}
	if got, err := e.scalar(ctx, instance, db.Name, "SELECT COUNT(*) FROM contents WHERE (id=101 AND value='after restore') OR (id=42 AND value='original-body');"); err != nil || got != 2 {
		t.Fatal("restore changed content or the next auto-increment value", err)
	}
	if state, err := e.load(db.ID); err != nil || state.Status != "ready" || state.Config.String("saasRecycleRequest") != "" {
		t.Fatal("completed restore did not clear the recycled availability state", err)
	}

	if n, err := e.scalar(ctx, instance, "", "SELECT (SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME LIKE 'ovverify%')+(SELECT COUNT(*) FROM mysql.user WHERE User LIKE 'ovverify%');"); err != nil || n != 0 {
		t.Fatal("trial restore leaked a verification database or account", err)
	}
	// Recycle the restored database again. Purge can target only this
	// current archive and must preserve the earlier restore evidence.
	second := op
	second.Resource.Revision += 2
	second.Params = maps.Clone(op.Params)
	second.Params["task"], second.Params["saasRequest"] = security.ID(), security.ID()
	secondPreview := second
	secondPreview.Name = saasMySQLRecyclePreflight
	probe, err := run(ctx, secondPreview, func(string) {})
	if err != nil || probe.String("state") != "ready" {
		t.Fatal("second recycle preflight failed", err)
	}
	second.Params["recycleProof"] = probe.String("proof")
	secondResult, err := run(ctx, second, func(string) {})
	if err != nil || secondResult.String("state") != "ready" {
		t.Fatal("second recycle failed", err)
	}
	purgeOp := model.Operation{Name: saasMySQLPurgePreflight, Resource: second.Resource, Params: model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": security.ID(), "task": security.ID(),
		"recycleRequest": second.Params.String("saasRequest"), "recycleTask": second.Params.String("task"), "recycleArchive": secondResult.String("sha256"),
	}}
	purgeOp.Resource.Config = maps.Clone(second.Resource.Config)
	purgeOp.Resource.Config["saasRecycleRequest"] = second.Params.String("saasRequest")
	purgeOp.Resource.Status = "recycled"
	purgeOp.Resource.Revision++
	purge := func(ctx context.Context, emit func(string)) (model.Config, error) {
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.saasMySQLPurgeLocked(ctx, purgeOp, stoppedBinding, verifyStopped, emit)
	}
	currentID := "saas-db-" + second.Params.String("task")
	folder := filepath.Join(e.Root, "backups", currentID)
	extra := filepath.Join(folder, "unregistered.archive")
	if err := os.WriteFile(extra, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := purge(ctx, func(string) {}); err != nil || out.String("state") != "blocked" {
		t.Fatal("unexpected files did not block preflight", err)
	}
	if err := os.Remove(extra); err != nil {
		t.Fatal(err)
	}
	account := sqlLiteral(db.Config.String("username")) + "@'127.0.0.1'"
	otherGrant := dbQuote(other.Name, false) + ".* TO " + account
	otherRevoke := dbQuote(other.Name, false) + ".* FROM " + account
	literal, known := e.saasMySQLLiteralGrants(ctx, instance)
	if !known {
		t.Fatal("unknown grant mode")
	}
	if !literal {
		// Replace the schema only: the exact account stays unchanged.
		otherGrant = dbQuote(strings.ReplaceAll(other.Name, "_", "\\_"), false) + ".* TO " + account
		otherRevoke = dbQuote(strings.ReplaceAll(other.Name, "_", "\\_"), false) + ".* FROM " + account
	}
	if err := e.dbRun(ctx, instance, "", "GRANT SELECT ON "+otherGrant+";"); err != nil {
		t.Fatal(err)
	}
	if out, err := purge(ctx, func(string) {}); err != nil || out.String("state") != "blocked" {
		t.Fatal("shared grant did not block purge", err)
	}
	if err := e.dbRun(ctx, instance, "", "REVOKE SELECT ON "+otherRevoke+";"); err != nil {
		t.Fatal(err)
	}
	purgeProof, err := purge(ctx, func(string) {})
	if err != nil || purgeProof.String("state") != "ready" {
		t.Fatal("purge did not issue a live proof", err)
	}
	purgeOp.Name = saasMySQLPurgeOperation
	purgeOp.Params["purgeProof"] = purgeProof.String("proof")
	for _, phase := range []string{saasDatabasePurgeAccountRemoved, saasDatabasePurgeArchiveRemoved} {
		cut, stop := context.WithCancel(ctx)
		reached := false
		_, err := purge(cut, func(line string) {
			if line == phase {
				reached = true
				stop()
			}
		})
		stop()
		if !reached || err == nil {
			t.Fatalf("purge did not stop at %s: %v", phase, err)
		}
		if phase == saasDatabasePurgeAccountRemoved {
			if err := e.dbRun(ctx, instance, "", "CREATE USER "+account+" IDENTIFIED BY "+sqlLiteral(security.ID())+" ACCOUNT LOCK;"); err != nil {
				t.Fatal(err)
			}
			if _, err := purge(ctx, func(string) {}); !errors.Is(err, errSaaSConflict) {
				t.Fatal("uncertain DROP USER could delete a replacement account", err)
			}
			if count, err := e.scalar(ctx, instance, "", "SELECT COUNT(*) FROM mysql.user WHERE User="+sqlLiteral(db.Config.String("username"))+";"); err != nil || count != 1 {
				t.Fatal("replacement account was lost", err)
			}
			if err := e.dbRun(ctx, instance, "", "DROP USER "+account+";"); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(extra, []byte("foreign artifact after interruption"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := purge(ctx, func(string) {}); !errors.Is(err, errSaaSConflict) {
				t.Fatal("archive drift did not block purge reconciliation", err)
			}
			if got, err := os.ReadFile(extra); err != nil || string(got) != "foreign artifact after interruption" {
				t.Fatal("unregistered file did not survive reconciliation", err)
			}
			if err := os.Remove(extra); err != nil {
				t.Fatal(err)
			}
		}
	}
	for i := 0; i < 2; i++ {
		out, err := purge(ctx, func(string) {})
		if err != nil || out.String("state") != "ready" || out.String("request_id") != purgeOp.Params.String("saasRequest") {
			t.Fatalf("could not settle original purge: %v %v", out, err)
		}
	}
	if state, err := e.load(db.ID); err != nil || state.Status != "purged" || state.Config.String("password") != "" {
		t.Fatal("purge tombstone is not durable", err)
	}
	if _, err := os.Lstat(folder); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("current recycle archive directory remains", err)
	}
	if _, err := os.Lstat(archives[0]); err != nil {
		t.Fatal("historical archive was removed", err)
	}
	if got := e.saasProbeMySQLAccount(ctx, instance, other.Name, other.Config.String("username"), other.Config.String("password")); got != "verified" {
		t.Fatal("purge affected a different site")
	}

}
