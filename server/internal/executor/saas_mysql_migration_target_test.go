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

func TestLiveSaaSMySQLMigrationTargetAndStaging(t *testing.T) {
	e, from := liveDatabaseWithID(t, "mysql", "mysql:8.4.8", security.ID(), "docker")
	_, to := liveDatabaseWithID(t, "mysql", "mysql:8.4.8", security.ID(), "docker")
	if err := e.save(to); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 270*time.Second)
	defer cancel()
	key := saasintegration.ActivationKey{Node: security.ID(), Principal: security.ID(), Site: security.ID(), Request: security.ID()}
	name, user := saasintegration.ProvisionDatabaseNames(key.Site)
	db := model.Resource{ID: security.ID(), Kind: "database", Name: name, Revision: 1, Config: model.Config{
		"instanceId": from.ID, "username": user, "password": security.ID(), "source": "127.0.0.1", "encoding": "utf8mb4", "collation": "utf8mb4_unicode_ci",
	}}
	if _, err := e.Execute(ctx, model.Operation{Name: "database.create", Resource: db, Params: model.Config{"saasDedicatedSite": key.Site}}, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if err := e.dbRun(ctx, from, db.Name, "CREATE TABLE items(id INT PRIMARY KEY AUTO_INCREMENT, name VARCHAR(80), raw VARBINARY(16)); "+
		"INSERT INTO items VALUES (42,'迁移',X'007FFF'),(43,NULL,NULL); ALTER TABLE items AUTO_INCREMENT=101; "+
		"CREATE TABLE links(id INT PRIMARY KEY, item INT, CONSTRAINT fk_item FOREIGN KEY(item) REFERENCES items(id)); INSERT INTO links VALUES(7,42);"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.saasMySQLCheckMigrationTarget(ctx, key, db, from, from, ""); !errors.Is(err, errSaaSConflict) {
		t.Fatal("current target cannot be reused in place", err)
	}
	inPlace, err := e.saasMySQLCheckMigrationTarget(ctx, key, db, from, from, "new")
	if err != nil || inPlace.Schema != db.Name+"_new" || inPlace.Account == user || inPlace.Target != inPlace.Source {
		t.Fatalf("same-instance rename does not select an isolated target: %+v %v", inPlace, err)
	}
	remote, err := e.saasMySQLCheckMigrationTarget(ctx, key, db, from, to, "")
	if err != nil || remote.Schema != db.Name || remote.Account == user || remote.Source.UUID == remote.Target.UUID {
		t.Fatalf("cross-instance preflight did not verify live identities: %+v %v", remote, err)
	}
	if _, err := e.saasMySQLCheckMigrationTarget(ctx, key, db, from, to, "../mysql"); !errors.Is(err, errSaaSConflict) {
		t.Fatal("unsafe name accepted", err)
	}
	if err := e.dbRun(ctx, to, "", "CREATE DATABASE "+dbQuote(remote.Schema, false)+";"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.saasMySQLCheckMigrationTarget(ctx, key, db, from, to, ""); !errors.Is(err, errDatabasePresent) {
		t.Fatal("destination name conflict accepted", err)
	}
	if err := e.dbRun(ctx, to, "", "DROP DATABASE "+dbQuote(remote.Schema, false)+";"); err != nil {
		t.Fatal(err)
	}
	reader := "'unrelated_reader'@'127.0.0.1'"
	schema := remote.Schema
	literal, known := e.saasMySQLLiteralGrants(ctx, to)
	if !known {
		t.Fatal("cannot read literal mode")
	}
	if !literal {
		schema = strings.ReplaceAll(schema, "_", `\_`)
	}
	if err := e.dbRun(ctx, to, "", "CREATE USER "+reader+" IDENTIFIED BY "+sqlLiteral(security.ID())+"; GRANT SELECT ON "+dbQuote(schema, false)+".* TO "+reader+";"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.saasMySQLCheckMigrationTarget(ctx, key, db, from, to, ""); !errors.Is(err, errSaaSConflict) {
		t.Fatal("would expose new data to an already authorized account", err)
	}
	if err := e.dbRun(ctx, to, "", "DROP USER "+reader+";"); err != nil {
		t.Fatal(err)
	}
	before, err := e.saasMySQLRecycleSnapshot(ctx, from, db)
	if err != nil {
		t.Fatal(err)
	}
	task := security.ID()
	backupOp := model.Operation{Name: "dbadmin.saas-backup", Resource: db, Params: model.Config{"task": task, "saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request}}
	if out, err := e.saasMySQLBackup(ctx, backupOp, func(string) {}); err != nil || out.String("state") != "ready" {
		t.Fatal("source archive failed", err)
	}
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	backup, err := e.load("saas-db-" + task)
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := saasVerifyMySQLArchive(ctx, root, filepath.Join("backups", backup.ID), backup)
	if err != nil {
		t.Fatal(err)
	}
	// This reproduces the cross-instance verification stage; no binding or
	// target schema is switched in this test.
	if err := e.saasMySQLVerifyRecycleContents(ctx, root, to, backup, before, *artifact); err != nil {
		t.Fatal("verified archive is not portable across the two instances", err)
	}
	if after, err := e.saasMySQLRecycleSnapshot(ctx, from, db); err != nil || after != before {
		t.Fatal("cross-instance verification changed the source", err)
	}
	if _, err := e.saasMySQLCheckMigrationTarget(ctx, key, db, from, to, ""); err != nil {
		t.Fatal("verification left the destination occupied", err)
	}

	key.Request = security.ID()
	move := model.Operation{Name: saasMySQLMigrationPreflight, Resource: db, Params: model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request,
		"targetInstance": to.ID, "targetLabel": "revised", "task": security.ID(),
	}}
	stopped := saasHash([]byte("same isolated stopped ingress"))
	run := func(ctx context.Context, emit func(string)) (model.Config, error) {
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.saasMySQLMigrationLocked(ctx, move, stopped, func() error { return ctx.Err() }, emit)
	}
	preview, err := run(ctx, func(string) {})
	if err != nil || preview.String("state") != "ready" {
		t.Fatal("could not acquire live migration proof", err)
	}
	move.Name = saasMySQLMigrationOperation
	move.Params["moveProof"] = preview.String("proof")
	if err := e.dbRun(ctx, from, db.Name, "UPDATE items SET name='changed' WHERE id=42;"); err != nil {
		t.Fatal(err)
	}
	if result, err := run(ctx, func(string) {}); err != nil || result.String("state") != "blocked" {
		t.Fatal("stale source proof accepted", err)
	}
	if err := e.dbRun(ctx, from, db.Name, "UPDATE items SET name='迁移' WHERE id=42;"); err != nil {
		t.Fatal(err)
	}
	name2, user2 := saasintegration.MigrationDatabaseNames(key.Site, "revised", key.Request)
	for _, phase := range []string{saasDatabaseMigrationLocked, saasDatabaseMigrationMoved, saasDatabaseMigrationSwitched} {
		lag, stop := context.WithCancel(ctx)
		cut := false
		_, err := run(lag, func(line string) {
			if line == phase {
				cut = true
				stop()
			}
		})
		stop()
		if !cut || err == nil {
			t.Fatalf("could not interrupt migration at %q: %v", phase, err)
		}
		if status, err := e.saasMySQLObserveRecycle(ctx, from, db, key.Site); err != nil || !status.Present || !status.Locked {
			t.Fatal("migration lost/activated source data after interruption", err)
		}
	}
	result, err := run(ctx, func(string) {})
	if err != nil || result.String("state") != "ready" || result.String("target_name") != name2 || result.String("target_instance_id") != to.ID {
		t.Fatalf("could not settle original migration: %v %v", result, err)
	}
	if source, err := e.saasMySQLRecycleSnapshot(ctx, from, db); err != nil || source != before {
		t.Fatal("binding switch changed source bytes", err)
	}
	crossRequest, crossTask, crossArchive := key.Request, move.Params.String("task"), result.String("sha256")
	published, err := e.load(db.ID)
	if err != nil || published.Name != name2 || published.Config.String("username") != user2 {
		t.Fatal("did not activate only the scoped target resource", err)
	}
	if out, err := e.saasMySQLConnection(ctx, model.Operation{Resource: published, Params: model.Config{"saasSite": key.Site}}); err != nil || out.String("connection") != "verified" {
		t.Fatal("migrated account cannot use the verified new binding", err)
	}
	if out, err := e.saasMySQLConnection(ctx, model.Operation{Resource: db, Params: model.Config{"saasSite": key.Site}}); err != nil || out.String("connection") != "drift" {
		t.Fatal("old binding is still active", err)
	}
	if err := e.dbRun(ctx, to, name2, "INSERT INTO items(name) VALUES('next');"); err != nil {
		t.Fatal(err)
	}
	if n, err := e.scalar(ctx, to, name2, "SELECT COUNT(*) FROM items WHERE id=101 AND name='next';"); err != nil || n != 1 {
		t.Fatal("migrated auto-increment was not exact", err)
	}

	// Rename the same migrated schema on its current instance. The original
	// cross-instance source and the first target must remain locked.
	published.Revision = db.Revision + 1
	beforeRename, err := e.saasMySQLRecycleSnapshot(ctx, to, published)
	if err != nil {
		t.Fatal(err)
	}
	key.Request = security.ID()
	move = model.Operation{Name: saasMySQLMigrationPreflight, Resource: published, Params: model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request,
		"targetInstance": to.ID, "targetLabel": "renamed", "task": security.ID(),
	}}
	preview, err = run(ctx, func(string) {})
	if err != nil || preview.String("state") != "ready" {
		t.Fatal("same-instance rename did not issue a proof", err)
	}
	move.Name = saasMySQLMigrationOperation
	move.Params["moveProof"] = preview.String("proof")
	result, err = run(ctx, func(string) {})
	expectedName, expectedUser := saasintegration.MigrationDatabaseNames(key.Site, "renamed", key.Request)
	if err != nil || result.String("state") != "ready" || result.String("target_name") != expectedName {
		t.Fatalf("same-instance rename did not commit: %v %v", result, err)
	}
	renamed, err := e.load(db.ID)
	if err != nil || renamed.Name != expectedName || renamed.Config.String("username") != expectedUser {
		t.Fatal("same-instance rename bound unexpected resources", err)
	}
	if old, err := e.saasMySQLObserveRecycle(ctx, to, published, key.Site); err != nil || !old.Present || !old.Locked {
		t.Fatal("same-instance rename did not keep the first target locked", err)
	}
	if snapshot, err := e.saasMySQLRecycleSnapshot(ctx, to, renamed); err != nil || snapshot.Content != beforeRename.Content {
		t.Fatal("same-instance rename changed the verified database", err)
	}

	// Recycle and restore must continue to use the current binding rather
	// than the names originally derived at site provision.
	renamed.Revision = published.Revision + 1
	recycleRequest, recycleTask := security.ID(), security.ID()
	recycle := model.Operation{Name: saasMySQLRecyclePreflight, Resource: renamed, Params: model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": recycleRequest, "task": recycleTask,
	}}
	checkStopped := func() error { return ctx.Err() }
	recycleCheck, err := e.saasMySQLRecycleLocked(ctx, recycle, stopped, checkStopped, func(string) {})
	if err != nil || recycleCheck.String("state") != "ready" {
		t.Fatal("recycle could not resolve the renamed database", err)
	}
	recycle.Name = saasMySQLRecycleOperation
	recycle.Params["recycleProof"] = recycleCheck.String("proof")
	recycled, err := e.saasMySQLRecycleLocked(ctx, recycle, stopped, checkStopped, func(string) {})
	if err != nil || recycled.String("state") != "ready" {
		t.Fatal("could not recycle the renamed database", err)
	}
	if state, err := e.saasMySQLObserveRecycle(ctx, to, renamed, key.Site); err != nil || state.Present || !state.Locked {
		t.Fatal("recycle did not remove exactly the active binding", err)
	}
	renamed.Revision++
	renamed.Status = "recycled"
	renamed.Config = maps.Clone(renamed.Config)
	renamed.Config["saasRecycleRequest"] = recycleRequest
	restore := model.Operation{Name: saasMySQLRestoreOperation, Resource: renamed, Params: model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": security.ID(), "task": security.ID(),
		"recycleRequest": recycleRequest, "recycleTask": recycleTask, "recycleArchive": recycled.String("sha256"),
	}}
	if out, err := e.saasMySQLRestoreLocked(ctx, restore, stopped, checkStopped, func(string) {}); err != nil || out.String("state") != "ready" {
		t.Fatal("could not restore the renamed database", err)
	}
	if snapshot, err := e.saasMySQLRecycleSnapshot(ctx, to, renamed); err != nil || snapshot.Content != beforeRename.Content {
		t.Fatal("restore changed renamed database content", err)
	}
	if out, err := e.saasMySQLConnection(ctx, model.Operation{Resource: renamed, Params: model.Config{"saasSite": key.Site}}); err != nil || out.String("connection") != "verified" {
		t.Fatal("restored database account and grants did not match the renamed binding", err)
	}
	if old, err := e.saasMySQLObserveRecycle(ctx, to, published, key.Site); err != nil || !old.Present || !old.Locked {
		t.Fatal("recycle/restore touched a retained database", err)
	}

	// Retire the first move's old source independently, keeping the other
	// retained source, current restored binding and original encrypted archive.
	active, err := e.load(db.ID)
	if err != nil {
		t.Fatal(err)
	}
	active.Revision = renamed.Revision + 1
	cleanup := model.Operation{Name: saasMySQLMigrationCleanupPreflight, Resource: active, Params: model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": security.ID(), "task": security.ID(),
		"moveRequest": crossRequest, "moveTask": crossTask, "moveArchive": crossArchive,
	}}
	runCleanup := func(child context.Context, emit func(string)) (model.Config, error) {
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.saasMySQLMigrationCleanupLocked(child, cleanup, stopped, func() error { return child.Err() }, emit)
	}
	cleanupPreview, err := runCleanup(ctx, func(string) {})
	if err != nil || cleanupPreview.String("state") != "ready" {
		t.Fatalf("could not preflight cleanup against exact stopped source: %v %v", cleanupPreview, err)
	}
	cleanup.Name = saasMySQLMigrationCleanupOperation
	cleanup.Params["cleanupProof"] = cleanupPreview.String("proof")
	for _, phase := range []string{saasMigrationSourceSchemaRemoved, saasMigrationSourceAccountRemoved} {
		child, stop := context.WithCancel(ctx)
		reached := false
		_, err := runCleanup(child, func(line string) {
			if line == phase {
				reached = true
				stop()
			}
		})
		stop()
		if !reached || err == nil {
			t.Fatalf("did not suspend source cleanup after %q: %v", phase, err)
		}
		if phase == saasMigrationSourceSchemaRemoved {
			if err := e.dbRun(ctx, from, "", "CREATE DATABASE "+dbQuote(db.Name, false)+";"); err != nil {
				t.Fatal(err)
			}
			if _, err := runCleanup(ctx, func(string) {}); !errors.Is(err, errSaaSConflict) {
				t.Fatal("cleanup adopted or removed a same-name replacement", err)
			}
			if exists, err := e.scalar(ctx, from, "", "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME="+sqlLiteral(db.Name)+";"); err != nil || exists != 1 {
				t.Fatal("cleanup removed the same-name replacement", err)
			}
			if err := e.dbRun(ctx, from, "", "DROP DATABASE "+dbQuote(db.Name, false)+";"); err != nil {
				t.Fatal(err)
			}
		}
	}
	for i := 0; i < 2; i++ {
		if out, err := runCleanup(ctx, func(string) {}); err != nil || out.String("state") != "ready" || out.String("move_request_id") != crossRequest {
			t.Fatalf("cleanup did not reconcile original source on attempt %d: %v %v", i, out, err)
		}
	}
	if out, err := e.saasMySQLConnection(ctx, model.Operation{Resource: active, Params: model.Config{"saasSite": key.Site}}); err != nil || out.String("connection") != "verified" {
		t.Fatal("cleanup disturbed active restored target", err)
	}
	if out, err := e.saasMySQLObserveRecycle(ctx, to, published, key.Site); err != nil || !out.Present || !out.Locked {
		t.Fatal("cleanup touched the source reserved by the other move", err)
	}
	crossArtifact, err := e.load("saas-db-" + crossTask)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := saasVerifyMySQLArchive(ctx, root, filepath.Join("backups", crossArtifact.ID), crossArtifact); err != nil || out.SHA256 != crossArchive {
		t.Fatal("cleanup did not retain the original private backup", err)
	}

}
