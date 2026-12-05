package dao

import (
	"errors"
	"strings"
	"testing"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/security"
)

func TestSaaSDatabaseRecycleBindsConfirmationAndRetainsOwnership(t *testing.T) {
	ctx := t.Context()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.DB.Close() })
	key := saasintegration.ActivationKey{Node: security.ID(), Principal: security.ID(), Site: security.ID(), Request: security.ID()}
	instance, installed := security.ID(), security.ID()
	name, user := saasintegration.ProvisionDatabaseNames(key.Site)
	db := model.Resource{Kind: "database", Name: name, Status: "ready", Config: model.Config{"instanceId": instance, "username": user,
		"managedAccount": true, "source": "127.0.0.1", "password": "private-fixture-value"}}
	if err := s.Create(&db); err != nil {
		t.Fatal(err)
	}
	domain := "test.example.invalid"
	site := model.Resource{Kind: "site", Name: domain, Status: "ready", Config: model.Config{"instanceId": security.ID(), "databaseId": db.ID,
		"domains": domain, "tls": true, "configHash": strings.Repeat("a", 64), "saasManagedRevision": installed, "saasPolicyMode": "disabled",
		"saasPolicyVersion": 2, "saasPolicyDigest": strings.Repeat("b", 64)}}
	if err := s.Create(&site); err != nil {
		t.Fatal(err)
	}
	provision, provisionTask, activeTask := security.ID(), security.ID(), security.ID()
	for id, operation := range map[string]string{provisionTask: "site.saas-prepare", activeTask: saasActivationOperation} {
		if _, err := s.DB.Exec(`INSERT INTO tasks VALUES(?,?,?,'succeeded','',?,?,?)`, id, site.ID, operation, s.encode(model.Operation{}), Now(), Now()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.DB.Exec(`INSERT INTO saas_provisions VALUES(?,?,?,?,?,?,?,?,1,1,1)`, key.Node, key.Principal, key.Site, provision, "", domain, site.ID, provisionTask); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`INSERT INTO site_provisions VALUES(?,?,?,?)`, site.ID, db.ID, Now(), s.encode(model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": provision, "saasMySQL": instance,
	})); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`INSERT INTO saas_activations VALUES(?,?,?,?,?,?,?,?,?,?,1)`, key.Node, key.Principal, key.Site, installed,
		site.ID, strings.Repeat("c", 64), activeTask, site.Revision, site.Revision, strings.Repeat("d", 64)); err != nil {
		t.Fatal(err)
	}
	auth := func() bool { return true }
	grant := saasintegration.ProvisionGrant{Fingerprint: strings.Repeat("1", 64), Expires: 2000000000}
	stopped := saasintegration.SitePolicySpec{ResourceVersion: site.Revision, PolicyVersion: 2, Installed: installed, Mode: "disabled"}
	if _, _, err := s.SaaSDatabaseRecycleBaseline(ctx, key, site.ID, db.Revision, stopped); err != nil {
		t.Fatal(err)
	}
	issue := func() string {
		t.Helper()
		token, _, err := s.IssueSaaSDatabaseRecyclePreflight(ctx, key, site, db, strings.Repeat("e", 64), auth)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	request := func(k saasintegration.ActivationKey, action string, spec *saasintegration.DatabaseRecycleSpec) (saasintegration.DatabaseTaskReceipt, error) {
		return s.SaaSDedicatedDatabaseRecycle(ctx, k, site.ID, []string{instance}, action, spec, grant, "fixture", auth)
	}
	expired := issue()
	if _, err := s.DB.Exec(`UPDATE saas_database_recycle_preflights SET expires_at=1 WHERE token_hash=?`, security.Hash(expired)); err != nil {
		t.Fatal(err)
	}
	spec := saasintegration.DatabaseRecycleSpec{Version: db.Revision, Stopped: stopped, Token: expired}
	if _, err := request(key, "submit", &spec); !errors.Is(err, saasintegration.ErrActivationConflict) {
		t.Fatalf("expired preflight accepted: %v", err)
	}
	spec.Token = issue()
	foreign := key
	foreign.Request = security.ID()
	if _, err := request(foreign, "submit", &spec); !errors.Is(err, saasintegration.ErrActivationConflict) {
		t.Fatalf("another request used the token: %v", err)
	}
	queued, err := request(key, "submit", &spec)
	if err != nil || !queued.CanCancel || queued.State != "queued" {
		t.Fatalf("original request did not enqueue: %+v %v", queued, err)
	}
	var n int
	if err := s.DB.QueryRow(`SELECT COUNT(*) FROM saas_database_recycle_preflights WHERE token_hash=?`, security.Hash(spec.Token)).Scan(&n); err != nil || n != 0 {
		t.Fatal("token was not consumed atomically", err)
	}
	task, op, err := s.Claim()
	if err != nil || task.ID != queued.Task || op.Resource.Config.String("password") != "" || op.Params.String("recycleProof") != strings.Repeat("e", 64) {
		t.Fatal("claim did not find the scoped task, or leaked credentials", err)
	}
	if err := s.FinishSaaSDatabaseMutation(ctx, task.ID, op.Name, "interrupted", "DATABASE_RECYCLE_RESULT_UNCONFIRMED"); err != nil {
		t.Fatal(err)
	}
	if _, err := request(key, "cancel", nil); !errors.Is(err, saasintegration.ErrActivationConflict) {
		t.Fatal("started recycle was cancelled", err)
	}
	if err := s.Update(&site); err == nil {
		t.Fatal("site change escaped the fence after recycle interruption")
	}
	if _, err := s.Enqueue(model.Operation{Name: "dbadmin.grant", Resource: db}); err == nil {
		t.Fatal("generic database change escaped the fence after interruption")
	}
	resumed, err := request(key, "continue", nil)
	if err != nil || resumed.Task != queued.Task || resumed.CanCancel {
		t.Fatal("continuation did not requeue original request", err)
	}
	task, op, err = s.Claim()
	if err != nil || task.ID != queued.Task {
		t.Fatal("continuation created a different task", err)
	}
	artifact := saasintegration.DatabaseArtifact{Bytes: 123, SHA256: strings.Repeat("f", 64), CreatedAt: "2026-12-02T00:00:00Z"}
	if err := s.CompleteSaaSDatabaseMutation(ctx, task, op, key, "", &artifact, auth); err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyDatabaseResources([]model.Resource{db}); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"submit", "status"} {
		got, err := request(key, action, &spec)
		if err != nil || got.State != "succeeded" || got.Task != queued.Task || got.Version != db.Revision+1 || got.Backup == nil || *got.Backup != artifact {
			t.Fatalf("original receipt or database binding lost during inventory: %+v %v", got, err)
		}
	}
	if got, err := s.Resource(db.ID); err != nil || got.Status != "recycled" || got.Config.String("saasRecycleRequest") != key.Request {
		t.Fatal("recycled database lost original status and ownership", err)
	}
	if _, err := s.SaaSDedicatedDatabase(ctx, saasintegration.ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site}, site.ID); !errors.Is(err, saasintegration.ErrActivationConflict) {
		t.Fatal("recycled database availability was reported as live", err)
	}
	if err := s.Delete(db.ID); err == nil {
		t.Fatal("generic delete freed an active recycle reservation")
	}

	restore := key
	restore.Request = security.ID()
	restoreSpec := saasintegration.DatabaseRestoreSpec{Version: db.Revision + 1, Stopped: stopped, RecycleRequest: key.Request, ArchiveSHA256: artifact.SHA256}
	submit := func(original saasintegration.ActivationKey, action string, spec *saasintegration.DatabaseRestoreSpec) (saasintegration.DatabaseTaskReceipt, error) {
		return s.SaaSDedicatedDatabaseRestore(ctx, original, site.ID, []string{instance}, action, spec, grant, "fixture", auth)
	}
	wrong := restoreSpec
	wrong.ArchiveSHA256 = strings.Repeat("0", 64)
	if _, err := submit(restore, "submit", &wrong); !errors.Is(err, saasintegration.ErrActivationConflict) {
		t.Fatal("a non-matching backup digest could be restored", err)
	}
	restoring, err := submit(restore, "submit", &restoreSpec)
	if err != nil || !restoring.CanCancel || restoring.State != "queued" {
		t.Fatalf("the validated restore could not enter its fenced resource: %+v %v", restoring, err)
	}
	if err := s.Delete(db.ID); err == nil {
		t.Fatal("authorizing restore unexpectedly removed the generic recycle fence")
	}
	task, op, err = s.Claim()
	if err != nil || task.ID != restoring.Task || op.Resource.Config.String("password") != "" || op.Params.String("recycleTask") != queued.Task {
		t.Fatalf("claim did not find the exact recycle/restore pair: %+v %v", task, err)
	}
	if err := s.FinishSaaSDatabaseMutation(ctx, task.ID, op.Name, "interrupted", "DATABASE_RESTORE_RESULT_UNCONFIRMED"); err != nil {
		t.Fatal(err)
	}
	if got, err := submit(restore, "continue", nil); err != nil || got.Task != restoring.Task || got.CanCancel {
		t.Fatalf("could not resume fenced restore: %+v %v", got, err)
	}
	task, op, err = s.Claim()
	if err != nil || task.ID != restoring.Task {
		t.Fatal("restore did not resume the original task", err)
	}
	if err := s.CompleteSaaSDatabaseMutation(ctx, task, op, restore, "", nil, auth); err != nil {
		t.Fatal(err)
	}
	got, err := s.SaaSDedicatedDatabase(ctx, saasintegration.ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site}, site.ID)
	if err != nil || got.Status != "ready" || got.Revision != db.Revision+2 || got.Config.String("password") != db.Config.String("password") {
		t.Fatalf("restored database lost original ownership or credentials: %s %d %v", got.Status, got.Revision, err)
	}
	if history, err := request(key, "status", nil); err != nil || history.Backup == nil || *history.Backup != artifact {
		t.Fatal("restore changed the original recycle receipt", err)
	}
}
