package dao

import (
	"context"
	"testing"

	"opsview/internal/saasintegration"
	"opsview/internal/security"
)

func TestDatabaseTaskUpgradePreservesGrantReceiptsAndFence(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.DB.Close() }()
	if _, err := s.DB.Exec(`DROP TABLE saas_database_backup_artifacts;
 DROP TABLE saas_database_rotation_secrets;
 DROP TABLE saas_database_mutations;`); err != nil {
		t.Fatal(err)
	}
	if err := s.migrateV14(); err != nil {
		t.Fatal(err)
	}
	key := saasintegration.ActivationKey{Node: security.ID(), Principal: security.ID(), Site: security.ID(), Request: security.ID()}
	finished := key
	finished.Request = security.ID()
	resource, database := security.ID(), security.ID()
	activeTask, priorTask := security.ID(), security.ID()
	for _, row := range []struct {
		request, task, state, blocker string
		base, result                  int
	}{
		{key.Request, activeTask, "interrupted", "DATABASE_GRANT_RESULT_UNCONFIRMED", 3, 0},
		{finished.Request, priorTask, "succeeded", "", 2, 3},
	} {
		if _, err := s.DB.Exec(`INSERT INTO tasks VALUES(?,?,?,?,?,?,?,?)`, row.task, database, saasDatabaseGrantOperation, row.state, row.blocker,
			s.encode(nil), Now(), Now()); err != nil {
			t.Fatal(err)
		}
		if _, err := s.DB.Exec(`INSERT INTO saas_database_grants VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			key.Node, key.Principal, key.Site, row.request, resource, database, row.task, row.base,
			"admin", "readonly", row.result, true, row.blocker); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DB.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	got, err := saasDatabaseMutationRecord(ctx, s.DB, key)
	if err != nil || got.operation != saasDatabaseGrantOperation || got.State != "interrupted" || !got.CanContinue || got.Task != activeTask ||
		got.Blocker != "DATABASE_GRANT_RESULT_UNCONFIRMED" || got.Version != 3 {
		t.Fatalf("interrupted grant changed during upgrade: %+v %v", got, err)
	}
	prior, err := saasDatabaseMutationRecord(ctx, s.DB, finished)
	if err != nil || prior.Task != priorTask || prior.BaseVersion != 2 || prior.Version != 3 || prior.State != "succeeded" {
		t.Fatalf("successful historical grant changed during upgrade: %+v %v", prior, err)
	}
	if pending, err := databaseMutationPending(ctx, s.DB, database); err != nil || !pending {
		t.Fatalf("upgrade lost the unresolved task fence: %t %v", pending, err)
	}
}
