package saasruntime

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPortableSQLiteStateRebuildsOnlyDurableSiteState(t *testing.T) {
	ctx := t.Context()
	store, live := messageStoreFixture(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	private := func() string {
		t.Helper()
		path := t.TempDir()
		must(os.Chmod(path, 0700))
		return path
	}
	const ip = "192.0.2.15"
	submit := func(body string) FormChallenge {
		t.Helper()
		challenge, err := store.Challenge(ctx, fixtureRevision, fixtureForm, fixtureVisitor, ip)
		must(err)
		receipt, err := store.Submit(ctx, fixtureRevision, fixtureForm, fixtureVisitor, ip,
			FormSubmission{Token: challenge.Token, Captcha: "41329", Values: map[string][]string{"attr_4": {body}}})
		must(err)
		if !receipt.Accepted {
			t.Fatal("fixture message not accepted")
		}
		return challenge
	}
	former := submit("已补传")
	pending, err := store.Pending(ctx, 8)
	must(err)
	if len(pending) != 1 {
		t.Fatal("expected one staged message")
	}
	must(store.Acknowledge(ctx, fixtureSite, pending[0].ID, pending[0].SHA256))
	latter := submit("待补传")
	unfinished, err := store.Challenge(ctx, fixtureRevision, fixtureForm, fixtureVisitor, ip)
	must(err)
	pending, err = store.Pending(ctx, 8)
	must(err)
	if len(pending) != 1 {
		t.Fatal("expected only the second message to be pending")
	}
	counters, err := NewCounters(store, map[int64]uint32{4: 100})
	must(err)
	_, err = counters.values(ctx, []int64{4}, true)
	must(err)
	_, err = store.db.ExecContext(ctx, "CREATE TABLE node_private(secret TEXT); INSERT INTO node_private VALUES('example-not-portable')")
	must(err)

	original, exported, target := private(), private(), private()
	must(SnapshotState(ctx, live, original, fixtureSite))
	snapshot := filepath.Join(original, runtimeDBName)
	manifest, err := ExportPortableSQLiteState(ctx, snapshot, exported, fixtureSite)
	must(err)
	transfer := filepath.Join(exported, PortableSQLiteStateFilename)
	raw, err := os.ReadFile(transfer)
	must(err)
	if bytes.Contains(raw, []byte("example-not-portable")) {
		t.Fatal("export contained data outside the defined runtime tables")
	}
	// The handoff must ignore changes to the live database after the cutoff.
	must(store.Acknowledge(ctx, fixtureSite, pending[0].ID, pending[0].SHA256))
	wrong := manifest
	wrong.Site = strings.Repeat("d", 32)
	if err := PreparePortableSQLiteRestore(ctx, transfer, target, wrong.Site, wrong); err == nil {
		t.Fatal("transfer accepted by a different site")
	}
	bad := filepath.Join(private(), PortableSQLiteStateFilename)
	raw[len(raw)-1] ^= 1
	must(os.WriteFile(bad, raw, 0600))
	if err := PreparePortableSQLiteRestore(ctx, bad, target, fixtureSite, manifest); err == nil {
		t.Fatal("changed transfer accepted")
	}
	// A transport checksum alone cannot make a foreign database or forged
	// message valid. Validate the original ID and payload before import.
	wrong, err = describePortableSQLite(ctx, transfer, wrong.Site)
	must(err)
	if err := PreparePortableSQLiteRestore(ctx, transfer, target, wrong.Site, wrong); err == nil {
		t.Fatal("foreign database accepted with an otherwise matching descriptor")
	}
	corruptedDir := private()
	corrupted := filepath.Join(corruptedDir, runtimeDBName)
	raw[len(raw)-1] ^= 1
	must(os.WriteFile(corrupted, raw, 0600))
	corruptStore, err := OpenMessages(ctx, corruptedDir, fixtureSite)
	must(err)
	_, err = corruptStore.db.ExecContext(ctx, "UPDATE messages SET payload='{}' WHERE id=?", pending[0].ID)
	must(err)
	must(corruptStore.Close())
	corruptDesc, err := describePortableSQLite(ctx, corrupted, fixtureSite)
	must(err)
	if err := PreparePortableSQLiteRestore(ctx, corrupted, target, fixtureSite, corruptDesc); !errors.Is(err, ErrReceipt) {
		t.Fatalf("forged message accepted with a matching file digest: %v", err)
	}
	// A trusted descriptor cannot authorize extra schema, session state
	// or the replacement of an existing destination journal.
	for _, mutation := range []string{
		"CREATE TABLE unwanted (data TEXT)",
		"INSERT INTO search_rates(visitor,hits,blocked_until,updated) VALUES ('old', '', 0, 0)",
	} {
		dir := private()
		name := filepath.Join(dir, runtimeDBName)
		must(os.WriteFile(name, raw, 0600))
		copy, err := OpenMessages(ctx, dir, fixtureSite)
		must(err)
		_, err = copy.db.ExecContext(ctx, mutation)
		must(err)
		must(copy.Close())
		desc, err := describePortableSQLite(ctx, name, fixtureSite)
		must(err)
		if err := PreparePortableSQLiteRestore(ctx, name, target, fixtureSite, desc); err == nil {
			t.Fatal("import accepted state outside of the portable format")
		}
	}
	occupied := private()
	journal := filepath.Join(occupied, runtimeDBName+"-wal")
	must(os.WriteFile(journal, []byte("foreign state"), 0600))
	if err := PreparePortableSQLiteRestore(ctx, transfer, occupied, fixtureSite, manifest); !errors.Is(err, os.ErrExist) {
		t.Fatalf("import accepted an occupied target: %v", err)
	}
	if b, err := os.ReadFile(journal); err != nil || string(b) != "foreign state" {
		t.Fatalf("import changed a pre-existing target journal: %v", err)
	}

	must(PreparePortableSQLiteRestore(ctx, transfer, target, fixtureSite, manifest))
	restored, err := OpenMessages(ctx, target, fixtureSite)
	must(err)
	defer restored.Close()
	got, err := restored.Pending(ctx, 8)
	must(err)
	if len(got) != 1 || got[0].ID != pending[0].ID || got[0].SHA256 != pending[0].SHA256 ||
		!bytes.Equal(got[0].Payload, pending[0].Payload) {
		t.Fatal("outbox or original payload differed after restore")
	}
	for _, receipt := range []FormChallenge{former, latter} {
		got, err := restored.Receipt(ctx, fixtureForm.Key(), fixtureVisitor, ip, receipt.Token)
		must(err)
		if !got.Accepted {
			t.Fatal("lost accepted visitor receipt")
		}
	}
	if _, err := restored.Receipt(ctx, fixtureForm.Key(), fixtureVisitor, ip, unfinished.Token); err == nil {
		t.Fatal("unfinished challenge survived handoff")
	}
	var count int
	must(restored.db.QueryRowContext(ctx, "SELECT count(*) FROM messages").Scan(&count))
	if count != 2 {
		t.Fatal("lost acknowledged message history")
	}
	restoredCounters, err := NewCounters(restored, map[int64]uint32{4: 100})
	must(err)
	values, err := restoredCounters.values(ctx, []int64{4}, false)
	must(err)
	if values[4] != 101 {
		t.Fatal("site counter was reset")
	}
	must(restored.Acknowledge(ctx, fixtureSite, got[0].ID, got[0].SHA256))
	if err := PreparePortableSQLiteRestore(ctx, transfer, target, fixtureSite, manifest); !errors.Is(err, os.ErrExist) {
		t.Fatalf("previously restored state could be overwritten: %v", err)
	}
	n, err := restored.PendingCount(ctx)
	must(err)
	if n != 0 {
		t.Fatal("retry restored an already acknowledged message")
	}
}
