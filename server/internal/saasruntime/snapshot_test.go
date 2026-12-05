package saasruntime

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStateSnapshotIncludesWALAndSurvivesSourceUpdates(t *testing.T) {
	ctx := t.Context()
	store, live := messageStoreFixture(t)
	stage := t.TempDir()
	if err := os.Chmod(stage, 0700); err != nil {
		t.Fatal(err)
	}
	ip := "192.0.2.15"
	challenge, err := store.Challenge(ctx, fixtureRevision, fixtureForm, fixtureVisitor, ip)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := store.Submit(ctx, fixtureRevision, fixtureForm, fixtureVisitor, ip,
		FormSubmission{Token: challenge.Token, Captcha: "41329", Values: map[string][]string{"attr_4": {"快照"}}})
	if err != nil || !receipt.Accepted {
		t.Fatalf("fixture submission not committed: %+v (%v)", receipt, err)
	}
	pending, err := store.Pending(ctx, 8)
	if err != nil || len(pending) != 1 {
		t.Fatalf("fixture did not enqueue the message: %+v (%v)", pending, err)
	}
	counters, err := NewCounters(store, map[int64]uint32{4: 100})
	if err != nil {
		t.Fatal(err)
	}
	if values, err := counters.values(ctx, []int64{4}, true); err != nil || values[4] != 101 {
		t.Fatalf("fixture counter not committed: %+v (%v)", values, err)
	}
	if st, err := os.Stat(filepath.Join(live, runtimeDBName+"-wal")); err != nil || st.Size() == 0 {
		t.Fatal("fixture does not have WAL state")
	}
	if err := SnapshotState(ctx, live, stage, fixtureSite); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(stage, runtimeDBName)
	before, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyStateSnapshot(ctx, name, strings.Repeat("d", 32)); err == nil {
		t.Fatal("snapshot passed verification for another site")
	}
	if err := store.Acknowledge(ctx, fixtureSite, pending[0].ID, pending[0].SHA256); err != nil {
		t.Fatal(err)
	}
	if _, err := counters.values(ctx, []int64{4}, true); err != nil {
		t.Fatal(err)
	}
	if err := SnapshotState(ctx, live, stage, fixtureSite); err == nil {
		t.Fatal("replaced the existing backup")
	}
	if after, err := os.ReadFile(name); err != nil || !bytes.Equal(before, after) {
		t.Fatal("existing backup changed")
	}
	restored, err := OpenMessages(ctx, stage, fixtureSite)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	items, err := restored.Pending(ctx, 8)
	if err != nil || len(items) != 1 || items[0].ID != pending[0].ID || items[0].SHA256 != pending[0].SHA256 || !bytes.Equal(items[0].Payload, pending[0].Payload) {
		t.Fatalf("restored WAL message or outbox differs: %+v (%v)", items, err)
	}
	r, err := restored.Receipt(ctx, fixtureForm.Key(), fixtureVisitor, ip, challenge.Token)
	if err != nil || !r.Accepted {
		t.Fatalf("lost submission receipt: %+v (%v)", r, err)
	}
	restoredCounters, err := NewCounters(restored, map[int64]uint32{4: 100})
	if err != nil {
		t.Fatal(err)
	}
	if values, err := restoredCounters.values(ctx, []int64{4}, false); err != nil || values[4] != 101 {
		t.Fatalf("restored counter differs: %+v (%v)", values, err)
	}
}

func TestStateSnapshotRejectsMissingOrLinkedFiles(t *testing.T) {
	ctx := t.Context()
	dir, stage := t.TempDir(), t.TempDir()
	for _, path := range []string{dir, stage} {
		if err := os.Chmod(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := SnapshotState(ctx, dir, stage, fixtureSite); err == nil {
		t.Fatal("initialized a missing state database")
	}
	_, live := messageStoreFixture(t)
	if err := os.Symlink(filepath.Join(live, runtimeDBName), filepath.Join(dir, runtimeDBName)); err != nil {
		t.Fatal(err)
	}
	if err := SnapshotState(ctx, dir, stage, fixtureSite); err == nil {
		t.Fatal("accepted a linked state database")
	}
	if entries, err := os.ReadDir(stage); err != nil || len(entries) != 0 {
		t.Fatalf("invalid source left artifacts: %+v (%v)", entries, err)
	}
}
