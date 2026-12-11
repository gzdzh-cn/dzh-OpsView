package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"opsview/internal/model"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCaddyJournalPagingAndClearing(t *testing.T) {
	e, r, _ := softwareFixture(t)
	r.Config["software"] = "caddy"
	bin := t.TempDir()
	argsFile := filepath.Join(bin, "args")
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv("OPSVIEW_TEST_ARGS", argsFile)
	if err := os.WriteFile(filepath.Join(bin, "journalctl"), []byte(`#!/bin/sh
printf '%s\n' "$@" > "$OPSVIEW_TEST_ARGS"
printf '%s\n' "$OPSVIEW_TEST_JOURNAL"
`), 0755); err != nil {
		t.Fatal(err)
	}
	entry := func(n int, message string, at int64) string {
		data, err := json.Marshal(map[string]string{
			"__CURSOR": fmt.Sprintf("s=row;i=%d", n), "__REALTIME_TIMESTAMP": fmt.Sprint(at),
			"PRIORITY": "6", "MESSAGE": message,
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	read := func(p model.Config) model.Config {
		t.Helper()
		data, err := e.caddyJournal(context.Background(), r, p)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	at := time.Now().Add(-time.Second).UnixMicro()
	t.Setenv("OPSVIEW_TEST_JOURNAL", strings.Join([]string{
		entry(3, "third\ncontinuation", at+3), entry(2, "query https://example.test/?token=hidden", at+2), entry(1, "first", at+1),
	}, "\n"))
	latest := read(model.Config{"limit": "2"})
	rows := latest["entries"].([]caddyJournalEntry)
	if len(rows) != 2 || !strings.HasSuffix(rows[0].Text, "token=[已隐藏]") || !strings.HasSuffix(rows[1].Text, "third\ncontinuation") {
		t.Fatalf("unexpected journal rows %+v", rows)
	}
	t.Setenv("OPSVIEW_TEST_JOURNAL", entry(2, "query", at+2)+"\n"+entry(1, "first", at+1))
	older := read(model.Config{"before": latest.String("before"), "limit": "2"})
	rows = older["entries"].([]caddyJournalEntry)
	if len(rows) != 1 || !strings.HasSuffix(rows[0].Text, "first") || older.String("before") != "" {
		t.Fatalf("unexpected older page %v", older)
	}
	args, err := os.ReadFile(argsFile)
	if err != nil || !strings.Contains(string(args), "--unit="+serviceName(r)+"\n") ||
		!strings.Contains(string(args), "--cursor=s=row;i=2\n") {
		t.Fatalf("unexpected journal arguments: %s (%v)", args, err)
	}
	t.Setenv("OPSVIEW_TEST_JOURNAL", strings.Join([]string{entry(4, "first new", at+4), entry(5, "next new", at+5)}, "\n"))
	newer := read(model.Config{"after": latest.String("after"), "limit": "1", "search": "next"})
	if newer["hasNewer"] != true || newer["count"] != 0 || newer.String("after") == latest.String("after") {
		t.Fatalf("unmatched entries did not advance cursor: %v", newer)
	}
	t.Setenv("OPSVIEW_TEST_JOURNAL", entry(5, "next new", at+5))
	if got := read(model.Config{"after": newer.String("after")}); !strings.Contains(got.String("content"), "next new") {
		t.Fatal(got)
	}
	if _, err = e.clearCaddyJournal(r); err != nil {
		t.Fatal(err)
	}
	if stale := read(model.Config{"after": latest.String("after")}); stale["reset"] != true {
		t.Fatal(stale)
	}
	if fresh := read(model.Config{}); fresh["count"] != 0 || fresh.String("after") == "" {
		t.Fatal(fresh)
	}
	t.Setenv("OPSVIEW_TEST_JOURNAL", entry(6, "after clear", time.Now().Add(time.Millisecond).UnixMicro()))
	if fresh := read(model.Config{}); !strings.Contains(fresh.String("content"), "after clear") {
		t.Fatal(fresh)
	}
	another := r
	another.ID = "another-caddy"
	if _, err = e.caddyJournal(context.Background(), another, model.Config{"after": latest.String("after")}); err == nil {
		t.Fatal("accepted cursor from another instance")
	}
}
