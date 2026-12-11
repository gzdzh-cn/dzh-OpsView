//go:build linux

package executor

import (
	"context"
	"fmt"
	"opsview/internal/model"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestLinuxCaddyJournalPaging(t *testing.T) {
	if os.Getenv("OPSVIEW_CADDY_JOURNAL_SYSTEMD_TEST") != "1" {
		t.Skip("requires an isolated Linux systemd host")
	}
	e, r, _ := softwareFixture(t)
	r.ID = fmt.Sprintf("caddy-log-fixture-%d", os.Getpid())
	r.Config["software"] = "caddy"
	unit := serviceName(r)
	write := func(script string) {
		t.Helper()
		if out, err := exec.Command("systemd-run", "--unit="+unit, "--wait", "--collect",
			"/bin/sh", "-c", script).CombinedOutput(); err != nil {
			t.Fatalf("could not create test journal entries: %v: %s", err, out)
		}
	}
	read := func(p model.Config) model.Config {
		t.Helper()
		result, err := e.caddyJournal(context.Background(), r, p)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	write(`i=1; while [ "$i" -le 220 ]; do printf 'caddy-fixture-%03d\n' "$i"; i=$((i+1)); done`)
	var latest model.Config
	for range 30 {
		latest = read(model.Config{"search": "caddy-fixture"})
		if strings.Contains(latest.String("content"), "caddy-fixture-220") {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !strings.Contains(latest.String("content"), "caddy-fixture-220") || latest["count"].(int) < 195 ||
		strings.Contains(latest.String("content"), "caddy-fixture-001") || latest.String("before") == "" {
		t.Fatal("did not return a partial page ending at the latest fixture log")
	}
	older := read(model.Config{"before": latest.String("before"), "search": "caddy-fixture"})
	if !strings.Contains(older.String("content"), "caddy-fixture-001") || older.String("before") != "" {
		t.Fatal("backward seek did not return the oldest fixture record", older)
	}
	write(`printf 'caddy-fixture-extra\n'`)
	increment := read(model.Config{"after": latest.String("after"), "search": "caddy-fixture"})
	if !strings.Contains(increment.String("content"), "caddy-fixture-extra") ||
		strings.Contains(increment.String("content"), "caddy-fixture-220") {
		t.Fatal("forward seek did not return only new fixture entries", increment)
	}
	if _, err := e.clearCaddyJournal(r); err != nil {
		t.Fatal(err)
	}
	if got := read(model.Config{"search": "caddy-fixture"}); got["count"] != 0 {
		t.Fatal("clear did not hide prior entries", got)
	}
	write(`printf 'caddy-fixture-after-clear\n'`)
	if got := read(model.Config{"search": "caddy-fixture"}); !strings.Contains(got.String("content"), "after-clear") {
		t.Fatal("clear also hid newer entries", got)
	}
	raw, err := exec.Command("journalctl", "--unit="+unit, "--no-pager", "-o", "cat").Output()
	if err != nil || !strings.Contains(string(raw), "caddy-fixture-001") {
		t.Fatal("underlying systemd logs were not retained", err)
	}
}
