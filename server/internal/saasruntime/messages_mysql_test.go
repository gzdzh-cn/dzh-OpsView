package saasruntime

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
)

// Only the disposable test runner starts this fixture on its private
// loopback MySQL. This test never uses an existing schema or runtime account.
func TestLiveMySQLMessageOutbox(t *testing.T) {
	if os.Getenv("OPSVIEW_SAAS_MYSQL_MESSAGE_FIXTURE") != "isolated-container" {
		t.Skip("requires the isolated MySQL fixture")
	}
	secret := os.Getenv("OPSVIEW_TEST_MYSQL_PASSWORD")
	if secret == "" {
		t.Fatal("missing MySQL fixture credential")
	}
	open := func(schema, user, pw string) *sql.DB {
		t.Helper()
		cfg := mysql.NewConfig()
		cfg.Net, cfg.Addr, cfg.DBName, cfg.User, cfg.Passwd = "tcp", "127.0.0.1:3306", schema, user, pw
		cfg.Timeout, cfg.ReadTimeout, cfg.WriteTimeout = 3*time.Second, 5*time.Second, 5*time.Second
		connector, err := mysql.NewConnector(cfg)
		if err != nil {
			t.Fatal("invalid MySQL fixture configuration")
		}
		db := sql.OpenDB(connector)
		db.SetMaxOpenConns(2)
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	ctx, stop := context.WithTimeout(t.Context(), time.Minute)
	defer stop()
	admin := open("", "root", secret)
	for err := admin.PingContext(ctx); err != nil; err = admin.PingContext(ctx) {
		select {
		case <-ctx.Done():
			t.Fatal("isolated MySQL did not become ready")
		case <-time.After(200 * time.Millisecond):
		}
	}
	suffix, err := token(6)
	if err != nil {
		t.Fatal(err)
	}
	schema, user := "opv_form_fixture_"+suffix, "opv_form_fixture_"+suffix
	pass, err := token(20)
	if err != nil {
		t.Fatal(err)
	}
	execute := func(db *sql.DB, query string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query); err != nil {
			if typed, ok := err.(*mysql.MySQLError); ok {
				t.Fatalf("fixture SQL failed (MySQL code %d)", typed.Number)
			}
			t.Fatal("fixture SQL failed")
		}
	}
	execute(admin, "CREATE DATABASE `"+schema+"` CHARACTER SET utf8mb4")
	t.Cleanup(func() { _, _ = admin.Exec("DROP DATABASE `" + schema + "`") })
	execute(admin, "CREATE USER '"+user+"'@'127.0.0.1' IDENTIFIED BY '"+pass+"'")
	t.Cleanup(func() { _, _ = admin.Exec("DROP USER '" + user + "'@'127.0.0.1'") })
	execute(admin, "GRANT SELECT, INSERT, UPDATE, DELETE ON `"+strings.ReplaceAll(schema, "_", "\\_")+"`.* TO '"+user+"'@'127.0.0.1'")
	provision := open(schema, "root", secret)
	runtime := open(schema, user, pass)
	if s, err := OpenMySQLMessages(ctx, runtime, fixtureSite); err == nil {
		s.Close()
		t.Fatal("runtime initialized a missing store")
	}
	if err := InitializeMySQLMessageSchema(ctx, provision, fixtureSite); err != nil {
		t.Fatal(err)
	}
	if err := InitializeMySQLMessageSchema(ctx, provision, fixtureSite); err != nil {
		t.Fatal("idempotent initialization:", err)
	}
	foreign := strings.Repeat("d", 32)
	if err := InitializeMySQLMessageSchema(ctx, provision, foreign); err == nil {
		t.Fatal("reassigned original message store")
	}
	if s, err := OpenMySQLMessages(ctx, runtime, foreign); err == nil {
		s.Close()
		t.Fatal("opened another site's store")
	}
	if _, err := runtime.ExecContext(ctx, "CREATE TABLE disallowed(id INT)"); err == nil {
		t.Fatal("visitor runtime could create a table")
	}

	first, err := OpenMySQLMessages(ctx, runtime, fixtureSite)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := OpenMySQLMessages(ctx, open(schema, user, pass), fixtureSite)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	first.captcha = func() (string, string, error) { return "41329", "fixture", nil }
	challenge, err := first.Challenge(ctx, fixtureRevision, fixtureForm, fixtureVisitor, "192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	input := FormSubmission{Token: challenge.Token, Captcha: "41329", Values: map[string][]string{"attr_4": {"张三"}}}
	execute(provision, `CREATE TRIGGER unavailable_outbox BEFORE INSERT ON outbox FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'fixture'`)
	if _, err := first.Submit(ctx, fixtureRevision, fixtureForm, fixtureVisitor, "192.0.2.10", input); err == nil {
		t.Fatal("accepted a submission without its outbox record")
	}
	if receipt, err := second.Receipt(ctx, fixtureForm.Key(), fixtureVisitor, "192.0.2.10", challenge.Token); err != nil || receipt.State != "not_committed" {
		t.Fatalf("unexpected receipt after rollback: %+v %v", receipt, err)
	}
	var count int
	if err := provision.QueryRowContext(ctx, "SELECT COUNT(*) FROM messages").Scan(&count); err != nil || count != 0 {
		t.Fatalf("failed outbox write left a message: %d %v", count, err)
	}
	execute(provision, "DROP TRIGGER unavailable_outbox")
	var concurrent sync.WaitGroup
	for _, store := range []*MessageStore{first, second, first, second} {
		concurrent.Go(func() {
			got, err := store.Submit(ctx, fixtureRevision, fixtureForm, fixtureVisitor, "192.0.2.10", input)
			if err != nil || !got.Accepted {
				t.Errorf("same concurrent submission did not replay: %+v %v", got, err)
			}
		})
	}
	concurrent.Wait()
	pending, err := second.Pending(ctx, 8)
	if err != nil || len(pending) != 1 {
		t.Fatalf("expected one durable message, got %d (%v)", len(pending), err)
	}
	item := pending[0]
	if err := second.Acknowledge(ctx, foreign, item.ID, item.SHA256); err == nil {
		t.Fatal("another site acknowledged the original message")
	}
	if err := second.Acknowledge(ctx, fixtureSite, item.ID, item.SHA256); err != nil {
		t.Fatal(err)
	}
	for _, q := range []struct {
		sql  string
		want int
	}{{"SELECT COUNT(*) FROM outbox", 0}, {"SELECT COUNT(*) FROM messages", 1}} {
		if err := provision.QueryRowContext(ctx, q.sql).Scan(&count); err != nil || count != q.want {
			t.Fatalf("acknowledgement affected the wrong row: %d / %d, %v", count, q.want, err)
		}
	}
}
