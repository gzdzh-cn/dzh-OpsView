//go:build linux

package saasruntime

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

type liveMessageConnector struct {
	path, site string
}

func (l liveMessageConnector) Connect(ctx context.Context) (driver.Conn, error) {
	credential, err := readLiveMessageCredential(l.path)
	if err != nil || credential.Site != l.site {
		return nil, errMySQLMessageStore
	}
	connect, err := credential.connector()
	if err != nil {
		return nil, errMySQLMessageStore
	}
	conn, err := connect.Connect(ctx)
	if err != nil {
		return nil, errMySQLMessageStore
	}
	q, ok := conn.(driver.QueryerContext)
	if !ok {
		conn.Close()
		return nil, errMySQLMessageStore
	}
	rows, err := q.QueryContext(ctx, mysqlMessageOwnerQuery, nil)
	if err != nil {
		conn.Close()
		return nil, errMySQLMessageStore
	}
	fields := make([]driver.Value, 3)
	err = rows.Next(fields)
	_ = rows.Close()
	if err != nil || mysqlMessageString(fields[0]) != l.site ||
		mysqlMessageString(fields[1]) != strconv.Itoa(mysqlMessageSchemaVersion) || mysqlMessageString(fields[2]) != "1" {
		conn.Close()
		return nil, errMySQLMessageStore
	}
	return conn, nil
}

func mysqlMessageString(v driver.Value) string {
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case uint64:
		return strconv.FormatUint(x, 10)
	default:
		return ""
	}
}

func (l liveMessageConnector) Driver() driver.Driver { return mysqlMessageDriver() }

// LiveMySQLMessageOpener requires root-owned credentials readable only by
// the dedicated site group. Each connection reopens the latest credentials;
// no idle connections remain while a stopped site is moved or restored.
func LiveMySQLMessageOpener(path string) (MessageStoreOpener, error) {
	first, err := readLiveMessageCredential(path)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, site string) (*MessageStore, error) {
		if first.Site != site {
			return nil, errMySQLMessageStore
		}
		db := sql.OpenDB(liveMessageConnector{path: path, site: site})
		db.SetMaxOpenConns(2)
		db.SetMaxIdleConns(0)
		// The local policy and the static site can start even during a
		// database outage. Each message connection independently validates
		// the current schema; activation's separate readiness probe does
		// not accept an unreachable message store.
		if err := ctx.Err(); err != nil {
			_ = db.Close()
			return nil, err
		}
		return &MessageStore{db: db, mysql: true, site: site, now: time.Now, captcha: newFormCaptcha}, nil
	}, nil
}

func readLiveMessageCredential(path string) (MySQLMessageCredential, error) {
	var out MySQLMessageCredential
	dir := filepath.Dir(path)
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || !idPattern.MatchString(filepath.Base(dir)) ||
		filepath.Base(path) != "mysql-messages.json" || filepath.Base(filepath.Dir(dir)) != "saas-message-credentials" {
		return out, errMySQLMessageStore
	}
	gid := uint32(os.Getegid())
	for p := filepath.Dir(dir); p != "/"; p = filepath.Dir(p) {
		st, err := os.Lstat(p)
		if err != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
			return out, errMySQLMessageStore
		}
	}
	before, err := os.Lstat(dir)
	if err != nil || !before.IsDir() || before.Mode().Perm() != 0750 {
		return out, errMySQLMessageStore
	}
	owner := before.Sys().(*syscall.Stat_t)
	if owner.Uid != 0 || owner.Gid != gid {
		return out, errMySQLMessageStore
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return out, errMySQLMessageStore
	}
	defer root.Close()
	actual, err := root.Stat(".")
	if err != nil || !os.SameFile(before, actual) {
		return out, errMySQLMessageStore
	}
	entry, err := root.Lstat(filepath.Base(path))
	if err != nil || !entry.Mode().IsRegular() || entry.Mode().Perm() != 0640 {
		return out, errMySQLMessageStore
	}
	owner = entry.Sys().(*syscall.Stat_t)
	if owner.Uid != 0 || owner.Gid != gid || owner.Nlink != 1 {
		return out, errMySQLMessageStore
	}
	raw, err := readLocalFile(root, filepath.Base(path), 4096, true)
	if err != nil || strictLocalJSON(raw, &out) != nil {
		return MySQLMessageCredential{}, errMySQLMessageStore
	}
	return out, nil
}
