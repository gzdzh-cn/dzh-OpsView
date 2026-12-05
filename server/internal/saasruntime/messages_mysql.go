package saasruntime

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

const mysqlMessageSchemaVersion = 1
const mysqlMessageOwnerQuery = "SELECT site,version,@@GLOBAL.innodb_flush_log_at_trx_commit FROM runtime_owner WHERE id=1"

var errMySQLMessageStore = errors.New("dedicated MySQL message store is unavailable or not owned by this site")

const messageOwnerDDL = `CREATE TABLE IF NOT EXISTS runtime_owner (
 id TINYINT PRIMARY KEY CHECK (id=1), site CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 version SMALLINT NOT NULL CHECK (version BETWEEN 0 AND 1)
) ENGINE=InnoDB`

var mysqlMessageDDL = []string{
	`CREATE TABLE IF NOT EXISTS challenge_rates (
 ip CHAR(64) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
 minute BIGINT NOT NULL, count INT NOT NULL
 ) ENGINE=InnoDB`,
	`CREATE TABLE IF NOT EXISTS challenges (
 token CHAR(64) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
 revision CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 form VARCHAR(48) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 definition CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 visitor CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 ip CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 answer VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 expires BIGINT NOT NULL, attempts INT NOT NULL DEFAULT 0,
 submission VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
 accepted BIGINT NOT NULL DEFAULT 0, INDEX challenge_expiry (expires)
 ) ENGINE=InnoDB`,
	`CREATE TABLE IF NOT EXISTS messages (
 seq BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY, id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,
 payload MEDIUMBLOB NOT NULL, digest CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 form VARCHAR(48) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 ip CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL, submitted BIGINT NOT NULL,
 INDEX message_rate_lookup (form,ip,submitted)
 ) ENGINE=InnoDB`,
	`CREATE TABLE IF NOT EXISTS outbox (
 seq BIGINT PRIMARY KEY, FOREIGN KEY (seq) REFERENCES messages(seq)
 ) ENGINE=InnoDB`,
}

type mysqlMessageQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func mysqlMessageTableCount(ctx context.Context, q mysqlMessageQuerier, engineOnly bool) (int, error) {
	query := `SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()
 AND TABLE_NAME IN ('runtime_owner','challenge_rates','challenges','messages','outbox')`
	if engineOnly {
		query += " AND ENGINE='InnoDB'"
	}
	var count int
	err := q.QueryRowContext(ctx, query).Scan(&count)
	return count, err
}

// InitializeMySQLMessageSchema is called by the node provisioning executor
// on an independently verified, dedicated schema. The caller must supply an
// administrative connection to that schema; the running service must not
// have DDL permission. No customer value is interpolated into DDL.
func InitializeMySQLMessageSchema(ctx context.Context, db *sql.DB, site string) error {
	if db == nil || !idPattern.MatchString(site) {
		return errMySQLMessageStore
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return errMySQLMessageStore
	}
	defer conn.Close()
	var schema string
	if err := conn.QueryRowContext(ctx, "SELECT DATABASE()").Scan(&schema); err != nil || schema == "" {
		return errMySQLMessageStore
	}
	name := "opv:forms:" + hash([]byte(schema))[:40]
	var locked int
	if err := conn.QueryRowContext(ctx, "SELECT GET_LOCK(?,5)", name).Scan(&locked); err != nil || locked != 1 {
		return errMySQLMessageStore
	}
	defer func() {
		done, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		var unlocked int
		_ = conn.QueryRowContext(done, "SELECT RELEASE_LOCK(?)", name).Scan(&unlocked)
	}()
	if _, err := conn.ExecContext(ctx, messageOwnerDDL); err != nil {
		return errMySQLMessageStore
	}
	var owner string
	var version int
	err = conn.QueryRowContext(ctx, "SELECT site,version FROM runtime_owner WHERE id=1").Scan(&owner, &version)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if count, err := mysqlMessageTableCount(ctx, conn, false); err != nil || count != 1 {
			return errMySQLMessageStore
		}
		if _, err = conn.ExecContext(ctx, "INSERT INTO runtime_owner VALUES (1,?,0)", site); err != nil {
			return errMySQLMessageStore
		}
	case err != nil || owner != site || version < 0 || version > mysqlMessageSchemaVersion:
		return errMySQLMessageStore
	}
	if version == 0 {
		for _, ddl := range mysqlMessageDDL {
			if _, err := conn.ExecContext(ctx, ddl); err != nil {
				return errMySQLMessageStore
			}
		}
	}
	if count, err := mysqlMessageTableCount(ctx, conn, true); err != nil || count != 5 {
		return errMySQLMessageStore
	}
	if version == 0 {
		if _, err := conn.ExecContext(ctx, "UPDATE runtime_owner SET version=? WHERE id=1 AND site=? AND version=0", mysqlMessageSchemaVersion, site); err != nil {
			return errMySQLMessageStore
		}
	}
	return nil
}

// OpenMySQLMessages verifies the store without creating tables or silently
// opening SQLite instead. Ownership of db transfers on success only.
func OpenMySQLMessages(ctx context.Context, db *sql.DB, site string) (*MessageStore, error) {
	if db == nil || !idPattern.MatchString(site) {
		return nil, errMySQLMessageStore
	}
	var owner string
	var version, durability int
	if err := db.QueryRowContext(ctx, mysqlMessageOwnerQuery).
		Scan(&owner, &version, &durability); err != nil || owner != site || version != mysqlMessageSchemaVersion || durability != 1 {
		return nil, errMySQLMessageStore
	}
	if count, err := mysqlMessageTableCount(ctx, db, true); err != nil || count != 5 {
		return nil, errMySQLMessageStore
	}
	return &MessageStore{db: db, mysql: true, site: site, now: time.Now, captcha: newFormCaptcha}, nil
}
