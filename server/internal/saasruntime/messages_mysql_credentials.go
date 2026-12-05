package saasruntime

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
)

// An opener is installed only by the node control process, never by a
// release, a visitor request, or a SaaS-supplied connection string.
type MessageStoreOpener func(context.Context, string) (*MessageStore, error)

type MySQLMessageCredential struct {
	Site     string `json:"site_id"`
	Schema   string `json:"schema"`
	Account  string `json:"account"`
	Password string `json:"password"`
	Address  string `json:"address"`
}

var mysqlMessageAccount = regexp.MustCompile(`^saas_[a-z2-7]{26}$`)
var mysqlMessageLabel = regexp.MustCompile(`^_[a-z0-9]{1,16}$`)

func mysqlMessageDriver() driver.Driver { return &mysql.MySQLDriver{} }

func (c MySQLMessageCredential) connector() (driver.Connector, error) {
	address, err := netip.ParseAddrPort(c.Address)
	base := "saas_" + c.Site
	if err != nil || !address.Addr().IsLoopback() || address.Addr().Zone() != "" || address.Port() == 0 || address.String() != c.Address ||
		!idPattern.MatchString(c.Site) || !mysqlMessageAccount.MatchString(c.Account) || len(c.Password) < 16 || len(c.Password) > 256 ||
		strings.ContainsAny(c.Password, "\x00\r\n") || c.Schema != base && (!strings.HasPrefix(c.Schema, base) || !mysqlMessageLabel.MatchString(strings.TrimPrefix(c.Schema, base))) {
		return nil, errMySQLMessageStore
	}
	cfg := mysql.NewConfig()
	cfg.Net, cfg.Addr, cfg.DBName, cfg.User, cfg.Passwd = "tcp", c.Address, c.Schema, c.Account, c.Password
	cfg.Timeout, cfg.ReadTimeout, cfg.WriteTimeout = 3*time.Second, 6*time.Second, 6*time.Second
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		return nil, errMySQLMessageStore
	}
	return connector, nil
}

func (c MySQLMessageCredential) opener() (MessageStoreOpener, error) {
	connector, err := c.connector()
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, site string) (*MessageStore, error) {
		if site != c.Site {
			return nil, errMySQLMessageStore
		}
		db := sql.OpenDB(connector)
		db.SetMaxOpenConns(2)
		db.SetMaxIdleConns(0)
		db.SetConnMaxLifetime(2 * time.Minute)
		s, err := OpenMySQLMessages(ctx, db, site)
		if err != nil {
			_ = db.Close()
			return nil, err
		}
		return s, nil
	}, nil
}

// Open is used by the executor to verify the dedicated account before a
// site credential is installed.
func (c MySQLMessageCredential) Open(ctx context.Context, site string) (*MessageStore, error) {
	open, err := c.opener()
	if err != nil {
		return nil, err
	}
	return open(ctx, site)
}

// ReadMySQLMessageCredential accepts one protected systemd credential and
// requires a complete, validated registration. It never logs its content.
func ReadMySQLMessageCredential(directory string) (MessageStoreOpener, error) {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return nil, errMySQLMessageStore
	}
	before, err := os.Lstat(directory)
	if err != nil || !before.IsDir() || before.Mode().Perm()&0022 != 0 {
		return nil, errMySQLMessageStore
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, errMySQLMessageStore
	}
	defer root.Close()
	if opened, err := root.Stat("."); err != nil || !os.SameFile(before, opened) {
		return nil, errMySQLMessageStore
	}
	raw, err := readLocalFile(root, "mysql-messages.json", 4096, true)
	if err != nil {
		return nil, errMySQLMessageStore
	}
	var credential MySQLMessageCredential
	if strictLocalJSON(raw, &credential) != nil {
		return nil, errMySQLMessageStore
	}
	return credential.opener()
}
