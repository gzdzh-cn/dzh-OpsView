//go:build linux

package executor

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/go-sql-driver/mysql"

	"opsview/internal/model"
	"opsview/internal/saasruntime"
)

const saasMessageCredentialName = "mysql-messages.json"

func saasMessageCredentialDir(resource string) string {
	return filepath.Join("saas-message-credentials", resource)
}

func (e *Engine) saasPrepareMySQLMessages(ctx context.Context, site model.Resource, siteID string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !saasID.MatchString(siteID) || !saasID.MatchString(site.ID) || !saasID.MatchString(site.Config.String("databaseId")) {
		return errSaaSConflict
	}
	db, err := e.load(site.Config.String("databaseId"))
	if err != nil {
		return errSaaSConflict
	}
	actual, instance, ok := e.saasMySQLLocalDatabase(db, siteID)
	if !ok || !actual.Config.Bool("saasMySQLMessages") || !saasLocalMySQLMessageInstance(instance) ||
		e.saasReadMySQLGrant(ctx, instance, siteID, actual) != "readwrite" {
		return errSaaSConflict
	}
	target := net.JoinHostPort("127.0.0.1", strconv.Itoa(instance.Config.Int("port")))
	admin := mysql.NewConfig()
	admin.Net, admin.Addr, admin.DBName = "tcp", target, actual.Name
	admin.User, admin.Passwd = "root", instance.Config.String("password")
	admin.Timeout, admin.ReadTimeout, admin.WriteTimeout = 3*time.Second, 6*time.Second, 6*time.Second
	conn, err := mysql.NewConnector(admin)
	if err != nil {
		return errSaaSConflict
	}
	store := sql.OpenDB(conn)
	defer store.Close()
	store.SetMaxOpenConns(1)
	if err := saasruntime.InitializeMySQLMessageSchema(ctx, store, siteID); err != nil {
		return errors.New("无法初始化本站专属 MySQL 留言库")
	}
	return e.saasBindMySQLMessageCredential(ctx, site, siteID, actual, instance, true)
}

// A restored message schema must already exist and belong to this site.
// Binding the runtime credential does not create tables, repair ownership
// or write any message data. Called with the site and MySQL locks held.
func (e *Engine) saasBindMySQLMessageCredential(ctx context.Context, site model.Resource, siteID string, actual, instance model.Resource, write bool) error {
	if !saasID.MatchString(siteID) || !saasID.MatchString(site.ID) ||
		site.Config.String("databaseId") != actual.ID || !site.Config.Bool("saasMySQLMessages") ||
		!actual.Config.Bool("saasMySQLMessages") || actual.Config.String("instanceId") != instance.ID ||
		!saasLocalMySQLMessageInstance(instance) {
		return errSaaSConflict
	}
	credential := saasMySQLMessageCredential(siteID, actual, instance)
	confirm, err := credential.Open(ctx, siteID)
	if err != nil {
		return errors.New("本站 MySQL 留言账号或存储无法核对")
	}
	if err := confirm.Close(); err != nil {
		return errSaaSConflict
	}
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return err
	}
	defer root.Close()
	dir := saasMessageCredentialDir(site.ID)
	name := filepath.Join(dir, saasMessageCredentialName)
	if _, err := root.Lstat(name); err == nil {
		var prior saasruntime.MySQLMessageCredential
		private := saasPrivateMessageCredential(root.Name(), site.ID)
		if !private {
			// On activation retry the original file may already have been
			// exposed to the dedicated runtime group. Compare it in place.
			gid, err := e.saasBoundMessageGroup(site.ID)
			if err != nil || saasCheckManagedDir(root, filepath.Dir(dir), 0, 0, 0711) != nil ||
				saasCheckManagedDir(root, dir, 0, gid, 0750) != nil || !saasManagedFile(root, name, gid) {
				return errSaaSConflict
			}
		}
		if saasLoad(root, name, &prior) != nil || prior != credential {
			return errSaaSConflict
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) || !write {
		return err
	}
	if err := saasManagedMkdir(root, filepath.Dir(dir), 0, 0, 0711); err != nil {
		return err
	}
	if err := saasManagedMkdir(root, dir, 0, 0, 0700); err != nil {
		return err
	}
	return saasJSON(root, name, credential)
}

func (e *Engine) saasBoundMessageGroup(resource string) (int, error) {
	if !saasID.MatchString(resource) {
		return 0, errSaaSConflict
	}
	e.siteUsersMu.Lock()
	defer e.siteUsersMu.Unlock()
	registry, err := e.readSiteAccounts()
	if err != nil {
		return 0, err
	}
	account := registry.Accounts["ovs_"+resource[:12]]
	if account == nil || account.Site != resource || account.Phase != "active" {
		return 0, errSaaSConflict
	}
	u, err := user.Lookup(account.Name)
	if err != nil || !siteAccountIdentity(u, account) {
		return 0, errSaaSConflict
	}
	return strconv.Atoi(u.Gid)
}

func saasPrivateMessageCredential(root, resource string) bool {
	path := filepath.Join(root, saasMessageCredentialDir(resource), saasMessageCredentialName)
	base, err := os.OpenRoot(root)
	if err != nil {
		return false
	}
	defer base.Close()
	d := saasMessageCredentialDir(resource)
	if saasCheckManagedDir(base, filepath.Dir(d), 0, 0, 0711) != nil || saasCheckManagedDir(base, d, 0, 0, 0700) != nil {
		return false
	}
	st, err := base.Lstat(filepath.Join(d, saasMessageCredentialName))
	return err == nil && st.Mode().IsRegular() && st.Mode().Perm() == 0600 && saasProtectedFile(path, false)
}

// The executor exposes just this site's credential to its dedicated Unix
// group. The visitor user cannot write the file or either parent directory.
func saasMakeLiveMessageCredential(rootPath, resource string, gid int) (string, error) {
	if !saasID.MatchString(resource) || gid < 100 {
		return "", errSaaSConflict
	}
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return "", err
	}
	defer root.Close()
	dir := saasMessageCredentialDir(resource)
	if saasCheckManagedDir(root, filepath.Dir(dir), 0, 0, 0711) != nil {
		return "", errSaaSConflict
	}
	rel := filepath.Join(dir, saasMessageCredentialName)
	path := filepath.Join(rootPath, rel)
	if saasCheckManagedDir(root, dir, 0, gid, 0750) == nil {
		if !saasManagedFile(root, rel, gid) {
			return "", errSaaSConflict
		}
		return path, nil
	}
	if saasCheckManagedDir(root, dir, 0, 0, 0700) != nil && saasCheckManagedDir(root, dir, 0, gid, 0700) != nil {
		return "", errSaaSConflict
	}
	ref, err := root.Lstat(rel)
	if err != nil || !ref.Mode().IsRegular() {
		return "", errSaaSConflict
	}
	owner := ref.Sys().(*syscall.Stat_t)
	if owner.Uid != 0 || owner.Nlink != 1 || owner.Gid != 0 && owner.Gid != uint32(gid) ||
		ref.Mode().Perm() != 0600 && (ref.Mode().Perm() != 0640 || owner.Gid != uint32(gid)) {
		return "", errSaaSConflict
	}
	f, err := root.Open(rel)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if current, err := f.Stat(); err != nil || !os.SameFile(ref, current) {
		return "", errSaaSConflict
	}
	if err := f.Chown(0, gid); err != nil {
		return "", err
	}
	if err := f.Chmod(0640); err != nil {
		return "", err
	}
	if err := f.Sync(); err != nil {
		return "", err
	}
	d, err := root.Open(dir)
	if err != nil {
		return "", err
	}
	defer d.Close()
	if err := d.Chown(0, gid); err != nil {
		return "", err
	}
	if err := d.Chmod(0750); err != nil {
		return "", err
	}
	return path, d.Sync()
}

func saasLocalMySQLMessageInstance(instance model.Resource) bool {
	return instance.Kind == "instance" && instance.Config.String("software") == "mysql" &&
		instance.Config.String("mode") == "native" && isLoopbackSource(instance.Config.String("bind")) &&
		instance.Config.Int("port") > 0 && instance.Config.Int("port") < 65536
}

func saasMySQLMessageCredential(site string, db, instance model.Resource) saasruntime.MySQLMessageCredential {
	return saasruntime.MySQLMessageCredential{Site: site, Schema: db.Name,
		Address: net.JoinHostPort("127.0.0.1", strconv.Itoa(instance.Config.Int("port"))),
		Account: db.Config.String("username"), Password: db.Config.String("password")}
}

// The caller holds the database mutation lock and has already verified the
// account or copied schema. Compare the original protected credential before
// changing its bytes. Retrying after the write verifies the same new target.
func (e *Engine) saasRefreshMySQLMessageCredential(ctx context.Context, resource, siteID string, from, oldNode, to, newNode model.Resource) error {
	if !from.Config.Bool("saasMySQLMessages") && !to.Config.Bool("saasMySQLMessages") {
		return nil
	}
	if !saasID.MatchString(resource) || !saasID.MatchString(siteID) ||
		!from.Config.Bool("saasMySQLMessages") || !to.Config.Bool("saasMySQLMessages") ||
		from.ID != to.ID || !saasLocalMySQLMessageInstance(oldNode) || !saasLocalMySQLMessageInstance(newNode) {
		return errSaaSConflict
	}
	site, err := e.load(resource)
	if err != nil || site.Kind != "site" || !site.Config.Bool("saasMySQLMessages") || site.Config.String("databaseId") != to.ID {
		return errSaaSConflict
	}
	old, next := saasMySQLMessageCredential(siteID, from, oldNode), saasMySQLMessageCredential(siteID, to, newNode)
	store, err := next.Open(ctx, siteID)
	if err != nil {
		return errSaaSConflict
	}
	_ = store.Close()
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return err
	}
	defer root.Close()
	dir := saasMessageCredentialDir(resource)
	if saasCheckManagedDir(root, filepath.Dir(dir), 0, 0, 0711) != nil {
		return errSaaSConflict
	}
	rel := filepath.Join(dir, saasMessageCredentialName)
	baseline, err := saasRead(root, rel, 4096)
	var prior saasruntime.MySQLMessageCredential
	if err != nil || json.Unmarshal(baseline, &prior) != nil || prior != old && prior != next {
		return errSaaSConflict
	}
	prepared := saasCheckManagedDir(root, dir, 0, 0, 0700) == nil && saasPrivateMessageCredential(e.Root, resource)
	gid := 0
	if !prepared {
		stat, err := root.Lstat(dir)
		if err != nil {
			return err
		}
		gid = int(stat.Sys().(*syscall.Stat_t).Gid)
		if gid < 100 || saasCheckManagedDir(root, dir, 0, gid, 0750) != nil || !saasManagedFile(root, rel, gid) {
			return errSaaSConflict
		}
	}
	if prior == next {
		return nil
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if prepared {
		return saasAtomic(root, rel, 0600, raw)
	}
	return saasReplaceManagedFile(root, rel, raw, gid, saasHash(baseline))
}
