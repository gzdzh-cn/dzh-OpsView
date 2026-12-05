//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/security"
)

const (
	saasMySQLHandoffInstall     = "mysql-target-install.json"
	saasMySQLHandoffTablesMoved = "本站专属 MySQL 候选表已原子移入，正在核对"
)

type saasMySQLHandoffInstallRecord struct {
	Hold                 saasMySQLHandoffHoldReceipt
	MarkerToken, TableID string
	Phase                string
}

// Install only the request-owned verified tables into the already allocated
// empty schema. The site and relay stay disabled throughout. The caller
// owns the site/db locks and verifies the exact prepared-site baseline via
// verifyStopped. No remote ingress is switched by this operation.
func (e *Engine) installSaaSMySQLHandoffTarget(ctx context.Context, key saasintegration.ActivationKey, site, ref model.Resource,
	control *os.Root, write bool, verifyStopped func() error, emit func(string)) error {
	if !key.Valid() || !saasID.MatchString(ref.ID) || ref.Revision < 1 || !saasMySQLHandoffPrepared(key, site, ref) || verifyStopped == nil || control == nil ||
		saasCheckManagedDir(control, ".", 0, 0, 0700) != nil {
		return errSaaSConflict
	}
	var hold saasMySQLHandoffHoldReceipt
	if err := saasLoad(control, saasMySQLHandoffHold, &hold); err != nil || hold.Binding.Target != key ||
		hold.Binding.SiteResource != site.ID || hold.Binding.SiteRevision != site.Revision ||
		hold.Binding.Database != ref.ID || hold.Binding.DatabaseVersion != ref.Revision ||
		!saasRestoreStageName.MatchString(hold.Schema) || !hold.Staged.valid() || !hold.EmptyTarget.valid() {
		return fmt.Errorf("MySQL handoff installation has no verified target hold: %w", errSaaSConflict)
	}
	db, instance, ok := e.saasMySQLLocalDatabase(ref, key.Site)
	if !ok || db.Config.String("password") != ref.Config.String("password") || instance.ID != hold.TargetServer.Instance ||
		db.Config.Bool("saasMySQLMessages") != site.Config.Bool("saasMySQLMessages") {
		return errSaaSConflict
	}
	var journal saasMySQLHandoffInstallRecord
	observe := func() (saasMySQLRecycleObservation, error) {
		var empty saasMySQLRecycleObservation
		if err := verifyStopped(); err != nil {
			return empty, err
		}
		server, err := e.saasMySQLMigrationServer(ctx, instance, true)
		if err != nil || server != hold.TargetServer || e.saasMySQLIsolatedRecycle(ctx, instance, db) != nil {
			return empty, errSaaSConflict
		}
		got, err := e.saasMySQLObserveRecycle(ctx, instance, db, key.Site)
		baseline := got
		baseline.Locked = hold.TargetAccount.Locked
		if err != nil || baseline != hold.TargetAccount || !got.Present {
			return empty, errSaaSConflict
		}
		// No DDL is issued after "installed". A disabled candidate already
		// started by this request may hold read connections on a retry.
		if journal.Phase != "installed" {
			if n, err := e.saasMySQLRecycleSessions(ctx, instance, db); err != nil || n != 0 {
				return empty, errSaaSConflict
			}
		}
		return got, nil
	}
	matches := func(schema string, expected saasMySQLDatabaseSnapshot) bool {
		got, err := e.saasMySQLRecycleSnapshot(ctx, instance, model.Resource{Name: schema})
		return err == nil && got == expected
	}
	account := sqlLiteral(db.Config.String("username")) + "@'127.0.0.1'"
	marker := "ovhandoff" + key.Request
	save := func(phase string) error {
		journal.Phase = phase
		return saasJSON(control, saasMySQLHandoffInstall, journal)
	}
	markerID := func(schema string) (string, error) {
		names, err := e.saasMySQLRestoreTables(ctx, instance, schema)
		if err != nil || !slices.Equal(names, []string{marker}) {
			return "", errSaaSConflict
		}
		n, err := e.scalar(ctx, instance, schema, "SELECT COUNT(*) FROM "+dbQuote(marker, false)+" WHERE token="+sqlLiteral(journal.MarkerToken)+";")
		if err != nil || n != 1 {
			return "", errSaaSConflict
		}
		id, err := e.saasMySQLRestoreMarker(ctx, instance, schema, marker)
		if err != nil || id == "" || journal.TableID != "" && journal.TableID != id {
			return "", errSaaSConflict
		}
		return id, nil
	}
	err := saasLoad(control, saasMySQLHandoffInstall, &journal)
	fresh := errors.Is(err, os.ErrNotExist) && write
	if !fresh && (err != nil || journal.Hold != hold || !saasID.MatchString(journal.MarkerToken)) {
		return errSaaSConflict
	}
	if !write && journal.Phase != "installed" {
		return errSaaSConflict
	}
	live, err := observe()
	if err != nil {
		return err
	}
	if fresh {
		if live.Locked || !matches(db.Name, hold.EmptyTarget) || !matches(hold.Schema, hold.Staged) {
			return errSaaSConflict
		}
		journal = saasMySQLHandoffInstallRecord{Hold: hold, MarkerToken: security.ID()}
		if err := save("locking"); err != nil {
			return err
		}
	}
	checkLocked := func() bool {
		v, err := observe()
		return err == nil && v.Locked
	}
	if journal.Phase == "locking" {
		if !matches(db.Name, hold.EmptyTarget) || !matches(hold.Schema, hold.Staged) {
			return errSaaSConflict
		}
		if !live.Locked {
			if err := e.dbRun(ctx, instance, "", "ALTER USER "+account+" ACCOUNT LOCK;"); err != nil {
				return errSaaSConflict
			}
		}
		if !checkLocked() {
			return errSaaSConflict
		}
		if err := save("marker"); err != nil {
			return err
		}
	}
	if journal.Phase == "marker" {
		if !checkLocked() || !matches(hold.Schema, hold.Staged) {
			return errSaaSConflict
		}
		if matches(db.Name, hold.EmptyTarget) {
			table := dbQuote(marker, false)
			if err := e.dbRun(ctx, instance, db.Name, "CREATE TABLE "+table+" (token CHAR(32) PRIMARY KEY) ENGINE=InnoDB; INSERT INTO "+
				table+" VALUES ("+sqlLiteral(journal.MarkerToken)+");"); err != nil {
				return errSaaSConflict
			}
		}
		journal.TableID, err = markerID(db.Name)
		if err != nil {
			return err
		}
		if err := save("moving"); err != nil {
			return err
		}
	}
	if journal.Phase == "moving" {
		if journal.TableID == "" || !checkLocked() {
			return errSaaSConflict
		}
		if _, err := markerID(db.Name); err == nil {
			if !matches(hold.Schema, hold.Staged) || e.saasMySQLMigrationNoHeldGrants(ctx, instance, hold.Schema, hold.Schema) != nil {
				return errSaaSConflict
			}
			if err := e.saasMySQLMoveStagedTables(ctx, instance, hold.Schema, db.Name, marker); err != nil {
				return err
			}
			if emit != nil {
				emit(saasMySQLHandoffTablesMoved)
			}
		}
		if _, err := markerID(hold.Schema); err != nil || !matches(db.Name, hold.Staged) || !checkLocked() {
			return errSaaSConflict
		}
		if err := save("unlocking"); err != nil {
			return err
		}
	}
	if journal.Phase != "unlocking" && journal.Phase != "installed" {
		return errSaaSConflict
	}
	if _, err := markerID(hold.Schema); err != nil || journal.TableID == "" || !matches(db.Name, hold.Staged) {
		return errSaaSConflict
	}
	live, err = observe()
	if err != nil {
		return err
	}
	if live.Locked {
		if journal.Phase != "unlocking" || !write || e.dbRun(ctx, instance, "", "ALTER USER "+account+" ACCOUNT UNLOCK;") != nil {
			return errSaaSConflict
		}
	}
	if e.saasProbeMySQLAccount(ctx, instance, db.Name, db.Config.String("username"), db.Config.String("password")) != "verified" {
		return errSaaSConflict
	}
	if refreshed, err := observe(); err != nil || refreshed.Locked || !matches(db.Name, hold.Staged) {
		return errSaaSConflict
	}
	if site.Config.Bool("saasMySQLMessages") {
		if err := e.saasBindMySQLMessageCredential(ctx, site, key.Site, db, instance, write && journal.Phase == "unlocking"); err != nil {
			return err
		}
	}
	if journal.Phase == "unlocking" {
		return save("installed")
	}
	return ctx.Err()
}
