package saasruntime

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
)

const runtimeDBName = "messages.sqlite"

// SnapshotState captures committed state, including transactions still in WAL.
// Both directories are resolved by the node. The destination is a private
// backup stage; the source is never initialized or repaired by this operation.
func SnapshotState(ctx context.Context, source, stage, site string) error {
	if !idPattern.MatchString(site) || !filepath.IsAbs(source) || !filepath.IsAbs(stage) {
		return errors.New("invalid site state snapshot")
	}
	for _, path := range []string{source, stage} {
		st, err := os.Lstat(path)
		if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
			return errors.New("site state snapshot requires private directories")
		}
	}
	name := filepath.Join(source, runtimeDBName)
	st, err := os.Lstat(name)
	if err != nil || !runtimeDBFile(st) {
		return errors.New("site state snapshot source is missing or invalid")
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if sidecar, err := os.Lstat(name + suffix); err == nil {
			if !runtimeDBFile(sidecar) {
				return errors.New("invalid site state snapshot sidecar")
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	db, err := openSnapshotDB(name, false)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := verifySnapshotOwner(ctx, db, site); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(stage, ".state-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Close(); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, "VACUUM INTO ?", tmp.Name()); err != nil {
		return err
	}
	if after, err := os.Lstat(name); err != nil || !runtimeDBFile(after) || !os.SameFile(st, after) {
		return errors.New("site state database changed during snapshot")
	}
	if err := VerifyStateSnapshot(ctx, tmp.Name(), site); err != nil {
		return err
	}
	f, err := os.Open(tmp.Name())
	if err != nil {
		return err
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Link publishes the validated copy without overwriting any earlier copy.
	if err := os.Link(tmp.Name(), filepath.Join(stage, runtimeDBName)); err != nil {
		return err
	}
	d, err := os.Open(stage)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

func runtimeDBFile(st os.FileInfo) bool {
	return st.Mode().IsRegular() && st.Mode().Perm() == 0600
}

func openSnapshotDB(name string, immutable bool) (*sql.DB, error) {
	q := url.Values{"mode": {"ro"}, "_pragma": {"busy_timeout(5000)", "trusted_schema(OFF)"}}
	if immutable {
		q.Set("immutable", "1")
	}
	dsn := url.URL{Scheme: "file", Path: name, RawQuery: q.Encode()}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

func verifySnapshotOwner(ctx context.Context, db *sql.DB, site string) error {
	var owner string
	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil ||
		version != 3 {
		return errors.New("unsupported site state schema")
	}
	if err := db.QueryRowContext(ctx, "SELECT site FROM runtime_owner WHERE id=1").Scan(&owner); err != nil || owner != site {
		return errors.New("site state snapshot owner mismatch")
	}
	return nil
}

// VerifyStateSnapshot verifies an extracted private copy, without creating a
// missing database or relying on any journal placed next to the archive.
func VerifyStateSnapshot(ctx context.Context, name, site string) error {
	if !idPattern.MatchString(site) || !filepath.IsAbs(name) {
		return errors.New("invalid site state snapshot identity")
	}
	st, err := os.Lstat(name)
	if err != nil || !runtimeDBFile(st) || st.Size() == 0 {
		return errors.New("site state snapshot is not a private database file")
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(name + suffix); !errors.Is(err, os.ErrNotExist) {
			return errors.New("site state snapshot is not standalone")
		}
	}
	db, err := openSnapshotDB(name, true)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := verifySnapshotOwner(ctx, db, site); err != nil {
		return err
	}
	var check string
	if err := db.QueryRowContext(ctx, "PRAGMA quick_check(1)").Scan(&check); err != nil || check != "ok" {
		return errors.New("site state snapshot integrity check failed")
	}
	rows, err := db.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return err
	}
	defer rows.Close()
	if rows.Next() {
		return errors.New("site state snapshot references missing records")
	}
	return rows.Err()
}
