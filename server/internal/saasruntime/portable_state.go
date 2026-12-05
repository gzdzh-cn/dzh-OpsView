package saasruntime

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
)

const (
	portableSQLiteVersion       = 1
	PortableSQLiteStateFilename = "runtime-state.sqlite"
	MaxPortableSQLiteStateBytes = 2 << 30
)

// PortableSQLiteState describes an independently verified, private file.
// It is not a source retirement receipt and confers no deployment permission.
type PortableSQLiteState struct {
	Format int    `json:"format"`
	Site   string `json:"site_id"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// ExportPortableSQLiteState accepts only a validated standalone snapshot of
// a SQLite-backed site. MySQL-backed sites require a separate database handoff.
// The operation never copies Nginx configuration, credentials, or release files.
func ExportPortableSQLiteState(ctx context.Context, snapshot, stage, site string) (PortableSQLiteState, error) {
	return stagePortableSQLite(ctx, snapshot, stage, site, PortableSQLiteStateFilename, nil)
}

// PreparePortableSQLiteRestore validates a privately staged transfer against
// the expected site's sealed descriptor and rebuilds a new database. Use a
// private restore stage, before starting any service on the destination.
func PreparePortableSQLiteRestore(ctx context.Context, source, stage, site string, want PortableSQLiteState) error {
	_, err := stagePortableSQLite(ctx, source, stage, site, runtimeDBName, &want)
	return err
}

func stagePortableSQLite(ctx context.Context, source, stage, site, output string, want *PortableSQLiteState) (PortableSQLiteState, error) {
	st, err := os.Lstat(stage)
	if err != nil || !filepath.IsAbs(stage) || !st.IsDir() || st.Mode().Perm() != 0700 {
		return PortableSQLiteState{}, errors.New("portable runtime state requires a private stage")
	}
	before, err := describePortableSQLite(ctx, source, site)
	if err != nil {
		return PortableSQLiteState{}, err
	}
	if want != nil {
		if before != *want {
			return PortableSQLiteState{}, errors.New("portable runtime state does not match its receipt")
		}
		entries, err := os.ReadDir(stage)
		if err != nil {
			return PortableSQLiteState{}, err
		}
		if len(entries) != 0 {
			return PortableSQLiteState{}, errors.Join(os.ErrExist, errors.New("portable restore requires a fresh runtime stage"))
		}
	}
	if err := VerifyStateSnapshot(ctx, source, site); err != nil {
		return PortableSQLiteState{}, err
	}
	f, err := os.CreateTemp(stage, ".portable-state-")
	if err != nil {
		return PortableSQLiteState{}, err
	}
	name := f.Name()
	defer os.Remove(name)
	if err := f.Close(); err != nil {
		return PortableSQLiteState{}, err
	}
	if err := projectPortableSQLite(ctx, source, name, site, want != nil); err != nil {
		return PortableSQLiteState{}, err
	}
	if after, err := describePortableSQLite(ctx, source, site); err != nil || after != before {
		return PortableSQLiteState{}, errors.New("portable runtime state source changed")
	}
	if err := VerifyStateSnapshot(ctx, name, site); err != nil {
		return PortableSQLiteState{}, err
	}
	desc, err := describePortableSQLite(ctx, name, site)
	if err != nil {
		return PortableSQLiteState{}, err
	}
	f, err = os.Open(name)
	if err != nil {
		return PortableSQLiteState{}, err
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return PortableSQLiteState{}, err
	}
	if err := ctx.Err(); err != nil {
		return PortableSQLiteState{}, err
	}
	// A retry cannot replace an existing database, even with matching bytes.
	if err := os.Link(name, filepath.Join(stage, output)); err != nil {
		return PortableSQLiteState{}, err
	}
	d, err := os.Open(stage)
	if err != nil {
		return PortableSQLiteState{}, err
	}
	return desc, errors.Join(d.Sync(), d.Close())
}

func describePortableSQLite(ctx context.Context, name, site string) (PortableSQLiteState, error) {
	if !filepath.IsAbs(name) || !idPattern.MatchString(site) {
		return PortableSQLiteState{}, errors.New("invalid portable runtime state identity")
	}
	fi, err := os.Lstat(name)
	if err != nil || !runtimeDBFile(fi) || fi.Size() < 1 || fi.Size() > MaxPortableSQLiteStateBytes {
		return PortableSQLiteState{}, errors.New("invalid portable runtime state file")
	}
	f, err := os.Open(name)
	if err != nil {
		return PortableSQLiteState{}, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(fi, opened) || !runtimeDBFile(opened) {
		return PortableSQLiteState{}, errors.New("portable runtime state file changed")
	}
	h := sha256.New()
	var read int64
	buf := make([]byte, 128<<10)
	for {
		if err := ctx.Err(); err != nil {
			return PortableSQLiteState{}, err
		}
		n, readErr := f.Read(buf)
		read += int64(n)
		if read > fi.Size() {
			return PortableSQLiteState{}, errors.New("portable runtime state file grew")
		}
		_, _ = h.Write(buf[:n])
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return PortableSQLiteState{}, readErr
		}
	}
	if read != fi.Size() {
		return PortableSQLiteState{}, errors.New("portable runtime state file shrank")
	}
	return PortableSQLiteState{Format: portableSQLiteVersion, Site: site, Bytes: read, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}

func projectPortableSQLite(ctx context.Context, source, target, site string, transfer bool) error {
	targetDSN := url.URL{Scheme: "file", Path: target, RawQuery: url.Values{
		"mode": {"rw"}, "_pragma": {"trusted_schema(OFF)", "foreign_keys(ON)", "synchronous(FULL)"},
	}.Encode()}
	db, err := sql.Open("sqlite", targetDSN.String())
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	sourceDSN := url.URL{Scheme: "file", Path: source, RawQuery: "mode=ro&immutable=1"}
	if _, err := db.ExecContext(ctx, "ATTACH DATABASE ? AS source", sourceDSN.String()); err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var tables int
	err = tx.QueryRowContext(ctx, `SELECT count(*) FROM pragma_table_list
 WHERE schema='source' AND type='table' AND name IN
 ('runtime_owner','challenges','messages','outbox','counters','sqlite_sequence')`).Scan(&tables)
	if err != nil || tables != 6 {
		return errors.New("invalid portable runtime state tables")
	}
	for _, query := range []string{messageSchema, counterSchema, searchSchema, "PRAGMA main.user_version=3"} {
		if _, err := tx.ExecContext(ctx, query); err != nil {
			return err
		}
	}
	// Only a portable projection may be installed on another node. Both
	// schemas are compared against code-created tables, never imported SQL.
	if transfer {
		if err := verifyPortableSchema(ctx, tx); err != nil {
			return err
		}
	}
	if err := verifyPortableMessages(ctx, tx, site); err != nil {
		return err
	}
	for _, q := range []string{
		`INSERT INTO main.challenges(token,revision,form,definition,visitor,ip,answer,expires,attempts,submission,accepted)
 SELECT token,revision,form,definition,visitor,ip,'',expires,attempts,submission,accepted FROM source.challenges WHERE accepted>0`,
		`INSERT INTO main.messages(seq,id,payload,digest,form,ip,submitted)
 SELECT seq,id,payload,digest,form,ip,submitted FROM source.messages ORDER BY seq`,
		`INSERT INTO main.outbox(seq) SELECT seq FROM source.outbox`,
		`INSERT INTO main.counters(document,value) SELECT document,value FROM source.counters`,
		`UPDATE main.sqlite_sequence SET seq=max(seq,(SELECT COALESCE(MAX(seq),0) FROM source.sqlite_sequence WHERE name='messages'))
 WHERE name='messages'`,
		`INSERT INTO main.sqlite_sequence(name,seq)
 SELECT 'messages',max(seq) FROM source.sqlite_sequence WHERE name='messages'
 HAVING count(*)>0 AND NOT EXISTS(SELECT 1 FROM main.sqlite_sequence WHERE name='messages')`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO main.runtime_owner(id,site) VALUES (1,?)", site); err != nil {
		return err
	}
	return tx.Commit()
}

func verifyPortableSchema(ctx context.Context, tx *sql.Tx) error {
	var schemaMismatch, transientRows bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT type,name,tbl_name,sql FROM source.sqlite_schema
		EXCEPT SELECT type,name,tbl_name,sql FROM main.sqlite_schema
	) OR EXISTS(
		SELECT type,name,tbl_name,sql FROM main.sqlite_schema
		EXCEPT SELECT type,name,tbl_name,sql FROM source.sqlite_schema
	)`).Scan(&schemaMismatch)
	if err != nil || schemaMismatch {
		return errors.New("portable runtime state layout mismatch")
	}
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM source.challenge_rates)
	 OR EXISTS(SELECT 1 FROM source.search_rates)
	 OR EXISTS(SELECT 1 FROM source.challenges WHERE accepted<=0 OR answer<>'')
	 OR EXISTS(SELECT 1 FROM source.sqlite_sequence WHERE name<>'messages' OR seq<0)
	 OR (SELECT count(*) FROM source.sqlite_sequence)>1`).Scan(&transientRows)
	if err != nil || transientRows {
		return errors.New("portable runtime state contains unapproved state")
	}
	return nil
}

func verifyPortableMessages(ctx context.Context, tx *sql.Tx, site string) error {
	rows, err := tx.QueryContext(ctx, `SELECT seq,id,CASE WHEN length(payload)<=524288 THEN payload END,digest,form,ip,submitted FROM source.messages ORDER BY seq`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var seq, submitted int64
		var id, digest, form, ip string
		var payload []byte
		if err := rows.Scan(&seq, &id, &payload, &digest, &form, &ip, &submitted); err != nil {
			return err
		}
		var message Message
		if seq < 1 || !idPattern.MatchString(id) || len(payload) == 0 || hash(payload) != digest ||
			json.Unmarshal(payload, &message) != nil || message.Site != site || message.ID != id ||
			message.Submitted != submitted || submitted < 1 || message.Definition.Key() != form {
			return ErrReceipt
		}
		address, err := netip.ParseAddr(message.IP)
		if err != nil || address.Zone() != "" || address.Unmap().String() != message.IP ||
			hash([]byte(site+":"+message.IP)) != ip {
			return ErrReceipt
		}
		definition, err := formDigest(message.Revision, message.Definition)
		if err != nil || definition != message.FormSHA256 {
			return ErrReceipt
		}
	}
	return rows.Err()
}
