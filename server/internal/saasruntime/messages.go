// Package saasruntime implements the visitor-facing services of a managed site.
package saasruntime

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

var (
	idPattern   = regexp.MustCompile(`^[a-f0-9]{32}$`)
	hashPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
	ErrReceipt  = errors.New("message receipt does not match site or payload")
)

const messageSchema = `
CREATE TABLE IF NOT EXISTS runtime_owner (id INTEGER PRIMARY KEY CHECK(id=1), site TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS challenge_rates (ip TEXT PRIMARY KEY, minute INTEGER NOT NULL, count INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS challenges (
 token TEXT PRIMARY KEY, revision TEXT NOT NULL, form TEXT NOT NULL, definition TEXT NOT NULL,
 visitor TEXT NOT NULL, ip TEXT NOT NULL, answer TEXT NOT NULL, expires INTEGER NOT NULL,
 attempts INTEGER NOT NULL DEFAULT 0, submission TEXT NOT NULL DEFAULT '', accepted INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS messages (
 seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE, payload BLOB NOT NULL, digest TEXT NOT NULL,
 form TEXT NOT NULL, ip TEXT NOT NULL, submitted INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS message_rate_lookup ON messages(form, ip, submitted);
CREATE TABLE IF NOT EXISTS outbox (seq INTEGER PRIMARY KEY REFERENCES messages(seq));
`

const counterSchema = `CREATE TABLE IF NOT EXISTS counters (
 document INTEGER PRIMARY KEY CHECK(document>0), value INTEGER NOT NULL CHECK(value>=0 AND value<=2147483647)
);`

const searchSchema = `CREATE TABLE IF NOT EXISTS search_rates (
 visitor TEXT PRIMARY KEY, hits BLOB NOT NULL, blocked_until INTEGER NOT NULL, updated INTEGER NOT NULL
);`

type MessageStore struct {
	mysql   bool
	db      *sql.DB
	site    string
	now     func() time.Time
	captcha func() (string, string, error)
}

// OpenMessages takes a trusted site data directory, separate from all release
// trees. An existing store can be opened only for its original site ID.
func OpenMessages(ctx context.Context, directory, site string) (*MessageStore, error) {
	return openMessages(ctx, directory, site, true)
}

func openMessages(ctx context.Context, directory, site string, initialize bool) (*MessageStore, error) {
	if !idPattern.MatchString(site) || !filepath.IsAbs(directory) {
		return nil, errors.New("invalid site message store")
	}
	d, err := os.Lstat(directory)
	if err != nil || !d.IsDir() || d.Mode().Perm() != 0700 {
		return nil, errors.New("site message directory must be private")
	}
	name := filepath.Join(directory, runtimeDBName)
	if initialize {
		f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			if err := f.Close(); err != nil {
				return nil, err
			}
		} else if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	if stat, err := os.Lstat(name); err != nil || !stat.Mode().IsRegular() || stat.Mode().Perm() != 0600 || !initialize && stat.Size() < 1 {
		return nil, errors.New("invalid site message database")
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if st, err := os.Lstat(name + suffix); err == nil {
			if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
				return nil, errors.New("invalid site message database sidecar")
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	dsn := url.URL{Scheme: "file", Path: name, RawQuery: url.Values{
		"mode":    {"rw"},
		"_txlock": {"immediate"},
		"_pragma": {"busy_timeout(5000)", "synchronous(FULL)", "foreign_keys(ON)"},
	}.Encode()}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	fail := func(err error) (*MessageStore, error) { _ = db.Close(); return nil, err }
	var journal string
	if err := db.QueryRowContext(ctx, "PRAGMA journal_mode=WAL").Scan(&journal); err != nil || journal != "wal" {
		if err == nil {
			err = errors.New("site message database requires WAL")
		}
		return fail(err)
	}
	if err := func() error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		var version int
		if err = tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
			return err
		}
		if !initialize && version != 3 {
			return errors.New("site message database has not been initialized by the visitor runtime")
		}
		if version == 0 {
			if _, err = tx.ExecContext(ctx, messageSchema); err != nil {
				return err
			}
			if _, err = tx.ExecContext(ctx, "INSERT INTO runtime_owner VALUES (1, ?)", site); err != nil {
				return err
			}
			if _, err = tx.ExecContext(ctx, "PRAGMA user_version=1"); err != nil {
				return err
			}
		} else if version < 1 || version > 3 {
			return errors.New("unsupported site message schema")
		}
		var owner string
		if err := tx.QueryRowContext(ctx, "SELECT site FROM runtime_owner WHERE id=1").Scan(&owner); err != nil || owner != site {
			return errors.New("site message store owner mismatch")
		}
		if version < 2 {
			if _, err := tx.ExecContext(ctx, counterSchema); err != nil {
				return err
			}
		}
		if version < 3 {
			if _, err := tx.ExecContext(ctx, searchSchema); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "PRAGMA user_version=3"); err != nil {
				return err
			}
		}
		return tx.Commit()
	}(); err != nil {
		return fail(err)
	}
	return &MessageStore{db: db, site: site, now: time.Now, captcha: newFormCaptcha}, nil
}

func (s *MessageStore) Close() error { return s.db.Close() }

// SQLite takes its write lock when beginning the transaction. On MySQL
// the immutable per-site owner row serializes the equivalent changes across
// the simultaneously running release processes and the independent relay.
func (s *MessageStore) beginMessageUpdate(ctx context.Context) (*sql.Tx, error) {
	if !s.mysql {
		return s.db.BeginTx(ctx, nil)
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, err
	}
	var site string
	var version int
	if err := tx.QueryRowContext(ctx, "SELECT site,version FROM runtime_owner WHERE id=1 FOR UPDATE").Scan(&site, &version); err != nil ||
		site != s.site || version != mysqlMessageSchemaVersion {
		_ = tx.Rollback()
		return nil, errMySQLMessageStore
	}
	return tx, nil
}

func (s *MessageStore) chargeChallenge(ctx context.Context, tx *sql.Tx, ip string, minute int64) (bool, error) {
	if s.mysql {
		var count int
		err := tx.QueryRowContext(ctx, "SELECT count FROM challenge_rates WHERE ip=? AND minute=?", ip, minute).Scan(&count)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			_, err := tx.ExecContext(ctx, "INSERT INTO challenge_rates VALUES (?,?,1)", ip, minute)
			return err == nil, err
		case err != nil:
			return false, err
		case count >= 10:
			return false, nil
		default:
			_, err := tx.ExecContext(ctx, "UPDATE challenge_rates SET count=count+1 WHERE ip=? AND minute=?", ip, minute)
			return err == nil, err
		}
	}
	rate, err := tx.ExecContext(ctx, `INSERT INTO challenge_rates VALUES (?, ?, 1)
 ON CONFLICT(ip) DO UPDATE SET count=count+1 WHERE minute=excluded.minute AND count<10`, ip, minute)
	if err != nil {
		return false, err
	}
	n, err := rate.RowsAffected()
	return n == 1, err
}

type FormChallenge struct {
	Token           string `json:"token"`
	Captcha         string `json:"captcha"`
	Expires         int64  `json:"expires_at"`
	CaptchaLength   int    `json:"captcha_length,omitempty"`
	CaptchaRequired bool   `json:"captcha_required"`
}

type FormSubmission struct {
	Token   string              `json:"token"`
	Captcha string              `json:"captcha"`
	Values  map[string][]string `json:"values"`
	Mobile  bool                `json:"mobile"`
}

type FormResult struct {
	Accepted bool   `json:"accepted"`
	State    string `json:"state"`
}

// Message is immutable after acknowledgement to the visitor. The schema and
// field values travel together so an old submission survives a new release.
type Message struct {
	Site       string           `json:"site_id"`
	ID         string           `json:"message_id"`
	Revision   string           `json:"release_revision"`
	FormSHA256 string           `json:"form_sha256"`
	Definition FormDefinition   `json:"form_definition"`
	Values     map[int64]string `json:"values"`
	IP         string           `json:"ip"`
	Mobile     bool             `json:"mobile"`
	Submitted  int64            `json:"submitted_at"`
}

func hash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func token(size int) (string, error) {
	b := make([]byte, size)
	_, err := rand.Read(b)
	return hex.EncodeToString(b), err
}

func formDigest(revision string, f FormDefinition) (string, error) {
	if !idPattern.MatchString(revision) || f.StaticSupported() != nil {
		return "", formFault(403, "FORM_SCOPE", "表单暂不可用")
	}
	raw, err := json.Marshal(f)
	if err != nil {
		return "", err
	}
	return hash(raw), nil
}

func (s *MessageStore) visitor(visitor, ip string) (visitorHash, ipHash, address string, err error) {
	a, parseErr := netip.ParseAddr(ip)
	if parseErr != nil || a.Zone() != "" || !hashPattern.MatchString(visitor) {
		return "", "", "", formFault(400, "FORM_VISITOR", "访问标识无效")
	}
	address = a.Unmap().String()
	return hash([]byte(s.site + ":" + visitor)), hash([]byte(s.site + ":" + address)), address, nil
}

func (s *MessageStore) Challenge(ctx context.Context, revision string, f FormDefinition, visitor, ip string) (FormChallenge, error) {
	definition, err := formDigest(revision, f)
	if err != nil {
		return FormChallenge{}, err
	}
	browser, address, _, err := s.visitor(visitor, ip)
	if err != nil {
		return FormChallenge{}, err
	}
	now := s.now().Unix()
	tx, err := s.beginMessageUpdate(ctx)
	if err != nil {
		return FormChallenge{}, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "DELETE FROM challenges WHERE expires<=? AND (accepted=0 OR expires<=?)", now, now-86400); err != nil {
		return FormChallenge{}, err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM challenge_rates WHERE minute<?", now/60); err != nil {
		return FormChallenge{}, err
	}
	var count int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM challenges").Scan(&count); err != nil {
		return FormChallenge{}, err
	}
	if count >= 4096 {
		return FormChallenge{}, formFault(429, "FORM_CAPACITY", "表单请求已达本站限制，请稍后再试")
	}
	allowed, err := s.chargeChallenge(ctx, tx, address, now/60)
	if err != nil {
		return FormChallenge{}, err
	}
	if !allowed {
		return FormChallenge{}, formFault(429, "FORM_RATE_LIMIT", "验证码请求过于频繁，请稍后重试")
	}
	challenge, err := token(32)
	if err != nil {
		return FormChallenge{}, err
	}
	result := FormChallenge{Token: challenge, Expires: now + 300, CaptchaRequired: !f.CaptchaOptional}
	answerHash := ""
	if result.CaptchaRequired {
		answer, image, err := s.captcha()
		if err != nil {
			return FormChallenge{}, err
		}
		result.Captcha, result.CaptchaLength = image, len(answer)
		answerHash = hash([]byte(challenge + ":" + answer))
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO challenges(token,revision,form,definition,visitor,ip,answer,expires)
 VALUES (?,?,?,?,?,?,?,?)`, hash([]byte(challenge)), revision, f.Key(), definition, browser, address, answerHash, result.Expires)
	if err != nil {
		return FormChallenge{}, err
	}
	if err = tx.Commit(); err != nil {
		return FormChallenge{}, err
	}
	return result, nil
}

type challengeRecord struct {
	revision, definition, answer, submission string
	expires, accepted                        int64
	attempts                                 int
}

func readChallenge(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, form, browser, ip, value string) (challengeRecord, error) {
	var r challengeRecord
	invalid := formFault(422, "FORM_TOKEN", "验证码已失效，请重新获取")
	if !hashPattern.MatchString(value) {
		return r, invalid
	}
	err := q.QueryRowContext(ctx, `SELECT revision,definition,answer,submission,expires,accepted,attempts
 FROM challenges WHERE token=? AND form=? AND visitor=? AND ip=?`, hash([]byte(value)), form, browser, ip).
		Scan(&r.revision, &r.definition, &r.answer, &r.submission, &r.expires, &r.accepted, &r.attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return r, invalid
	}
	return r, err
}

func (s *MessageStore) Submit(ctx context.Context, revision string, f FormDefinition, visitor, ip string, in FormSubmission) (FormResult, error) {
	definition, err := formDigest(revision, f)
	if err != nil {
		return FormResult{}, err
	}
	browser, address, canonical, err := s.visitor(visitor, ip)
	if err != nil {
		return FormResult{}, err
	}
	values, err := validatedFormValues(f, in.Values)
	if err != nil {
		return FormResult{}, err
	}
	valuesJSON, err := json.Marshal(values)
	if err != nil {
		return FormResult{}, err
	}
	dataHash := hash(valuesJSON)
	now := s.now().Unix()
	tx, err := s.beginMessageUpdate(ctx)
	if err != nil {
		return FormResult{}, err
	}
	defer tx.Rollback()
	r, err := readChallenge(ctx, tx, f.Key(), browser, address, in.Token)
	if err != nil {
		return FormResult{}, err
	}
	if r.revision != revision || r.definition != definition {
		return FormResult{}, formFault(409, "FORM_POLICY_CHANGED", "表单版本已变化，请刷新页面")
	}
	accepted := FormResult{Accepted: true, State: "accepted"}
	if r.accepted != 0 && now-r.accepted < 86400 {
		if r.submission != dataHash {
			return FormResult{}, formFault(409, "FORM_ALREADY_USED", "该提交标识已使用，请核对原提交结果")
		}
		return accepted, nil
	}
	if now >= r.expires || r.attempts >= 5 {
		return FormResult{}, formFault(422, "FORM_TOKEN", "验证码已失效，请重新获取")
	}
	if answer := hash([]byte(in.Token + ":" + strings.TrimSpace(in.Captcha))); !f.CaptchaOptional && subtle.ConstantTimeCompare([]byte(answer), []byte(r.answer)) != 1 {
		if _, err = tx.ExecContext(ctx, "UPDATE challenges SET attempts=attempts+1 WHERE token=?", hash([]byte(in.Token))); err != nil {
			return FormResult{}, err
		}
		if err = tx.Commit(); err != nil {
			return FormResult{}, err
		}
		return FormResult{}, formFault(422, "FORM_CAPTCHA", "验证码不正确，请重新输入")
	}
	if f.Interval > 0 {
		var already bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM messages WHERE form=? AND ip=? AND submitted>?)", f.Key(), address, now-int64(f.Interval)).Scan(&already); err != nil {
			return FormResult{}, err
		}
		if already {
			return FormResult{}, formFault(429, "FORM_RATE_LIMIT", "同一个 IP 的留言过于频繁，请稍后重试")
		}
	}
	var pending int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM outbox").Scan(&pending); err != nil {
		return FormResult{}, err
	}
	if pending >= 10000 {
		return FormResult{}, formFault(503, "FORM_CAPACITY", "本站留言暂存已满，请稍后再试")
	}
	id, err := token(16)
	if err != nil {
		return FormResult{}, err
	}
	message := Message{Site: s.site, ID: id, Revision: revision, FormSHA256: definition, Definition: f, Values: values, IP: canonical, Mobile: in.Mobile, Submitted: now}
	payload, err := json.Marshal(message)
	if err != nil || len(payload) > 512<<10 {
		return FormResult{}, formFault(422, "FORM_LENGTH", "提交内容超过限制")
	}
	insert, err := tx.ExecContext(ctx, "INSERT INTO messages(id,payload,digest,form,ip,submitted) VALUES (?,?,?,?,?,?)",
		id, payload, hash(payload), f.Key(), address, now)
	if err != nil {
		return FormResult{}, err
	}
	seq, err := insert.LastInsertId()
	if err != nil {
		return FormResult{}, err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO outbox(seq) VALUES (?)", seq); err != nil {
		return FormResult{}, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE challenges SET submission=?, accepted=?, answer='' WHERE token=?", dataHash, now, hash([]byte(in.Token))); err != nil {
		return FormResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return FormResult{}, formFault(503, "FORM_SUBMIT_UNCERTAIN", "提交结果尚未确认，请先核对结果，不要重复留言")
	}
	return accepted, nil
}

func (s *MessageStore) Receipt(ctx context.Context, key, visitor, ip, value string) (FormResult, error) {
	browser, address, _, err := s.visitor(visitor, ip)
	if err != nil {
		return FormResult{}, err
	}
	r, err := readChallenge(ctx, s.db, key, browser, address, value)
	if err != nil {
		return FormResult{}, err
	}
	now := s.now().Unix()
	if r.accepted != 0 && now-r.accepted < 86400 {
		return FormResult{Accepted: true, State: "accepted"}, nil
	}
	if now >= r.expires || r.attempts >= 5 {
		return FormResult{}, formFault(422, "FORM_TOKEN", "验证码已失效，请重新获取")
	}
	return FormResult{State: "not_committed"}, nil
}

type OutboundMessage struct {
	ID      string
	SHA256  string
	Payload json.RawMessage
}

func (s *MessageStore) PendingCount(ctx context.Context) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM outbox`).Scan(&count)
	return count, err
}

func (s *MessageStore) Pending(ctx context.Context, limit int) ([]OutboundMessage, error) {
	if limit < 1 || limit > 32 {
		return nil, errors.New("invalid message batch size")
	}
	rows, err := s.db.QueryContext(ctx, "SELECT m.id,m.digest,m.payload FROM outbox o JOIN messages m USING(seq) ORDER BY seq LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]OutboundMessage, 0, limit)
	var total int
	for rows.Next() {
		var item OutboundMessage
		if err := rows.Scan(&item.ID, &item.SHA256, &item.Payload); err != nil {
			return nil, err
		}
		if !idPattern.MatchString(item.ID) || !hashPattern.MatchString(item.SHA256) || len(item.Payload) > 512<<10 || hash(item.Payload) != item.SHA256 {
			return nil, ErrReceipt
		}
		total += len(item.Payload)
		if total > 2<<20 {
			break
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

// Acknowledgement clears the outbox entry only. It is idempotent and cannot
// remove or change the underlying submission, including after rollback.
func (s *MessageStore) Acknowledge(ctx context.Context, site, id, digest string) error {
	if site != s.site || !idPattern.MatchString(id) || !hashPattern.MatchString(digest) {
		return ErrReceipt
	}
	tx, err := s.beginMessageUpdate(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var seq int64
	var expected string
	if err := tx.QueryRowContext(ctx, "SELECT seq,digest FROM messages WHERE id=?", id).Scan(&seq, &expected); errors.Is(err, sql.ErrNoRows) {
		return ErrReceipt
	} else if err != nil {
		return err
	}
	if expected != digest {
		return ErrReceipt
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM outbox WHERE seq=?", seq); err != nil {
		return err
	}
	return tx.Commit()
}
