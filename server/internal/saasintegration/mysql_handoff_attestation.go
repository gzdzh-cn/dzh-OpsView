package saasintegration

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
)

const (
	MySQLHandoffFormat       = 2
	MaxMySQLHandoffDumpBytes = 2 << 30
)

var mysqlHandoffSetting = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
var mysqlHandoffUUID = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

// MySQLHandoffDatabase describes the complete, stopped dedicated database.
// Content commits to schema, tables, ordered rows and AUTO_INCREMENT values;
// DumpSHA256 authenticates the transport bytes. Identity is the local source
// snapshot identity and is deliberately not a target equality criterion.
type MySQLHandoffDatabase struct {
	Resource     string `json:"source_database_id"`
	Instance     string `json:"source_mysql_instance_id"`
	ServerUUID   string `json:"source_mysql_server_uuid"`
	CaseMode     int    `json:"lower_case_table_names"`
	Version      int    `json:"source_database_version"`
	Identity     string `json:"source_snapshot_sha256"`
	Content      string `json:"content_sha256"`
	Charset      string `json:"charset"`
	Collation    string `json:"collation"`
	Privilege    string `json:"site_privilege"`
	Messages     bool   `json:"mysql_messages"`
	DumpSHA256   string `json:"dump_sha256"`
	DumpBytes    int64  `json:"dump_bytes"`
	TargetServer string `json:"target_mysql_instance_id"`
}

// This is a new signature purpose. A v1 SQLite seal cannot be replayed as a
// MySQL handoff. The SQLite companion contains local state such as counters
// even when the dedicated MySQL database owns messages and their outbox.
type MySQLHandoffClaim struct {
	HandoffClaim
	Format   int                  `json:"handoff_format"`
	Database MySQLHandoffDatabase `json:"mysql"`
}

type MySQLHandoffAttestation struct {
	MySQLHandoffClaim
	Signature string `json:"signature"`
}

func (c MySQLHandoffClaim) Valid() bool {
	d := c.Database
	if c.Format != MySQLHandoffFormat || !c.HandoffClaim.Valid() || d.Version < 1 || d.Version >= 2000000000 ||
		!idPattern.MatchString(d.Resource) || !idPattern.MatchString(d.Instance) || !idPattern.MatchString(d.TargetServer) ||
		!mysqlHandoffUUID.MatchString(d.ServerUUID) || d.CaseMode < 0 || d.CaseMode > 2 || d.Messages && d.Privilege != "readwrite" ||
		!certPattern.MatchString(d.Identity) || !certPattern.MatchString(d.Content) || !certPattern.MatchString(d.DumpSHA256) ||
		!mysqlHandoffSetting.MatchString(d.Charset) || !mysqlHandoffSetting.MatchString(d.Collation) ||
		d.DumpBytes < 1 || d.DumpBytes > MaxMySQLHandoffDumpBytes {
		return false
	}
	switch d.Privilege {
	case "readonly", "readwrite", "admin":
		return true
	}
	return false
}

func (c MySQLHandoffClaim) signedBytes() []byte {
	b, _ := json.Marshal(c)
	purpose := "opsview:saas:source-mysql-seal:v2\x00"
	if c.DomainsSHA != "" {
		purpose = "opsview:saas:source-mysql-seal-with-domains:v1\x00"
	}
	return append([]byte(purpose), b...)
}

func (c MySQLHandoffClaim) Sign(key ed25519.PrivateKey) (MySQLHandoffAttestation, error) {
	if !c.Valid() || len(key) != ed25519.PrivateKeySize {
		return MySQLHandoffAttestation{}, ErrActivationConflict
	}
	return MySQLHandoffAttestation{c, base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, c.signedBytes()))}, nil
}

func (a MySQLHandoffAttestation) HasCanonicalSignature() bool {
	sig, err := base64.RawURLEncoding.Strict().DecodeString(a.Signature)
	return err == nil && len(sig) == ed25519.SignatureSize && base64.RawURLEncoding.EncodeToString(sig) == a.Signature
}

func (a MySQLHandoffAttestation) Verify(key ed25519.PublicKey) bool {
	sig, err := base64.RawURLEncoding.Strict().DecodeString(a.Signature)
	return err == nil && len(sig) == ed25519.SignatureSize && base64.RawURLEncoding.EncodeToString(sig) == a.Signature &&
		a.MySQLHandoffClaim.Valid() && len(key) == ed25519.PublicKeySize && ed25519.Verify(key, a.signedBytes(), sig)
}

// ReceiveMySQLHandoffPayload validates a fixed two-part stream: the portable
// SQLite bytes followed by the node-produced MySQL dump. Both writers must
// designate private temporary storage; callers may adopt the result only
// after this function returns nil. The stream has no names, paths or archive
// entries and cannot request SQL execution.
func (a MySQLHandoffAttestation) ReceiveMySQLHandoffPayload(ctx context.Context, key ed25519.PublicKey, src io.Reader, sqlite, mysql io.Writer) error {
	if !a.Verify(key) || src == nil || sqlite == nil || mysql == nil {
		return ErrActivationConflict
	}
	reader := mysqlHandoffReader{ctx, src}
	for _, part := range []struct {
		to     io.Writer
		bytes  int64
		digest string
	}{
		{sqlite, a.Payload.Bytes, a.Payload.SHA256},
		{mysql, a.Database.DumpBytes, a.Database.DumpSHA256},
	} {
		h := sha256.New()
		if _, err := io.CopyN(io.MultiWriter(part.to, h), reader, part.bytes); err != nil || hex.EncodeToString(h.Sum(nil)) != part.digest {
			return errors.Join(ErrActivationConflict, err)
		}
	}
	var extra [1]byte
	if n, err := io.ReadFull(reader, extra[:]); n != 0 || !errors.Is(err, io.EOF) {
		return errors.Join(ErrActivationConflict, err)
	}
	return ctx.Err()
}

type mysqlHandoffReader struct {
	ctx context.Context
	src io.Reader
}

func (r mysqlHandoffReader) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.src.Read(b)
}
