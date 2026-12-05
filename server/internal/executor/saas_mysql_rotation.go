package executor

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/security"
)

const (
	rotationChanged  = "本站 MySQL 已更新密码，正在核对连接"
	rotationVerified = "本站 MySQL 新凭据已核验"
)

type saasMySQLRotationJournal struct {
	Key       saasintegration.ActivationKey
	Database  string
	Instance  string
	Version   int
	Port      int
	Mode      string
	Candidate string // SHA-256 of a random 256-bit credential.
	Privilege string
	Before    string
	After     string
}

func (e *Engine) saasMySQLRotationAccount(ctx context.Context, instance, db model.Resource) string {
	// Project a fingerprint for this private executor only. Never extract the
	// original authentication verifier or relay metadata to the machine client.
	q := "SELECT SHA2(CONCAT_WS(':',plugin,authentication_string,password_last_changed),256)" +
		" FROM mysql.user WHERE User=" + sqlLiteral(db.Config.String("username")) + " AND Host='127.0.0.1'" +
		" AND plugin IN ('caching_sha2_password','mysql_native_password') AND account_locked='N' AND password_expired='N'" +
		" AND COALESCE(JSON_CONTAINS_PATH(User_attributes,'one','$.additional_password','$.multi_factor_authentication','$.Password_locking'),0)=0;"
	rows := 0
	var fingerprint string
	err := e.sql(ctx, instance, "", strings.NewReader(q), func(line string) {
		rows++
		fingerprint = line
	})
	if err != nil || rows != 1 || !saasDigest.MatchString(fingerprint) {
		return ""
	}
	return fingerprint
}

func (e *Engine) saasMySQLRotate(ctx context.Context, op model.Operation, emit func(string)) (model.Config, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	ref, p := op.Resource, op.Params
	key := saasintegration.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	old, candidate := ref.Config.String("password"), p.String("candidate")
	raw, err := hex.DecodeString(candidate)
	if err != nil || len(raw) != 32 || !key.Valid() || ref.Revision < 1 || !validDBPassword(old) || old == candidate {
		return nil, errSaaSConflict
	}
	actual, instance, ok := e.saasMySQLLocalDatabase(ref, key.Site)
	if !ok || ctx.Err() != nil {
		return nil, errSaaSConflict
	}
	local := actual.Config.String("password")
	if local != old && local != candidate {
		return nil, errSaaSConflict
	}
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	base := filepath.Join("saas-db-rotations", ref.ID)
	for _, dir := range []string{"saas-db-rotations", base} {
		if err := saasMkdir(root, dir, 0700); err != nil {
			return nil, err
		}
	}
	work, err := root.OpenRoot(base)
	if err != nil {
		return nil, err
	}
	defer work.Close()
	file := key.Request + ".json"
	liveGrant := e.saasReadMySQLGrant(ctx, instance, key.Site, actual)
	expected := saasMySQLRotationJournal{Key: key, Database: ref.ID, Instance: instance.ID, Version: ref.Revision,
		Port: instance.Config.Int("port"), Mode: instance.Config.String("mode"), Candidate: security.Hash(candidate), Privilege: liveGrant}
	blocked := model.Config{"state": "blocked", "blocker": "DATABASE_ROTATION_BASELINE_CHANGED"}
	user := actual.Config.String("username")
	probe := func(password string) string {
		return e.saasProbeMySQLAccount(ctx, instance, actual.Name, user, password)
	}

	observed := e.saasMySQLRotationAccount(ctx, instance, actual)
	allowed := saasMySQLPrivilegeSQL(liveGrant) != "" && observed != ""
	var recorded saasMySQLRotationJournal
	switch err := saasLoad(work, file, &recorded); {
	case errors.Is(err, os.ErrNotExist):
		if !allowed || local != old || probe(old) != "verified" {
			return blocked, nil
		}
		// Persist the request and private candidate fingerprint before any
		// MySQL change. On restart, never replace an unknown third password.
		recorded = expected
		recorded.Before = observed
		if err := saasJSON(work, file, recorded); err != nil {
			return nil, err
		}
	case err != nil || !allowed:
		return nil, errSaaSConflict
	default:
		expected.Before, expected.After = recorded.Before, recorded.After
		if recorded != expected || !saasDigest.MatchString(recorded.Before) ||
			recorded.After != "" && recorded.After != observed {
			return nil, errSaaSConflict
		}
	}

	switch probe(old) {
	case "verified":
		if local != old || recorded.After != "" || recorded.Before != observed ||
			e.saasMySQLRotationAccount(ctx, instance, actual) != observed || ctx.Err() != nil {
			return nil, errSaaSConflict
		}
		stmt := "SET PASSWORD FOR " + sqlLiteral(user) + "@'127.0.0.1' = " + sqlLiteral(candidate) + ";"
		if err := e.dbRun(ctx, instance, "", stmt); err != nil {
			return nil, err
		}
		emit(rotationChanged)
	case "denied":
		// MySQL may have committed before the executor or panel wrote its
		// receipt. Verify the original candidate; do not change it again.
	default:
		return nil, errSaaSConflict
	}
	if ctx.Err() != nil || probe(candidate) != "verified" || probe(old) != "denied" ||
		e.saasReadMySQLGrant(ctx, instance, key.Site, actual) != liveGrant {
		return nil, errSaaSConflict
	}
	after := e.saasMySQLRotationAccount(ctx, instance, actual)
	if after == "" || after == recorded.Before || recorded.After != "" && after != recorded.After {
		return nil, errSaaSConflict
	}
	recorded.After = after
	if err := saasJSON(work, file, recorded); err != nil {
		return nil, err
	}
	next := actual
	next.Config = mapClone(actual.Config)
	next.Config["password"] = candidate
	if err := e.saasRefreshMySQLMessageCredential(ctx, p.String("siteResource"), key.Site, ref, instance, next, instance); err != nil {
		return nil, err
	}
	if err := e.save(next); err != nil {
		return nil, err
	}
	if err := saasSyncDir(root, "state"); err != nil {
		return nil, err
	}
	emit(rotationVerified)
	return model.Config{"state": "ready", "request_id": key.Request}, ctx.Err()
}
