package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

type saasMySQLGrantRequest struct {
	Key      saasintegration.ActivationKey
	Database string
	Instance string
	Version  int
	Expected string
	Level    string
	Literal  bool
}

type saasMySQLGrantJournal struct {
	Request saasMySQLGrantRequest
	Phase   string
}

func saasMySQLPrivilegeSQL(level string) string {
	switch level {
	case "readwrite":
		return "SELECT, INSERT, UPDATE, DELETE"
	case "readonly":
		return "SELECT"
	case "admin":
		return "ALL PRIVILEGES"
	default:
		return ""
	}
}

// Called only by the machine task worker. It accepts a fixed privilege level,
// not SQL, and persists the operation before any MySQL grant can change.
func (e *Engine) saasMySQLGrant(ctx context.Context, op model.Operation, emit func(string)) (model.Config, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	ref, p := op.Resource, op.Params
	key := saasintegration.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	before, after := p.String("expected"), p.String("level")
	if !key.Valid() || ref.Revision < 1 || saasMySQLPrivilegeSQL(before) == "" || saasMySQLPrivilegeSQL(after) == "" || before == after {
		return nil, errSaaSConflict
	}
	actual, instance, ok := e.saasMySQLLocalDatabase(ref, key.Site)
	literal, known := false, false
	if ok && actual.Config.String("password") == ref.Config.String("password") {
		literal, known = e.saasMySQLLiteralGrants(ctx, instance)
	}
	if !ok || !known || ctx.Err() != nil || ref.Config.Bool("saasMySQLMessages") || actual.Config.Bool("saasMySQLMessages") {
		return nil, errSaaSConflict
	}
	expected := saasMySQLGrantRequest{Key: key, Database: ref.ID, Instance: instance.ID, Version: ref.Revision,
		Expected: before, Level: after, Literal: literal}
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	base := filepath.Join("saas-db-grants", ref.ID)
	for _, name := range []string{"saas-db-grants", base} {
		if err := saasMkdir(root, name, 0700); err != nil {
			return nil, err
		}
	}
	work, err := root.OpenRoot(base)
	if err != nil {
		return nil, err
	}
	defer work.Close()
	file := key.Request + ".json"
	var journal saasMySQLGrantJournal
	record := func(phase string) error {
		journal = saasMySQLGrantJournal{Request: expected, Phase: phase}
		return saasJSON(work, file, journal)
	}
	sameMode := func() bool {
		current, known := e.saasMySQLLiteralGrants(ctx, instance)
		return known && current == literal
	}
	live := func() string {
		if !sameMode() {
			return ""
		}
		return e.saasReadMySQLGrant(ctx, instance, key.Site, actual)
	}
	mode := live()
	switch err := saasLoad(work, file, &journal); {
	case errors.Is(err, os.ErrNotExist):
		if mode != before {
			return model.Config{"state": "blocked", "blocker": "DATABASE_GRANT_BASELINE_CHANGED"}, nil
		}
		if err := record("prepared"); err != nil {
			return nil, err
		}
	case err != nil || journal.Request != expected:
		return nil, errSaaSConflict
	}

	schema := saasMySQLGrantForResource(key.Site, actual, literal)
	account := sqlLiteral(actual.Config.String("username")) + "@'127.0.0.1'"
	if schema == "" || ctx.Err() != nil {
		return nil, errSaaSConflict
	}
	// MySQL does not transact these statements together. With a matching
	// prepared journal, an account with only USAGE is the exact intermediate
	// result of removing the original grant. Never touch a different grant.
	if journal.Phase == "prepared" {
		if mode == before && sameMode() {
			if err := e.dbRun(ctx, instance, "", "REVOKE ALL PRIVILEGES ON "+schema+".* FROM "+account+";"); err != nil {
				return nil, err
			}
			mode = live()
		}
		if mode != "none" {
			return nil, errSaaSConflict
		}
		emit("本站 MySQL 授权已撤销，准备写入新权限")
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := record("removed"); err != nil {
			return nil, err
		}
	}
	if journal.Phase == "removed" && mode == "none" && sameMode() {
		if err := e.dbRun(ctx, instance, "", "GRANT "+saasMySQLPrivilegeSQL(after)+" ON "+schema+".* TO "+account+";"); err != nil {
			return nil, err
		}
		mode = live()
	}
	if (journal.Phase != "removed" && journal.Phase != "verified") || mode != after || ctx.Err() != nil {
		return nil, errSaaSConflict
	}
	if err := record("verified"); err != nil {
		return nil, err
	}
	actual.Config["privilege"] = after
	if err := e.save(actual); err != nil {
		return nil, err
	}
	if err := saasSyncDir(root, "state"); err != nil {
		return nil, err
	}
	emit("本站 MySQL 授权已核验")
	return model.Config{"state": "ready", "privilege": after, "request_id": key.Request}, ctx.Err()
}
