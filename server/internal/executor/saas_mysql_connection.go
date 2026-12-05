package executor

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

func saasMySQLGrantSchema(site, schema, user, source string, literalNames bool) string {
	name, account := saasintegration.ProvisionDatabaseNames(site)
	if name == "" || name != schema || account != user || source != "127.0.0.1" {
		return ""
	}
	return saasMySQLQuotedGrant(name, literalNames)
}

func saasMySQLQuotedGrant(name string, literalNames bool) string {
	if !literalNames {
		name = strings.ReplaceAll(name, "_", `\_`)
	}
	return dbQuote(name, false)
}

func saasMySQLRegisteredNames(site string, ref model.Resource) (string, string) {
	req := ref.Config.String("saasMigrationRequest")
	if req == "" {
		if ref.Config.String("saasMigrationLabel") != "" {
			return "", ""
		}
		return saasintegration.ProvisionDatabaseNames(site)
	}
	return saasintegration.MigrationDatabaseNames(site, ref.Config.String("saasMigrationLabel"), req)
}

func saasMySQLGrantForResource(site string, r model.Resource, literal bool) string {
	name, user := saasMySQLRegisteredNames(site, r)
	if name == "" || r.Name != name || r.Config.String("username") != user || r.Config.String("source") != "127.0.0.1" {
		return ""
	}
	return saasMySQLQuotedGrant(name, literal)
}

// MySQL without partial_revokes treats schema grants as patterns. Newer
// versions with it enabled treat the names literally. Detect the live mode;
// do not issue a grant in an unknown mode (or to a non-SaaS account).
func (e *Engine) saasMySQLLiteralGrants(ctx context.Context, inst model.Resource) (bool, bool) {
	value := ""
	err := e.sql(ctx, inst, "", strings.NewReader("SHOW GLOBAL VARIABLES LIKE 'partial_revokes';"), func(line string) {
		if value == "" {
			value = line
		} else {
			value = "unsupported"
		}
	})
	if err != nil {
		return false, false
	}
	switch value {
	case "partial_revokes\tON":
		return true, true
	case "partial_revokes\tOFF", "":
		// MySQL 5.7 does not have partial_revokes.
		return false, true
	default:
		return false, false
	}
}

// Only accept the exact schema and no roles, global grants, or grant option.
// Retain a fixed projection; MySQL output must never become an API payload.
func (e *Engine) saasReadMySQLGrant(ctx context.Context, inst model.Resource, site string, r model.Resource) string {
	user, source := r.Config.String("username"), r.Config.String("source")
	literal, known := e.saasMySQLLiteralGrants(ctx, inst)
	schema := saasMySQLGrantForResource(site, r, literal)
	if schema == "" || !known {
		return ""
	}
	account := dbQuote(user, false) + "@" + dbQuote(source, false)
	grant, usage, invalid := "", false, false
	err := e.sql(ctx, inst, "", strings.NewReader("SHOW GRANTS FOR "+sqlLiteral(user)+"@"+sqlLiteral(source)+";"), func(line string) {
		if line == "GRANT USAGE ON *.* TO "+account && !usage {
			usage = true
			return
		}
		rights, ok := strings.CutSuffix(line, " ON "+schema+".* TO "+account)
		if !ok || grant != "" {
			invalid = true
			return
		}
		switch rights {
		case "GRANT ALL PRIVILEGES":
			grant = "admin"
		case "GRANT SELECT":
			grant = "readonly"
		case "GRANT SELECT, INSERT, UPDATE, DELETE":
			grant = "readwrite"
		default:
			invalid = true
		}
	})
	if err != nil || invalid || !usage {
		return ""
	}
	if grant == "" {
		return "none"
	}
	return grant
}

// The recorded resource and the executor must agree on the dedicated account
// before its credentials or local instance can be used.
func (e *Engine) saasMySQLLocalDatabase(r model.Resource, site string) (model.Resource, model.Resource, bool) {
	return e.saasMySQLLocalDatabaseWithState(r, site, "ready")
}

func (e *Engine) saasMySQLLocalDatabaseWithState(r model.Resource, site, state string) (model.Resource, model.Resource, bool) {
	name, user := saasMySQLRegisteredNames(site, r)
	actual, err := e.load(r.ID)
	if err != nil || name == "" || r.Kind != "database" || !saasID.MatchString(r.ID) || actual.Kind != "database" ||
		r.Name != name || actual.Name != name ||
		actual.Config.String("saasMigrationRequest") != r.Config.String("saasMigrationRequest") || actual.Config.String("saasMigrationLabel") != r.Config.String("saasMigrationLabel") ||
		actual.Config.String("username") != user || actual.Config.String("owner") != user ||
		actual.Config.Bool("allowRemote") || actual.Config.Bool("imported") || !actual.Config.Bool("managedAccount") ||
		actual.Config.String("source") != "127.0.0.1" || actual.Config.String("instanceId") != r.Config.String("instanceId") ||
		(state != "purged" && !validDBPassword(actual.Config.String("password")) || state == "purged" && actual.Config.String("password") != "") ||
		actual.Status != state || !saasID.MatchString(actual.Config.String("instanceId")) {
		return model.Resource{}, model.Resource{}, false
	}
	instance, err := e.load(actual.Config.String("instanceId"))
	port := instance.Config.Int("port")
	if err != nil || instance.Kind != "instance" || instance.Config.String("software") != "mysql" ||
		instance.Config.Bool("installationIncomplete") || port < 1 || port > 65535 {
		return model.Resource{}, model.Resource{}, false
	}
	return actual, instance, true
}

// Use the dedicated account itself so a healthy administrator login cannot
// hide broken site credentials or a missing grant.
func (e *Engine) saasMySQLConnection(ctx context.Context, op model.Operation) (model.Config, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	site := op.Params.String("saasSite")
	name, user := saasMySQLRegisteredNames(site, op.Resource)
	drift := model.Config{"connection": "drift"}
	actual, instance, ok := e.saasMySQLLocalDatabase(op.Resource, site)
	if !ok || actual.Config.String("password") != op.Resource.Config.String("password") {
		return drift, nil
	}
	if e.saasProbeMySQLAccount(ctx, instance, name, user, actual.Config.String("password")) != "verified" {
		return model.Config{"connection": "unavailable"}, nil
	}
	level := e.saasReadMySQLGrant(ctx, instance, site, actual)
	if level == "" || level == "none" {
		return drift, nil
	}
	return model.Config{"connection": "verified", "privilege": level}, nil
}

func (e *Engine) saasProbeMySQLAccount(ctx context.Context, instance model.Resource, name, user, password string) string {
	port := instance.Config.Int("port")
	binary := filepath.Join(e.Root, "instances", instance.ID, "runtime", "bin", "mysql")
	args := []string{"--no-defaults", "--protocol=TCP", "-h127.0.0.1", "-P" + strconv.Itoa(port),
		"-u" + user, "--batch", "--skip-column-names", "--raw", "--connect-timeout=2", "--", name}
	switch instance.Config.String("mode") {
	case "docker":
		binary = "docker"
		args = append([]string{"exec", "-i", "-e", "MYSQL_PWD", "opsview-" + instance.ID, "mysql"}, args...)
	case "native":
	default:
		return "unavailable"
	}
	probe, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	passed, denied := false, false
	err := run(probe, func(line string) {
		if line == name+"\t"+user+"@127.0.0.1" {
			passed = true
		}
		if strings.HasPrefix(line, "ERROR 1045 (28000):") {
			denied = true
		}
	}, "", []string{"MYSQL_PWD=" + password}, strings.NewReader("SELECT DATABASE(),CURRENT_USER();\n"), binary, args...)
	if err == nil && passed && !denied {
		return "verified"
	}
	if err != nil && denied && !passed && probe.Err() == nil {
		return "denied"
	}
	return "unavailable"
}
