package executor

import (
	"context"
	"strconv"
	"strings"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

// A registration's ID is not a MySQL server identity. Two managed instance
// records may point to the same daemon, especially after an operator edit.
type saasMySQLMigrationServer struct {
	Instance, UUID, Version string
	Port, CaseMode          int
}

type saasMySQLMigrationTarget struct {
	Source, Target  saasMySQLMigrationServer
	Schema, Account string
}

func (e *Engine) saasMySQLMigrationServer(ctx context.Context, i model.Resource, writable bool) (saasMySQLMigrationServer, error) {
	var out saasMySQLMigrationServer
	port := i.Config.Int("port")
	if !saasID.MatchString(i.ID) || i.Kind != "instance" || i.Config.String("software") != "mysql" || i.Config.Bool("installationIncomplete") ||
		port < 1 || port > 65535 || i.Status != "ready" && i.Status != "running" {
		return out, errSaaSConflict
	}
	rows, err := dbJSONRows(e, ctx, i, "", "SELECT JSON_OBJECT('id',@@server_uuid,'port',CAST(@@port AS CHAR),"+
		"'version',@@version,'case_mode',CAST(@@lower_case_table_names AS CHAR),'read_only',CAST((@@GLOBAL.read_only OR @@GLOBAL.super_read_only) AS CHAR)) "+
		"WHERE @@VERSION REGEXP '^8[.]4[.][0-9]+([-+].*)?$' AND @@GLOBAL.mandatory_roles='';")
	if err != nil || len(rows) != 1 {
		return out, errSaaSConflict
	}
	row := rows[0]
	mode, err := strconv.Atoi(row.String("case_mode"))
	if err != nil || mode < 0 || mode > 2 || row.String("port") != strconv.Itoa(port) || writable && row.String("read_only") != "0" ||
		!saasID.MatchString(strings.ReplaceAll(row.String("id"), "-", "")) {
		return out, errSaaSConflict
	}
	return saasMySQLMigrationServer{Instance: i.ID, UUID: row.String("id"), Version: row.String("version"), Port: port, CaseMode: mode}, ctx.Err()
}

// Read-only portion of planned migration preflight. This must be repeated
// after reserving both instance resources and before writing to the target.
func (e *Engine) saasMySQLCheckMigrationTarget(ctx context.Context, key saasintegration.ActivationKey, source model.Resource, from, to model.Resource, label string) (saasMySQLMigrationTarget, error) {
	var out saasMySQLMigrationTarget
	schema, account := saasintegration.MigrationDatabaseNames(key.Site, label, key.Request)
	if !key.Valid() || !logicSQLName(schema) || !logicSQLName(account) || source.Config.String("instanceId") != from.ID {
		return out, errSaaSConflict
	}
	src, err := e.saasMySQLMigrationServer(ctx, from, true)
	if err != nil {
		return out, err
	}
	dst := src
	if from.ID != to.ID {
		dst, err = e.saasMySQLMigrationServer(ctx, to, true)
		if err != nil {
			return out, err
		}
		if src.UUID == dst.UUID || src.CaseMode != dst.CaseMode {
			return out, errSaaSConflict
		}
	} else if schema == source.Name {
		return out, errSaaSConflict
	}
	target := model.Resource{Name: schema, Config: model.Config{"username": account}}
	if err := e.databaseVacant(ctx, to, target); err != nil {
		return out, err
	}
	if err := e.saasMySQLMigrationNoHeldGrants(ctx, to, schema, account); err != nil {
		return out, err
	}
	return saasMySQLMigrationTarget{Source: src, Target: dst, Schema: schema, Account: account}, ctx.Err()
}

func (e *Engine) saasMySQLMigrationNoHeldGrants(ctx context.Context, to model.Resource, schema, account string) error {
	// Schema grants can outlive a dropped database. Creating it would
	// silently grant those foreign accounts access to the migrated content.
	literal, known := e.saasMySQLLiteralGrants(ctx, to)
	if !known {
		return errSaaSConflict
	}
	name := sqlLiteral(schema)
	match := name + " LIKE Db"
	if literal {
		match = name + " = Db"
	}
	user := sqlLiteral(account)
	q := "SELECT (SELECT COUNT(*) FROM mysql.db WHERE " + match + " OR User=" + user + ")" +
		"+(SELECT COUNT(*) FROM mysql.tables_priv WHERE Db=" + name + " OR User=" + user + ")" +
		"+(SELECT COUNT(*) FROM mysql.columns_priv WHERE Db=" + name + " OR User=" + user + ")" +
		"+(SELECT COUNT(*) FROM mysql.procs_priv WHERE Db=" + name + " OR User=" + user + ");"
	n, err := e.scalar(ctx, to, "", q)
	if err != nil || n != 0 {
		return errSaaSConflict
	}
	return ctx.Err()
}
