package executor

import (
	"context"
	"errors"
	"strings"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

// Read only; use the same inventory/ownership check as database.create.
func (e *Engine) saasMySQLPreflight(ctx context.Context, op model.Operation) (model.Config, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	name, account := saasintegration.ProvisionDatabaseNames(op.Params.String("site"))
	environment := op.Name == "instance.saas-mysql-environment"
	if name == "" && !environment {
		return nil, errors.New("invalid SaaS site identity")
	}
	inst, err := e.load(op.Resource.ID)
	if err != nil || inst.Kind != "instance" || inst.Config.String("software") != "mysql" || inst.Config.Bool("installationIncomplete") || (inst.Status != "ready" && inst.Status != "running") {
		return model.Config{"blocker": "MYSQL_NOT_READY"}, nil
	}
	if environment || op.Params.Bool("mysqlMessages") {
		flush, err := e.scalar(ctx, inst, "", "SELECT @@GLOBAL.innodb_flush_log_at_trx_commit;")
		if err != nil || flush != 1 || inst.Config.String("mode") != "native" ||
			!isLoopbackSource(inst.Config.String("bind")) {
			return model.Config{"blocker": "MYSQL_MESSAGE_STORAGE_NOT_READY"}, nil
		}
	}
	if _, known := e.saasMySQLLiteralGrants(ctx, inst); !known {
		return model.Config{"blocker": "MYSQL_NOT_READY"}, nil
	}
	if environment {
		bind := ""
		err := e.sql(ctx, inst, "", strings.NewReader("SELECT @@GLOBAL.bind_address;"), func(line string) {
			bind = line
		})
		if err != nil || !isLoopbackSource(bind) {
			return model.Config{"blocker": "MYSQL_MESSAGE_STORAGE_NOT_READY"}, nil
		}
		return model.Config{}, nil
	}
	restore := saasintegration.MySQLHandoffPreparation{Charset: op.Params.String("restoreCharset"), Collation: op.Params.String("restoreCollation"), Privilege: op.Params.String("restorePrivilege")}
	if restore != (saasintegration.MySQLHandoffPreparation{}) {
		if !restore.Valid(op.Params.Bool("mysqlMessages")) {
			return model.Config{"blocker": "MYSQL_HANDOFF_SETTINGS_UNAVAILABLE"}, nil
		}
		if _, err := e.saasMySQLMigrationServer(ctx, inst, true); err != nil {
			return model.Config{"blocker": "MYSQL_HANDOFF_TARGET_NOT_READY"}, nil
		}
		matches, err := e.scalar(ctx, inst, "", "SELECT COUNT(*) FROM information_schema.COLLATIONS WHERE COLLATION_NAME="+
			sqlLiteral(restore.Collation)+" AND CHARACTER_SET_NAME="+sqlLiteral(restore.Charset)+";")
		if err != nil || matches != 1 {
			return model.Config{"blocker": "MYSQL_HANDOFF_SETTINGS_UNAVAILABLE"}, nil
		}
	}
	db := model.Resource{Name: name, Config: model.Config{"username": account}}
	if err = e.databaseVacant(ctx, inst, db); errors.Is(err, errDatabasePresent) {
		return model.Config{"blocker": "MYSQL_NAME_CONFLICT"}, nil
	}
	if err != nil {
		return model.Config{"blocker": "MYSQL_NOT_READY"}, nil
	}
	return model.Config{}, nil
}
