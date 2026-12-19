package main

import (
	"context"
	"opsview/internal/executor"
)

func init() {
	projectMigration = func(ctx context.Context, code, instance string, apply bool) error {
		e := executor.Engine{Root: "/var/lib/opsview/managed"}
		if err := e.Initialize(); err != nil {
			return err
		}
		return e.MigrateProject(ctx, code, instance, apply)
	}
}
