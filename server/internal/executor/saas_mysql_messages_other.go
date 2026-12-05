//go:build !linux

package executor

import (
	"context"
	"errors"

	"opsview/internal/model"
)

func (e *Engine) saasPrepareMySQLMessages(context.Context, model.Resource, string) error {
	return errors.New("MySQL message storage requires the managed Linux runtime")
}

func saasLocalMySQLMessageInstance(model.Resource) bool { return false }

func (e *Engine) saasRefreshMySQLMessageCredential(_ context.Context, _, _ string, from, _, to, _ model.Resource) error {
	if from.Config.Bool("saasMySQLMessages") || to.Config.Bool("saasMySQLMessages") {
		return errors.New("MySQL message storage requires the managed Linux runtime")
	}
	return nil
}
