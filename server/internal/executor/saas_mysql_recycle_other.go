//go:build !linux

package executor

import (
	"context"
	"errors"

	"opsview/internal/model"
)

func (e *Engine) saasMySQLRecycle(context.Context, model.Operation, func(string)) (model.Config, error) {
	return nil, errors.New("managed database recycle requires verified Linux ingress")
}
