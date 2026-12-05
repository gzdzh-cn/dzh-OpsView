//go:build !linux

package executor

import (
	"context"
	"errors"

	"opsview/internal/model"
)

func (e *Engine) saasSiteLifecycle(context.Context, model.Operation, func(string)) (model.Config, error) {
	return nil, errors.New("managed site lifecycle requires Linux")
}
