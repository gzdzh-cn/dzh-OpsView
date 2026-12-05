//go:build !linux

package executor

import (
	"context"
	"errors"

	"opsview/internal/model"
)

func (e *Engine) saasReclaimRelease(context.Context, model.Operation, func(string)) (model.Config, error) {
	return nil, errors.New("managed release reclamation requires Linux")
}
