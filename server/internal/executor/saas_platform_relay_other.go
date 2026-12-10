//go:build !linux

package executor

import (
	"context"

	"opsview/internal/model"
)

func (e *Engine) saasPlatformRelayPreflight(context.Context, model.Operation) (model.Config, error) {
	return model.Config{"blocker": "PLATFORM_RELAY_NOT_READY"}, nil
}
