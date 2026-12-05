//go:build !linux

package executor

import (
	"context"
	"errors"
)

func (e *Engine) SetSaaSMessageRelay(context.Context, string, bool) error {
	return errors.New("the managed site message relay requires Linux systemd")
}
