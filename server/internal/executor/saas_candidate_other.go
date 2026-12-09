//go:build !linux

package executor

import (
	"context"
	"errors"
	"os"

	"opsview/internal/model"
	"opsview/internal/saasruntime"
)

func (e *Engine) saasPrivateWebServer(context.Context, model.Resource, string, saasActivated, saasLayout, *saasruntime.Definition) error {
	return errors.New("private static ingress requires Linux")
}

func (e *Engine) saasPrivateDomainHandoffCandidate(context.Context, *os.Root, SaaSTargetHandoffBinding, model.Resource, model.Resource,
	string, saasActivated, saasLayout, *saasruntime.Definition) error {
	return errSaaSConflict
}
