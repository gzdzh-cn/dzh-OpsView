//go:build !linux

package executor

import (
	"context"
	"net/http"
	"os"

	"opsview/internal/model"
)

func (e *Engine) handleSaaSTargetHandoff(w http.ResponseWriter, r *http.Request) {
	http.NotFound(w, r)
}

func (e *Engine) saasVerifyTargetDomainAdmission(_ context.Context, _ model.Operation) (model.Config, error) {
	return nil, errSaaSConflict
}

func (e *Engine) verifyStoppedDomainPayloadTarget(context.Context, SaaSTargetHandoffBinding, model.Resource, *os.Root) error {
	return errSaaSConflict
}
