//go:build !linux

package executor

import (
	"context"

	"opsview/internal/model"
)

func (e *Engine) saasStageDomainCertificate(context.Context, model.Operation, func(string)) (model.Config, error) {
	return nil, errSaaSConflict
}

func (e *Engine) saasVerifyDomainCandidate(context.Context, model.Operation) (model.Config, error) {
	return nil, errSaaSConflict
}

func (e *Engine) saasSwitchDomain(context.Context, model.Operation, func(string)) (model.Config, error) {
	return nil, errSaaSConflict
}

func (e *Engine) saasStageSecondaryCertificate(context.Context, model.Operation, func(string)) (model.Config, error) {
	return nil, errSaaSConflict
}

func (e *Engine) saasRunSecondaryChange(context.Context, model.Operation, func(string)) (model.Config, error) {
	return nil, errSaaSConflict
}

func (e *Engine) saasStageTargetHandoffDomainCertificate(context.Context, model.Operation, func(string)) (model.Config, error) {
	return nil, errSaaSConflict
}

func (e *Engine) saasCheckTargetHandoffCertificateSet(context.Context, model.Operation) (model.Config, error) {
	return nil, errSaaSConflict
}

func (e *Engine) saasTargetHandoffDomainIngress(context.Context, model.Operation, func(string)) (model.Config, error) {
	return nil, errSaaSConflict
}

func (e *Engine) saasTargetHandoffDomainRuntime(context.Context, model.Operation, func(string)) (model.Config, error) {
	return nil, errSaaSConflict
}
