//go:build !linux

package executor

import (
	"context"
	"errors"
	"net/netip"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

func (e *Engine) saasActivateManagedRelease(context.Context, model.Resource, saasintegration.ActivationKey, saasintegration.ActivationSpec, SaaSTargetHandoffBinding, string, []netip.Addr, func(string), ...saasintegration.SiteAliasPlan) (model.Config, error) {
	return nil, errors.New("managed release requires Linux")
}

func (e *Engine) saasObserveManagedRelease(context.Context, model.Resource, saasintegration.ActivationKey, string, []netip.Addr, ...saasintegration.SiteAliasPlan) (model.Config, error) {
	return nil, errors.New("managed release requires Linux")
}

func (e *Engine) saasObserveManagedReleaseWithProbe(context.Context, model.Resource, saasintegration.ActivationKey, string, []netip.Addr, bool, ...saasintegration.SiteAliasPlan) (model.Config, error) {
	return nil, errors.New("managed release requires Linux")
}

func (e *Engine) saasManagedDiff(context.Context, model.Operation) (model.Config, error) {
	return nil, errors.New("managed release requires Linux")
}

func (e *Engine) saasManagedHealth(context.Context, model.Resource, model.Resource, []byte) (model.Config, error) {
	return model.Config{"local_ingress": "unavailable"}, nil
}

func saasDeploymentRuntimeAvailable(context.Context) bool { return false }

func (e *Engine) saasSeedRelease(context.Context, model.Operation) (model.Config, error) {
	return nil, errSaaSConflict
}
