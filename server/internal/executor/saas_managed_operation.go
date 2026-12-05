package executor

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

const saasSecondaryRegistryFile = "secondary-registry.json"
const saasSecondaryCertificateStage = "site.saas-secondary-certificate-stage"
const saasSecondaryRenewalCheck = "site.saas-secondary-renewal-check"
const saasSecondaryChange = "site.saas-secondary-change"

const saasDomainCertificateStage = "site.saas-domain-certificate-stage"
const saasDomainSwitch = "site.saas-domain-switch"

type saasManagedActive struct {
	Owner       saasCandidateOwner
	Spec        saasintegration.ActivationSpec
	Version     saasActivated
	ConfigHash  string
	Certificate string
	Domain      string `json:",omitempty"`
	DomainEpoch string `json:",omitempty"`
}

// This operation is only sent over the privileged executor channel by the
// machine task worker. Public handlers never pass an operation or parameters
// directly to this channel.
func (e *Engine) saasActivationOperation(ctx context.Context, op model.Operation, log func(string)) (model.Config, error) {
	params := op.Params
	key := saasintegration.ActivationKey{Node: params.String("saasNode"), Principal: params.String("saasPrincipal"), Site: params.String("saasSite"), Request: params.String("saasRequest")}
	manifest := params.String("saasManifest")
	spec := saasintegration.ActivationSpec{ResourceVersion: op.Resource.Revision, Expected: params.String("saasExpected"), Candidate: params.String("saasCandidate"), Manifest: manifest, Rollback: params.String("saasRollback"), TargetHandoff: params.String("saasTargetHandoffReceipt"), KeepDisabled: params.Bool("saasKeepDisabled")}
	if spec.Rollback != "" {
		spec.Manifest = ""
	}
	addresses, err := saasOperationAddresses(params)
	if err != nil {
		return nil, err
	}
	var plans []saasintegration.SiteAliasPlan
	if param := params["aliasPlan"]; param != nil {
		var aliasPlan saasintegration.SiteAliasPlan
		raw, err := json.Marshal(param)
		if err != nil || len(raw) > 32<<10 || json.Unmarshal(raw, &aliasPlan) != nil {
			return nil, errSaaSConflict
		}
		plans = append(plans, aliasPlan)
	}
	if op.Name == "site.saas-managed-observe" {
		if params.Bool("saasPinnedSecondaries") {
			return e.saasObserveManagedReleaseWithProbe(ctx, op.Resource, key, manifest, addresses, true, plans...)
		}
		return e.saasObserveManagedRelease(ctx, op.Resource, key, manifest, addresses, plans...)
	}
	var restore SaaSTargetHandoffBinding
	if spec.TargetHandoff != "" {
		raw, err := json.Marshal(params["saasTargetHandoffBinding"])
		if err != nil || len(raw) > saasTargetHandoffMetaMax || json.Unmarshal(raw, &restore) != nil || !restore.ForActivation(key, op.Resource.ID, spec) {
			return nil, errSaaSConflict
		}
	} else if params["saasTargetHandoffBinding"] != nil {
		return nil, errSaaSConflict
	}
	return e.saasActivateManagedRelease(ctx, op.Resource, key, spec, restore, manifest, addresses, log, plans...)
}

func saasOperationAddresses(params model.Config) ([]netip.Addr, error) {
	var addresses []netip.Addr
	raw, err := json.Marshal(params["saasNodeAddresses"])
	if err != nil || len(raw) > 2048 || json.Unmarshal(raw, &addresses) != nil || len(addresses) < 1 || len(addresses) > 16 {
		return nil, errors.New("managed ingress addresses cannot be established")
	}
	if err := saasintegration.ValidateActivationAddresses(addresses); err != nil {
		return nil, err
	}
	return addresses, nil
}
