package logic

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"time"

	"opsview/internal/dao"
	"opsview/internal/model"
	api "opsview/internal/saasintegration"
)

// verifyDomainAdoption reads the original task and physical stopped target
// under the current policy. Its result is only an input to registration:
// the registering transaction must compare the binding and task again.
func (b *SaaSTargetHandoff) verifyDomainAdoption(ctx context.Context, key api.ActivationKey,
	retired api.SourceDomainRetirementAttestation, auth api.DomainPreparationAuthorization) (api.TargetDomainReleaseBinding, api.TargetDomainAdoptionBaseline, error) {
	var none api.TargetDomainReleaseBinding
	var empty api.TargetDomainAdoptionBaseline
	app := b.App
	policy := app.saasProvisionPolicy.Load()
	authorized := func(in api.TargetHandoffDomainInput, spec api.ProvisionSpec) bool {
		return ctx.Err() == nil && policy != nil && policy.DomainPrepare && app.saasProvisionPolicy.Load() == policy &&
			(spec.MySQL == "" || policy.MySQLRestore) && (spec.MessageStorage != "mysql" || policy.MySQLMessages) &&
			auth != nil && auth(in, spec)
	}
	if app.Executor == nil || !retired.Valid(time.Now()) || retired.Domain.Source.TargetNode != key.Node ||
		retired.Domain.Source.Site != key.Site || retired.Domain.Source.TargetRequest != key.Request {
		return none, empty, api.ErrActivationConflict
	}
	site, binding, row, err := app.Store.ValidateTargetDomainRuntime(ctx, key, authorized)
	if err != nil {
		return none, empty, err
	}
	if row.State != "installed_disabled" || row.Proof == nil || retired.Domain != (api.TargetDomainRuntimeEvidence{
		Source: binding.Target.Claim(), Spec: row.TargetDomainRuntimeSpec, Proof: *row.Proof, Task: row.Task,
	}) {
		return none, empty, api.ErrActivationConflict
	}
	p := targetDomainRuntimeParams(key, binding)
	p["saasNodeAddresses"], p["saasRuntimeTask"] = policy.Addresses, row.Task
	p["saasSourceDomainRetirement"] = retired
	data, err := app.Executor.Execute(ctx, model.Operation{Name: api.TargetHandoffDomainAdoptionVerify, Resource: site, Params: p}, func(string) {})
	if err != nil {
		return none, empty, api.ErrActivationConflict
	}
	proof, ok := api.TargetDomainAdoptionFromConfig(data, key, binding, site.Config.String("domains"), row.Task, retired, time.Now())
	if !ok {
		return none, empty, api.ErrActivationConflict
	}
	currentSite, current, fresh, err := app.Store.ValidateTargetDomainRuntime(ctx, key, authorized)
	if err != nil || current != binding || currentSite.ID != site.ID || currentSite.Revision != site.Revision || fresh.Task != row.Task ||
		fresh.State != row.State || fresh.Proof == nil || *fresh.Proof != proof.Proof || app.saasProvisionPolicy.Load() != policy || ctx.Err() != nil {
		return none, empty, errors.Join(err, api.ErrActivationConflict)
	}
	return current, proof, nil
}

func (b *SaaSTargetHandoff) domainAdoptionAuthorization(auth api.DomainPreparationAuthorization) api.DomainPreparationAuthorization {
	policy := b.App.saasProvisionPolicy.Load()
	return func(in api.TargetHandoffDomainInput, spec api.ProvisionSpec) bool {
		return policy != nil && policy.DomainPrepare && b.App.saasProvisionPolicy.Load() == policy &&
			(spec.MySQL == "" || policy.MySQLRestore) && (spec.MessageStorage != "mysql" || policy.MySQLMessages) &&
			auth != nil && auth(in, spec)
	}
}

func (b *SaaSTargetHandoff) ReadDomainAdoption(ctx context.Context, key api.ActivationKey, auth api.DomainPreparationAuthorization) (api.TargetDomainAdoptionReceipt, error) {
	out, _, err := b.App.Store.ReadTargetDomainAdoption(ctx, key, b.domainAdoptionAuthorization(auth))
	return out, err
}

func (b *SaaSTargetHandoff) RegisterDomainAdoption(ctx context.Context, key api.ActivationKey,
	retired api.SourceDomainRetirementAttestation, ip string, auth api.DomainPreparationAuthorization) (api.TargetDomainAdoptionReceipt, error) {
	var none api.TargetDomainAdoptionReceipt
	auth = b.domainAdoptionAuthorization(auth)
	match := func(out api.TargetDomainAdoptionReceipt) (api.TargetDomainAdoptionReceipt, error) {
		if out.Installation != retired.Domain || out.SourceRetired != retired.RetiredAt {
			return none, api.ErrActivationConflict
		}
		return out, nil
	}
	store := b.App.Store
	if prior, _, err := store.ReadTargetDomainAdoption(ctx, key, auth); err == nil {
		return match(prior)
	} else if !errors.Is(err, api.ErrActivationMissing) {
		return none, err
	}
	binding, proof, err := b.verifyDomainAdoption(ctx, key, retired, auth)
	if err == nil {
		var out api.TargetDomainAdoptionReceipt
		out, err = store.RegisterTargetDomainAdoption(ctx, key, binding, proof, retired, ip, auth)
		if err == nil {
			return out, nil
		}
	}
	// Another request might have committed during observation. Read the
	// completed receipt; never repeat the runtime install.
	if prior, _, readErr := store.ReadTargetDomainAdoption(ctx, key, auth); readErr == nil {
		return match(prior)
	}
	return none, err
}

func (b *SaaSTargetHandoff) VerifyRegisteredDomainAdoption(ctx context.Context, key api.ActivationKey, auth api.DomainPreparationAuthorization) (api.TargetDomainAdoptionReceipt, error) {
	var none api.TargetDomainAdoptionReceipt
	auth = b.domainAdoptionAuthorization(auth)
	app := b.App
	policy := app.saasProvisionPolicy.Load()
	out, site, err := app.Store.ReadTargetDomainAdoption(ctx, key, auth)
	if err != nil {
		return none, err
	}
	proof := out.Installation.Proof
	current := func(s model.Resource) bool {
		return s.ID == site.ID && s.Status == "ready" && s.Revision == out.Version && s.Config.Bool("tls") &&
			s.Config.String("saasManagedRevision") == key.Request && s.Config.String("saasDomainCertificateRequest") == key.Request &&
			s.Config.String("configHash") == proof.ConfigHash && dao.SitePolicyMode(s) == "disabled" &&
			dao.SitePolicyVersion(s) == proof.PolicyVersion && s.Config.String("saasPolicyDigest") == ""
	}
	if app.Executor == nil || policy == nil || !current(site) {
		return none, api.ErrActivationConflict
	}
	pending, err := app.Store.SitePolicyPending(ctx, site.ID)
	if err != nil || pending {
		return none, errors.Join(err, api.ErrActivationBusy)
	}
	aliases, err := app.Store.SaaSSiteAliasRegistry(ctx, key, site.ID)
	if err != nil {
		return none, err
	}
	if digest, valid := aliases.PortableDomainDigest(site.Config.String("domains")); !valid || digest != proof.Domains {
		return none, api.ErrActivationConflict
	}
	payload, target, err := app.Store.TargetHandoff(ctx, key, site.ID)
	binding := api.TargetDomainReleaseBinding{Target: target, Receipt: payload.Receipt}
	if err != nil || payload.State != "activated" || target.Claim() != out.Installation.Source ||
		binding.RuntimeSpec() != out.Installation.Spec {
		return none, errors.Join(err, api.ErrActivationConflict)
	}
	// Reuse the same private observation as pre-registration. It verifies
	// the full original on-disk ingress/certificate set and every actual
	// vhost, keeping the executor's held baseline distinct from the panel
	// resource's now-registered revision. This operation cannot reinstall.
	held := site
	held.Config = maps.Clone(site.Config)
	held.Status, held.Revision = "stopped", target.Version
	held.Config["configHash"], held.Config["disabled"], held.Config["tls"] = target.Ingress, true, false
	p := targetDomainRuntimeParams(key, binding)
	p["saasNodeAddresses"], p["saasRuntimeTask"] = policy.Addresses, out.Installation.Task
	op := model.Operation{Name: api.TargetHandoffDomainRuntimeObserve, Resource: held, Params: p}
	data, err := app.Executor.Execute(ctx, op, func(string) {})
	observed, valid := api.DomainRuntimeProofFromConfig(data, key, binding)
	if err != nil || !valid || observed != proof ||
		data.String("certificate_sha256") != site.Config.String("saasTLSFingerprint") {
		return none, api.ErrActivationConflict
	}
	var liveAliases api.SiteAliasPlan
	rawAliases, err := json.Marshal(data["alias_plan"])
	if err != nil || len(rawAliases) > 32<<10 || json.Unmarshal(rawAliases, &liveAliases) != nil ||
		liveAliases.Generation != aliases.Generation || !slices.Equal(liveAliases.Bindings, aliases.Bindings) {
		return none, api.ErrActivationConflict
	}

	fresh, latest, err := app.Store.ReadTargetDomainAdoption(ctx, key, auth)
	if err != nil {
		return none, err
	}
	if fresh != out || !current(latest) || app.saasProvisionPolicy.Load() != policy || ctx.Err() != nil {
		return none, api.ErrActivationConflict
	}
	if pending, err := app.Store.SitePolicyPending(ctx, site.ID); err != nil || pending {
		return none, errors.Join(err, api.ErrActivationBusy)
	}
	out.Verified = true
	return out, nil
}
