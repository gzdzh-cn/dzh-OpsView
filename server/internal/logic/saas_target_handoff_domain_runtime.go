package logic

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
)

func (b *SaaSTargetHandoff) ReadTargetDomainRuntime(ctx context.Context, key api.ActivationKey,
	auth api.DomainPreparationAuthorization) (api.TargetDomainRuntimeReceipt, error) {
	_, _, out, err := b.App.Store.ValidateTargetDomainRuntime(ctx, key, auth)
	return out, err
}

func (b *SaaSTargetHandoff) QueueTargetDomainRuntime(ctx context.Context, key api.ActivationKey, in api.TargetDomainRuntimeSpec,
	grant api.ProvisionGrant, ip string, resume bool, auth api.DomainPreparationAuthorization) (api.TargetDomainRuntimeReceipt, error) {
	return b.App.Store.QueueTargetDomainRuntime(ctx, key, in, grant, ip, resume, auth)
}

func targetDomainRuntimeParams(key api.ActivationKey, binding api.TargetDomainReleaseBinding) model.Config {
	return model.Config{"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request, "saasDomainRelease": binding}
}

func (b *SaaSTargetHandoff) VerifyTargetDomainRuntime(ctx context.Context, key api.ActivationKey, in api.TargetDomainRuntimeSpec,
	auth api.DomainPreparationAuthorization) (api.TargetDomainRuntimeReceipt, error) {
	app := b.App
	site, binding, row, err := app.Store.ValidateTargetDomainRuntime(ctx, key, auth)
	if err != nil {
		return row, err
	}
	policy := app.saasProvisionPolicy.Load()
	if policy == nil || !policy.DomainPrepare || app.Executor == nil || row.Proof == nil || row.State != "installed_disabled" ||
		row.TargetDomainRuntimeSpec != in {
		return row, api.ErrActivationConflict
	}
	p := targetDomainRuntimeParams(key, binding)
	p["saasNodeAddresses"] = policy.Addresses
	p["saasRuntimeTask"] = row.Task
	data, err := app.Executor.Execute(ctx, model.Operation{Name: api.TargetHandoffDomainRuntimeObserve, Resource: site, Params: p}, func(string) {})
	proof, valid := api.DomainRuntimeProofFromConfig(data, key, binding)
	if err != nil || !valid || *row.Proof != proof {
		return row, api.ErrActivationConflict
	}
	var live api.TargetDomainRuntimeAttestation
	raw, err := json.Marshal(data["live_attestation"])
	if err != nil || len(raw) > 4096 || json.Unmarshal(raw, &live) != nil || !live.Valid(time.Now()) ||
		live.Source != binding.Target.Claim() || live.Spec != row.TargetDomainRuntimeSpec || live.Proof != proof || live.Task != row.Task {
		return row, api.ErrActivationConflict
	}
	_, current, fresh, err := app.Store.ValidateTargetDomainRuntime(ctx, key, auth)
	if err != nil || current != binding || fresh.Task != row.Task || fresh.State != row.State ||
		fresh.Proof == nil || *fresh.Proof != proof || app.saasProvisionPolicy.Load() != policy || ctx.Err() != nil {
		return row, errors.Join(err, api.ErrActivationConflict)
	}
	row.Verified, row.Live = true, &live
	return row, nil
}

func (a *App) runSaaSTargetDomainRuntime(ctx context.Context, task model.Task, op model.Operation, emit func(string)) {
	p := op.Params
	key := api.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	grant := api.ProvisionGrant{Fingerprint: p.String("saasCertificate"), Expires: int64(p.Int("saasCertificateExpiry"))}
	interrupt := func(msg string) {
		_ = a.Store.Finish(task.ID, "interrupted", msg)
		emit(msg)
	}
	var queued api.TargetDomainReleaseBinding
	raw, err := json.Marshal(p["saasDomainRelease"])
	if err != nil || len(raw) > 8<<10 || json.Unmarshal(raw, &queued) != nil {
		interrupt("运行安装的原发布包或任务待核对")
		return
	}
	if _, ok := queued.DisabledActivation(key, op.Resource.ID); !ok {
		interrupt("运行安装的原发布包或任务待核对")
		return
	}
	policy := a.saasProvisionPolicy.Load()
	authorized := func(in api.TargetHandoffDomainInput, spec api.ProvisionSpec) bool {
		return ctx.Err() == nil && policy != nil && policy.DomainPrepare && a.saasProvisionPolicy.Load() == policy &&
			(spec.MySQL == "" || policy.MySQLRestore) && (spec.MessageStorage != "mysql" || policy.MySQLMessages) &&
			api.AuthorizeTargetDomainRuntime(policy.Allowlist, key, in, spec, grant)
	}
	var original api.TargetHandoffDomainInput
	var provision api.ProvisionSpec
	site, binding, row, err := a.Store.ValidateTargetDomainRuntime(ctx, key, func(in api.TargetHandoffDomainInput, spec api.ProvisionSpec) bool {
		original, provision = in, spec
		return authorized(in, spec)
	})
	if err != nil || binding != queued || row.Task != task.ID || row.State != "running" || site.ID != op.Resource.ID ||
		a.Executor == nil || !authorized(original, provision) {
		interrupt("目标站、安装授权或原发布包已变化，需核对原任务")
		return
	}
	op.Resource, op.Params = site, targetDomainRuntimeParams(key, binding)
	op.Params["saasNodeAddresses"] = policy.Addresses
	work, cancel := context.WithTimeout(ctx, 2*time.Minute)
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(200 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-work.Done():
				return
			case <-tick.C:
				if !authorized(original, provision) {
					cancel()
					return
				}
			}
		}
	}()
	data, err := a.Executor.Execute(work, op, emit)
	stopped := work.Err() != nil
	cancel()
	<-done
	proof, valid := api.DomainRuntimeProofFromConfig(data, key, binding)
	if stopped || err != nil || !valid || a.Store.CompleteTargetDomainRuntime(ctx, key, binding, task.ID, proof, authorized) != nil {
		interrupt("停用安装尚未登记；请核对并继续原任务")
		return
	}
	emit("已核验发布版本和恢复数据，目标域名组保持停用")
}
