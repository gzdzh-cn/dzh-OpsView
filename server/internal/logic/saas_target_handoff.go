package logic

import (
	"context"
	"errors"
	"io"
	"time"

	api "opsview/internal/saasintegration"
)

type SaaSTargetHandoffTransport interface {
	StageSaaSTargetHandoff(context.Context, api.SaaSTargetHandoffBinding, io.Reader) (api.SaaSTargetHandoffStage, error)
	ObserveSaaSTargetHandoff(context.Context, api.SaaSTargetHandoffBinding) (api.SaaSTargetHandoffStage, error)
}

type SaaSTargetHandoff struct{ App *App }

func (b *SaaSTargetHandoff) PrepareTargetHandoff(ctx context.Context, key api.ActivationKey, resource string, spec api.TargetHandoffSpec, ip string, authorize api.TargetHandoffAuthorization) (api.TargetHandoffReceipt, error) {
	var none api.TargetHandoffReceipt
	_, ok := b.App.Executor.(SaaSTargetHandoffTransport)
	if !ok || authorize == nil || !authorize("") {
		return none, api.ErrActivationDenied
	}
	if !spec.Valid(key) {
		return none, api.ErrActivationConflict
	}
	var binding api.SaaSTargetHandoffBinding
	var err error
	if spec.MySQL != (api.MySQLHandoffAttestation{}) {
		if !authorize(spec.MySQL.Database.TargetServer) {
			return none, api.ErrActivationDenied
		}
		binding, err = b.App.Store.TargetMySQLHandoffBinding(ctx, key, resource, spec.ResourceVersion, spec.MySQL)
	} else {
		binding, err = b.App.Store.TargetHandoffBinding(ctx, key, resource, spec.ResourceVersion, spec.Attestation)
	}
	if err != nil {
		return none, err
	}
	return b.reserveTargetHandoffBinding(ctx, key, binding, ip, authorize)
}

func (b *SaaSTargetHandoff) ResolveDomainHandoffPayload(ctx context.Context, key api.ActivationKey, auth api.DomainPreparationAuthorization) (api.SaaSTargetHandoffBinding, api.TargetHandoffDomainAdmission, error) {
	bound, err := b.App.Store.TargetDomainPayload(ctx, key, auth)
	return bound.Binding, bound.Input.TargetHandoffDomainAdmission, err
}

func (b *SaaSTargetHandoff) ResolveDomainHandoffRelease(ctx context.Context, key api.ActivationKey, auth api.DomainPreparationAuthorization, live bool) (api.TargetDomainReleaseBinding, error) {
	var none api.TargetDomainReleaseBinding
	target, _, err := b.ResolveDomainHandoffPayload(ctx, key, auth)
	if err != nil {
		return none, err
	}
	receipt, stored, err := b.App.Store.TargetHandoff(ctx, key, target.Resource)
	if err != nil {
		return none, err
	}
	if stored != target || receipt.State != "staged" {
		return none, api.ErrActivationConflict
	}
	if live {
		transport, ok := b.App.Executor.(SaaSTargetHandoffTransport)
		if !ok {
			return none, api.ErrActivationDenied
		}
		proof, err := transport.ObserveSaaSTargetHandoff(ctx, stored)
		if err != nil || proof != stored.Stage() {
			return none, errors.Join(err, api.ErrActivationConflict)
		}
	}
	return api.TargetDomainReleaseBinding{Target: target, Receipt: receipt.Receipt}, nil
}

func (b *SaaSTargetHandoff) ReserveDomainHandoffPayload(ctx context.Context, key api.ActivationKey, binding api.SaaSTargetHandoffBinding,
	ip string, authorize api.TargetHandoffAuthorization) (api.TargetHandoffReceipt, error) {
	if !binding.IsDomainGroup() {
		return api.TargetHandoffReceipt{}, api.ErrActivationConflict
	}
	return b.reserveTargetHandoffBinding(ctx, key, binding, ip, authorize)
}

func (b *SaaSTargetHandoff) reserveTargetHandoffBinding(ctx context.Context, key api.ActivationKey, binding api.SaaSTargetHandoffBinding,
	ip string, authorize api.TargetHandoffAuthorization) (api.TargetHandoffReceipt, error) {
	var none api.TargetHandoffReceipt
	transport, ok := b.App.Executor.(SaaSTargetHandoffTransport)
	if !ok || authorize == nil || !authorize(binding.MySQL.Database.TargetServer) || !binding.For(key, binding.Resource) {
		return none, api.ErrActivationDenied
	}

	// Even a missing payload is meaningful only after the executor checks
	// source key, preparation ownership and the actual stopped ingress.
	proof, err := transport.ObserveSaaSTargetHandoff(ctx, binding)
	if err != nil && !errors.Is(err, api.ErrActivationMissing) {
		return none, err
	}
	if err == nil && proof != binding.Stage() {
		return none, api.ErrActivationConflict
	}
	old, existing, readErr := b.App.Store.TargetHandoff(ctx, key, binding.Resource)
	if err == nil && (readErr != nil || old.Receipt == "" || existing != binding) {
		// Orphaned executor state is not proof of a prior panel admission.
		return none, api.ErrActivationConflict
	}
	receipt, reserveErr := b.App.Store.ReserveTargetHandoff(ctx, key, binding, ip, func() bool { return authorize(binding.MySQL.Database.TargetServer) })
	if reserveErr == nil && receipt.State == "staged" && err != nil {
		receipt.State = "reconcile"
	}
	return receipt, reserveErr
}

func (b *SaaSTargetHandoff) ObserveTargetHandoff(ctx context.Context, key api.ActivationKey, resource string, authorize api.TargetHandoffAuthorization) (api.TargetHandoffReceipt, error) {
	var none api.TargetHandoffReceipt
	transport, ok := b.App.Executor.(SaaSTargetHandoffTransport)
	if !ok || authorize == nil || !authorize("") {
		return none, api.ErrActivationDenied
	}
	receipt, binding, err := b.App.Store.TargetHandoff(ctx, key, resource)
	if err != nil {
		return none, err
	}
	if !authorize(binding.MySQL.Database.TargetServer) {
		return none, api.ErrActivationDenied
	}
	if receipt.State == "activated" {
		// Historical consumption only. Activation status independently
		// proves the live ingress and the original installed state.
		if !authorize(binding.MySQL.Database.TargetServer) {
			return none, api.ErrActivationDenied
		}
		return receipt, nil
	}
	proof, err := transport.ObserveSaaSTargetHandoff(ctx, binding)
	if !authorize(binding.MySQL.Database.TargetServer) {
		return none, api.ErrActivationDenied
	}
	if receipt.State == "reserved" && errors.Is(err, api.ErrActivationMissing) ||
		receipt.State == "staged" && err == nil && proof == binding.Stage() {
		return receipt, nil
	}
	receipt.State = "reconcile"
	return receipt, nil
}

// UploadTargetHandoff reads only the already reserved request. A revoked
// grant cancels the private receiving stream; the original hold persists.
func (b *SaaSTargetHandoff) UploadTargetHandoff(ctx context.Context, key api.ActivationKey, resource, ip string, size int64, in io.Reader, authorize api.TargetHandoffAuthorization) (api.TargetHandoffReceipt, error) {
	var none api.TargetHandoffReceipt
	transport, ok := b.App.Executor.(SaaSTargetHandoffTransport)
	if !ok || authorize == nil || !authorize("") {
		return none, api.ErrActivationDenied
	}
	receipt, binding, err := b.App.Store.TargetHandoff(ctx, key, resource)
	if err != nil {
		return none, err
	}
	if !authorize(binding.MySQL.Database.TargetServer) {
		return none, api.ErrActivationDenied
	}
	if receipt.State == "activated" || size != receipt.Bytes || in == nil {
		return none, api.ErrActivationConflict
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		t := time.NewTicker(250 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if !authorize(binding.MySQL.Database.TargetServer) {
					cancel()
					return
				}
			}
		}
	}()
	proof, err := transport.StageSaaSTargetHandoff(ctx, binding, in)
	if !authorize(binding.MySQL.Database.TargetServer) {
		return none, api.ErrActivationDenied
	}
	if err != nil {
		return none, err
	}
	return b.App.Store.RecordTargetHandoff(ctx, key, binding, proof, ip, func() bool { return authorize(binding.MySQL.Database.TargetServer) })
}

func (b *SaaSTargetHandoff) ReconcileTargetHandoff(ctx context.Context, key api.ActivationKey, resource, ip string, authorize api.TargetHandoffAuthorization) (api.TargetHandoffReceipt, error) {
	var none api.TargetHandoffReceipt
	transport, ok := b.App.Executor.(SaaSTargetHandoffTransport)
	if !ok || authorize == nil || !authorize("") {
		return none, api.ErrActivationDenied
	}
	receipt, binding, err := b.App.Store.TargetHandoff(ctx, key, resource)
	if err != nil {
		return none, err
	}
	if !authorize(binding.MySQL.Database.TargetServer) {
		return none, api.ErrActivationDenied
	}
	if receipt.State == "activated" {
		return none, api.ErrActivationConflict
	}
	proof, err := transport.ObserveSaaSTargetHandoff(ctx, binding)
	if err != nil {
		return none, err
	}
	return b.App.Store.RecordTargetHandoff(ctx, key, binding, proof, ip, func() bool { return authorize(binding.MySQL.Database.TargetServer) })
}
