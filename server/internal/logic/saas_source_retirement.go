package logic

import (
	"context"
	"slices"
	"time"

	api "opsview/internal/saasintegration"
)

func (b *SaaSSiteLifecycle) SourceRetirement(ctx context.Context, key api.ActivationKey, resource string, input *api.SourceRetirementSpec, authorize api.LifecycleAuthorization) (api.SourceRetirementReceipt, error) {
	return b.sourceRetirement(ctx, key, resource, input, nil, false, authorize)
}

func (b *SaaSSiteLifecycle) SourceDomainRetirement(ctx context.Context, key api.ActivationKey, resource string,
	live *api.TargetDomainRuntimeAttestation, authorize api.LifecycleAuthorization) (api.SourceRetirementReceipt, error) {
	var input *api.SourceRetirementSpec
	if live != nil {
		s := api.DomainSourceRetirementSpec(live.TargetDomainRuntimeEvidence)
		input = &s
	}
	return b.sourceRetirement(ctx, key, resource, input, live, true, authorize)
}

func (b *SaaSSiteLifecycle) sourceRetirement(ctx context.Context, key api.ActivationKey, resource string, input *api.SourceRetirementSpec,
	live *api.TargetDomainRuntimeAttestation, group bool, authorize api.LifecycleAuthorization) (api.SourceRetirementReceipt, error) {
	const scope = api.SiteSourceHandoffScope
	var empty api.SourceRetirementReceipt
	policy := b.App.lifecyclePolicy(scope)
	var baseline api.SiteLifecycleSpec
	authorized := func() bool {
		return ctx.Err() == nil && policy != nil && (!group || policy.SourceDomains) && b.App.lifecyclePolicy(scope) == policy && lifecycleAuthorized(policy, baseline, authorize)
	}
	if b.App.Executor == nil || !authorized() {
		return empty, api.ErrActivationDenied
	}
	sealed, op, ingress, err := b.App.Store.ReadSiteLifecycle(ctx, key, resource, scope)
	if err != nil {
		return empty, err
	}
	baseline = sealed.SiteLifecycleSpec
	if !authorized() {
		return empty, api.ErrActivationDenied
	}
	if !api.EqualSourceHandoffSeal(sealed, sealed) || group != (sealed.HandoffDomains != "") {
		return empty, api.ErrActivationConflict
	}
	aliases, err := b.App.Store.SaaSSiteAliasRegistry(ctx, key, resource)
	if err != nil {
		return empty, err
	}
	aliasDigest, ok := aliases.PortableDomainDigest(op.Resource.Config.String("domains"))
	if !ok || aliasDigest != sealed.HandoffDomains {
		return empty, api.ErrActivationConflict
	}
	op.Name = "site.saas-source-retire-observe"
	op.Params["saasNodeAddresses"] = policy.Addresses
	op.Params["aliasPlan"] = aliases
	if input != nil {
		if !input.Valid(key) || !input.Matches(sealed) {
			return empty, api.ErrActivationConflict
		}
		op.Name = "site.saas-source-handoff-retire"
		op.Params["saasRetirePayload"] = input.Payload
		op.Params["saasRetireTargetTask"] = input.TargetTask
		op.Params["saasRetireTargetHold"] = input.TargetHold
		op.Params["saasRetireTargetVersion"] = input.TargetVersion
		op.Params["saasRetireMySQLContent"] = input.MySQLContent
		op.Params["saasRetireTargetPolicy"] = input.TargetPolicy
		if group {
			if live == nil || !live.Valid(time.Now()) || live.Source.Entrance != ingress {
				return empty, api.ErrActivationConflict
			}
			op.Params["saasRetireDomainAttestation"] = *live
		}
	}
	if !authorized() {
		return empty, api.ErrActivationDenied
	}
	run := ctx
	var stop func()
	if input != nil {
		worker, cancel := context.WithCancel(ctx)
		run = worker
		done := make(chan struct{})
		go func() {
			defer close(done)
			ticker := time.NewTicker(250 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-worker.Done():
					return
				case <-ticker.C:
					if !authorized() {
						cancel()
						return
					}
				}
			}
		}()
		stop = func() { cancel(); <-done }
		defer stop()
	}
	result, runErr := b.App.Executor.Execute(run, op, func(string) {})
	if !authorized() {
		return empty, api.ErrActivationDenied
	}
	if runErr != nil || run.Err() != nil {
		return empty, api.ErrActivationConflict
	}
	out, err := api.SourceRetirementResult(key, sealed, ingress, result)
	if err != nil {
		return empty, err
	}
	if input != nil && out.SourceRetirementSpec != *input {
		return empty, api.ErrActivationConflict
	}
	if (out.Live != nil) != (group && input == nil && out.State == "retired") {
		return empty, api.ErrActivationConflict
	}
	latest, _, latestIngress, err := b.App.Store.ReadSiteLifecycle(ctx, key, resource, scope)
	if err != nil || latestIngress != ingress || !out.Matches(latest) ||
		!api.EqualSourceHandoffSeal(sealed, latest) || !authorized() {
		return empty, api.ErrActivationConflict
	}
	currentAliases, err := b.App.Store.SaaSSiteAliasRegistry(ctx, key, resource)
	if err != nil || currentAliases.Generation != aliases.Generation || !slices.Equal(currentAliases.Bindings, aliases.Bindings) {
		return empty, api.ErrActivationConflict
	}
	return out, nil
}
