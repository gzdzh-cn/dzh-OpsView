package saasintegration

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
)

const TargetHandoffDomainReleaseScope = "site.handoff.target.domains_release"

var targetDomainReleasePath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/target-handoffs/([a-f0-9]{32})/domain-release(?:/(verify|blobs/([a-f0-9]{64})))?$")
var targetDomainCandidatePath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/target-handoffs/([a-f0-9]{32})/domain-candidate$")

type TargetDomainReleaseBinding struct {
	Target  SaaSTargetHandoffBinding
	Receipt string
}

func (b TargetDomainReleaseBinding) Namespace() string {
	raw, _ := json.Marshal(b)
	return hashBytes(raw)
}

type TargetDomainReleaseBackend interface {
	ResolveDomainHandoffRelease(context.Context, ActivationKey, DomainPreparationAuthorization, bool) (TargetDomainReleaseBinding, error)
}

func targetDomainReleaseAllowed(cfg Config, client access) bool {
	_, supported := cfg.SiteTargetHandoff.(TargetDomainReleaseBackend)
	return supported && cfg.inbox != nil && cfg.candidateSlots != nil && targetHandoffDomainPayloadAllowed(cfg, client) &&
		slices.Contains(client.Scopes, TargetHandoffDomainReleaseScope)
}

func resolveTargetDomainRelease(ctx context.Context, cfg Config, node string, r *http.Request, original access,
	site, request, scope string, live bool) (TargetDomainReleaseBinding, error) {
	var none TargetDomainReleaseBinding
	allowed := func(in TargetHandoffDomainInput, spec ProvisionSpec) bool {
		current, policy, err := machineAccessWithPolicy(cfg, node, r)
		return ctx.Err() == nil && err == nil && managedAdmissionEqual(original, current) &&
			targetDomainReleaseAllowed(cfg, current) && slices.Contains(current.Scopes, scope) &&
			domainPreparationAllowed(policy, current, site, in, spec) &&
			(spec.MySQL == "" || cfg.EnableSiteMySQLTargetHandoff && slices.Contains(current.Scopes, MySQLHandoffPrepareScope)) &&
			(spec.MessageStorage != "mysql" || cfg.EnableMySQLMessages)
	}
	backend, ok := cfg.SiteTargetHandoff.(TargetDomainReleaseBackend)
	if !ok || !targetDomainReleaseAllowed(cfg, original) || !slices.Contains(original.Scopes, scope) {
		return none, ErrActivationDenied
	}
	key := ActivationKey{Node: node, Principal: original.Principal, Site: site, Request: request}
	binding, err := backend.ResolveDomainHandoffRelease(ctx, key, allowed, live)
	if err != nil {
		return none, err
	}
	if !idPattern.MatchString(binding.Receipt) || !binding.Target.IsDomainGroup() || !binding.Target.For(key, binding.Target.Resource) {
		return none, ErrActivationConflict
	}
	return binding, nil
}
