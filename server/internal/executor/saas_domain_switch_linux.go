//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"opsview/internal/dao"
	"opsview/internal/logic"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
)

// The certificate, candidate, ingress bytes and policy bytes are fixed by
// the original request. A continuation cannot replace any of these inputs.
type saasDomainSwitchPlan struct {
	Proof         saasDomainCandidateProof
	Before        saasManagedActive
	After         saasManagedActive
	PolicyFrom    string
	PolicyTo      string
	AliasBaseline string `json:",omitempty"`
}

func (e *Engine) saasSwitchDomain(ctx context.Context, op model.Operation, log func(string)) (model.Config, error) {
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	ref, p := op.Resource, op.Params
	key := saasintegration.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	spec := saasintegration.DomainChangeSpec{Version: ref.Revision, Active: p.String("saasExpected"), Manifest: p.String("saasManifest"), Domain: p.String("newDomain")}
	candidate, manifest, fingerprint := p.String("saasCandidate"), p.String("newManifest"), p.String("stagedCertificate")
	oldDomain, instance := ref.Config.String("domains"), ref.Config.String("instanceId")
	approved, err := saasOperationAddresses(p)
	if err != nil || !key.Valid() || !spec.Valid() || spec.Active == key.Request || !saasID.MatchString(ref.ID) || !saasID.MatchString(instance) ||
		ref.Kind != "site" || ref.Status != "ready" || ref.Config.String("saasManagedRevision") != spec.Active || oldDomain == spec.Domain ||
		!saasID.MatchString(candidate) || !saasDigest.MatchString(manifest) || manifest == spec.Manifest || !saasDigest.MatchString(fingerprint) {
		return nil, errSaaSConflict
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	open := func(rel string) (*os.Root, error) {
		dir, err := safePath(e.Root, rel)
		if err != nil {
			return nil, err
		}
		return os.OpenRoot(dir)
	}
	work, err := open(filepath.Join("saas-domain-changes", ref.ID, key.Request))
	if err != nil {
		return nil, err
	}
	defer work.Close()
	managed, err := open(filepath.Join("saas-managed", ref.ID))
	if err != nil {
		return nil, err
	}
	defer managed.Close()
	ingress, err := open(filepath.Join("instances", instance, "conf", "sites"))
	if err != nil {
		return nil, err
	}
	defer ingress.Close()
	inst, err := e.load(instance)
	if err != nil || inst.Kind != "instance" || inst.Config.String("software") != "nginx" || inst.Config.String("mode") != "native" ||
		inst.Config.Int("port") != 80 || inst.Config.Bool("installationIncomplete") || !e.saasNginxAuthRequest(ctx, inst) {
		return nil, errSaaSConflict
	}
	if _, err := ingress.Lstat("saas-domain-challenge-" + ref.ID + ".conf"); !errors.Is(err, os.ErrNotExist) {
		return nil, errSaaSConflict
	}
	owner := saasCandidateOwner{Node: key.Node, Principal: key.Principal, Site: key.Site, Resource: ref.ID}
	var recordedOwner saasCandidateOwner
	var proof saasDomainCandidateProof
	var order saasDomainCertificateOrder
	var challenge saasDomainChallengeState
	registeredLeaf := ref.Config.String("saasTLSFingerprint")
	issued, err := saasReadCertificateProof(work, spec.Domain)
	if err != nil || issued.Fingerprint != fingerprint || saasLoad(work, "candidate.json", &proof) != nil ||
		saasLoad(work, "order.json", &order) != nil || saasLoad(work, saasDomainChallengeMarker, &challenge) != nil ||
		saasLoad(managed, "owner.json", &recordedOwner) != nil || recordedOwner != owner ||
		order.Key != key || order.Spec != spec || order.Resource != ref.ID || order.Instance != instance || order.OldDomain != oldDomain ||
		order.BaseHash != ref.Config.String("configHash") || (registeredLeaf != "" && order.OldCertificate != registeredLeaf) ||
		challenge.Phase != "cleared" || challenge.Digest != order.ChallengeDigest ||
		proof != (saasDomainCandidateProof{Order: order, Issued: issued, Candidate: candidate, NewManifest: manifest}) {
		return nil, errSaaSConflict
	}
	newAddresses, err := saasintegration.VerifyIngressDNS(ctx, net.DefaultResolver, spec.Domain, approved)
	if err != nil {
		return nil, err
	}
	oldAddresses, err := saasintegration.VerifyIngressDNS(ctx, net.DefaultResolver, oldDomain, approved)
	if err != nil {
		return nil, err
	}
	for _, existing := range e.states() {
		if existing.Kind == "site" && existing.ID != ref.ID {
			if taken, valid := logic.SaaSAuthorityTaken(existing.Config, 80, spec.Domain); taken || !valid {
				return nil, errSaaSConflict
			}
		}
	}
	baseLayout, err := saasLoadLayout(managed, spec.Manifest)
	if err != nil || baseLayout.Runtime == nil {
		return nil, errSaaSConflict
	}
	var active saasManagedActive
	if err := saasLoad(managed, "active.json", &active); err != nil {
		return nil, err
	}
	next := ref
	next.Config = maps.Clone(ref.Config)
	next.Config["domains"] = spec.Domain
	next.Config["saasManagedRevision"] = key.Request
	next.Config["saasDomainCertificateRequest"] = key.Request
	certDir, err := e.saasInstallDomainCertificate(next, work, issued)
	if err != nil {
		return nil, err
	}
	certRoot, err := os.OpenRoot(certDir)
	if err != nil {
		return nil, err
	}
	defer certRoot.Close()

	var plan saasDomainSwitchPlan
	planErr := saasLoad(work, "switch-plan.json", &plan)
	if planErr != nil && !errors.Is(planErr, os.ErrNotExist) {
		return nil, planErr
	}
	// A nonempty registry may have been normalized to the new primary after
	// the switch receipt. Its bindings still match the panel's original plan.
	if _, err := managed.Lstat(saasSecondaryPending); !errors.Is(err, os.ErrNotExist) {
		return nil, errSaaSConflict
	}
	aliasRegistry, err := saasReadSecondaryRegistry(managed, owner, oldDomain)
	if err != nil && planErr == nil {
		aliasRegistry, err = saasReadSecondaryRegistry(managed, owner, spec.Domain)
	}
	if err != nil {
		return nil, err
	}
	var aliasBaseline string
	if raw := p["aliasPlan"]; raw != nil {
		wire, err := json.Marshal(raw)
		var db saasintegration.SiteAliasPlan
		if err != nil || len(wire) > 32<<10 || json.Unmarshal(wire, &db) != nil || !aliasRegistry.matches(db) {
			return nil, errSaaSConflict
		}
	}
	if len(aliasRegistry.Registry.Items) != 0 {
		if p["aliasPlan"] == nil {
			return nil, errSaaSConflict
		}
		aliasRegistry.Registry.Primary = oldDomain
		wire, err := json.Marshal(aliasRegistry)
		if err != nil {
			return nil, err
		}
		aliasBaseline = saasHash(wire)
	}
	oldAliases, newAliases := aliasRegistry, aliasRegistry
	newAliases.Registry.Primary = spec.Domain
	if !newAliases.Registry.valid() {
		return nil, errSaaSConflict
	}
	var oldSecondary, newSecondary saasSecondarySnapshot
	info, err := managed.Stat(".")
	if err != nil {
		return nil, err
	}
	gid := int(info.Sys().(*syscall.Stat_t).Gid)
	var layout saasLayout
	var conf, previous []byte
	version := saasActivated{Revision: key.Request, Manifest: manifest}
	if errors.Is(planErr, os.ErrNotExist) {
		if _, err := managed.Lstat("pending-ingress.json"); !errors.Is(err, os.ErrNotExist) || active.Owner != owner ||
			active.Version != (saasActivated{Revision: spec.Active, Manifest: spec.Manifest}) || active.ConfigHash != order.BaseHash || active.Certificate != order.OldCertificate {
			return nil, errSaaSConflict
		}
		if _, err := e.saasVerifyManagedLive(ctx, ref, active, approved); err != nil {
			return nil, err
		}
		oldSecondary, err = e.saasSecondaryForRelease(ctx, managed, oldAliases, active.Version, approved)
		if err != nil || saasCheckSecondaryGrant(managed, oldSecondary.Grant, gid) != nil {
			return nil, errors.Join(errSaaSConflict, err)
		}
		policy, err := saasManagedPolicy(managed.Name(), ref, key.Site, oldDomain)
		if err != nil || policy.Version != uint64(dao.SitePolicyVersion(ref)) || policy.Version >= uint64(1<<31-1) {
			return nil, errSaaSConflict
		}
		beforePolicy, err := json.Marshal(policy)
		if err != nil {
			return nil, err
		}
		source, candidateLayout, err := e.saasLoadManagedCandidate(ctx, ref, owner, candidate, manifest)
		if err != nil {
			return nil, err
		}
		defer source.Close()
		layout = candidateLayout
		accountRef := ref
		accountRef.Config = model.Config{"user": "isolated", "documentRoot": ref.Config.String("documentRoot")}
		if !saasSafeAbs(accountRef.Config.String("documentRoot")) {
			return nil, errSaaSConflict
		}
		account, err := e.ensureSiteAccount(ctx, accountRef, log)
		if err != nil {
			return nil, err
		}
		service, err := saasServiceFor(e.Root, ref.ID, manifest, account, ref.Config.Bool("saasMySQLMessages"))
		if err != nil {
			return nil, err
		}
		def, err := service.installWithAuthority(ctx, source, layout, key.Site, "https", policy,
			&saasruntime.LocalAuthorityTransition{Previous: oldDomain, Current: spec.Domain})
		if err != nil {
			return nil, err
		}
		if err := service.start(ctx, def, spec.Domain); err != nil {
			return nil, err
		}
		conf, err = layout.managedHTTPSConfig(filepath.Join(managed.Name(), "versions", manifest), spec.Domain, 80, 443, key.Request, service.socket(), def,
			certDir, ref.Config.Bool("redirectHTTPS"), slices.ContainsFunc(approved, netip.Addr.Is6))
		if err != nil {
			return nil, err
		}
		primaryHash := saasHash(conf)
		newSecondary, err = e.saasSecondaryForRelease(ctx, managed, newAliases, version, approved)
		if err != nil {
			return nil, err
		}
		conf, err = saasCombineIngress(conf, newSecondary.Conf)
		if err != nil {
			return nil, err
		}
		previous, err = saasRead(ingress, ref.ID+".conf", 16<<20)
		oldPrimary, oldExtra, splitErr := saasSplitIngress(previous)
		if err != nil || splitErr != nil || saasHash(oldPrimary) != active.ConfigHash || !bytes.Equal(oldExtra, oldSecondary.Conf) {
			return nil, errors.Join(errSaaSConflict, err, splitErr)
		}
		policy.Version++
		policy.Policy.Authorities = []string{spec.Domain}
		afterPolicy, err := json.Marshal(policy)
		if err != nil {
			return nil, err
		}
		releaseSpec := saasintegration.ActivationSpec{ResourceVersion: spec.Version, Expected: spec.Active, Candidate: candidate, Manifest: manifest}
		plan = saasDomainSwitchPlan{Proof: proof, Before: active,
			After:      saasManagedActive{Owner: owner, Spec: releaseSpec, Version: version, ConfigHash: primaryHash, Certificate: fingerprint, Domain: spec.Domain, DomainEpoch: key.Request},
			PolicyFrom: saasHash(beforePolicy), PolicyTo: saasHash(afterPolicy), AliasBaseline: aliasBaseline}
		for name, data := range map[string][]byte{"ingress.before": previous, "ingress.after": conf, "policy.after": afterPolicy} {
			if err := saasStoreIngressProof(work, name, data); err != nil {
				return nil, err
			}
		}
		if err := saasJSON(work, "switch-plan.json", plan); err != nil {
			return nil, err
		}
	} else if planErr != nil || plan.Proof != proof || plan.Before.Owner != owner || plan.After.Owner != owner ||
		plan.Before.Version != (saasActivated{Revision: spec.Active, Manifest: spec.Manifest}) || plan.Before.ConfigHash != order.BaseHash ||
		plan.After.Version != version || plan.After.Certificate != fingerprint || plan.After.Domain != spec.Domain || plan.After.DomainEpoch != key.Request || plan.AliasBaseline != aliasBaseline || (active != plan.Before && active != plan.After) {
		return nil, errSaaSConflict
	}
	oldSecondary, err = e.saasSecondaryForRelease(ctx, managed, oldAliases, plan.Before.Version, approved)
	if err != nil {
		return nil, err
	}
	newSecondary, err = e.saasSecondaryForRelease(ctx, managed, newAliases, plan.After.Version, approved)
	if err != nil {
		return nil, err
	}
	readProof := func(name, hash string, aliases saasSecondarySnapshot) ([]byte, error) {
		raw, err := saasRead(work, name, 16<<20)
		primary, extra, splitErr := saasSplitIngress(raw)
		if err != nil || splitErr != nil || saasHash(primary) != hash || !bytes.Equal(extra, aliases.Conf) {
			return nil, errors.Join(errSaaSConflict, err, splitErr)
		}
		return raw, nil
	}
	previous, err = readProof("ingress.before", plan.Before.ConfigHash, oldSecondary)
	if err != nil {
		return nil, err
	}
	conf, err = readProof("ingress.after", plan.After.ConfigHash, newSecondary)
	if err != nil {
		return nil, err
	}

	layout, err = saasLoadLayout(managed, manifest)
	if err != nil || layout.Runtime == nil || saasCheckVersion(ctx, managed, manifest, layout) != nil {
		return nil, errSaaSConflict
	}
	policyBytes, err := saasRead(work, "policy.after", 64<<10)
	var policy saasruntime.LocalPolicy
	if err != nil || saasHash(policyBytes) != plan.PolicyTo || json.Unmarshal(policyBytes, &policy) != nil ||
		policy.Version != uint64(dao.SitePolicyVersion(ref))+1 || policy.Policy.Site != key.Site || !slices.Equal(policy.Policy.Authorities, []string{spec.Domain}) {
		return nil, errSaaSConflict
	}
	if err := saasMkdir(managed, "requests", 0700); err != nil {
		return nil, err
	}
	requestName := "requests/" + key.Request + ".json"
	var saved saasManagedActive
	if err := saasLoad(managed, requestName, &saved); errors.Is(err, os.ErrNotExist) {
		if err := saasJSON(managed, requestName, plan.After); err != nil {
			return nil, err
		}
	} else if err != nil || saved != plan.After {
		return nil, errSaaSConflict
	}
	oldProbe := func(ctx context.Context) error {
		diag, err := e.saasManagedDiagnostic(ctx, ref.ID, oldDomain, plan.Before, baseLayout)
		if err != nil || diag.Policy != "enabled" || diag.PolicyDigest != plan.PolicyFrom || diag.PolicyVersion+1 != policy.Version {
			return errSaaSConflict
		}
		if err := saasCheckSecondaryGrant(managed, oldSecondary.Grant, gid); err != nil {
			return err
		}
		if err := saasProbeManagedHTTPS(ctx, key.Site, oldDomain, 443, oldAddresses, order.OldCertificate, nil, plan.Before.Version, baseLayout); err != nil {
			return err
		}
		return e.saasProbeSecondarySet(ctx, managed, oldAliases, plan.Before.Version, approved)
	}
	newProbe := func(ctx context.Context, beforeAllowed bool) error {
		diag, err := e.saasManagedDiagnostic(ctx, ref.ID, spec.Domain, plan.After, layout)
		if err != nil || diag.Policy != "enabled" || (diag.PolicyDigest != plan.PolicyTo || diag.PolicyVersion != policy.Version) &&
			(!beforeAllowed || diag.PolicyDigest != plan.PolicyFrom || diag.PolicyVersion+1 != policy.Version) {
			return errSaaSConflict
		}
		if err := saasProbeManagedHTTPS(ctx, key.Site, spec.Domain, 443, newAddresses, fingerprint, nil, version, layout); err != nil {
			return err
		}
		if err := saasCheckSecondaryGrant(managed, newSecondary.Grant, gid); err != nil &&
			(!beforeAllowed || saasCheckSecondaryGrant(managed, oldSecondary.Grant, gid) != nil) {
			return err
		}
		if err := e.saasProbeSecondarySet(ctx, managed, newAliases, version, approved); err != nil {
			return err
		}
		return saasProbeChallengeRoot(ctx, certRoot, "acme/.well-known/acme-challenge", spec.Domain, newAddresses)
	}
	change := saasManagedChange{Resource: ref.ID, Instance: instance, Request: key.Request, Old: plan.Before.Version, New: version,
		Before: saasHash(previous), After: saasHash(conf)}
	state, err := e.saasSwitchManagedIngress(ctx, managed, ingress, inst, change, previous, conf, func(ctx context.Context, target saasActivated) error {
		if target == version {
			return newProbe(ctx, true)
		}
		return oldProbe(ctx)
	}, log)
	if err != nil || state != "active" {
		return model.Config{"state": state}, err
	}
	if err := ctx.Err(); err != nil {
		return model.Config{"state": "reconcile"}, err
	}
	if !bytes.Equal(oldSecondary.Grant, newSecondary.Grant) {
		if err := saasCheckSecondaryGrant(managed, newSecondary.Grant, gid); err != nil {
			if err := saasCheckSecondaryGrant(managed, oldSecondary.Grant, gid); err != nil {
				return nil, err
			}
			if err := saasReplaceManagedFile(managed, saasruntime.LocalAliasFile, newSecondary.Grant, gid, saasHash(oldSecondary.Grant)); err != nil {
				return nil, err
			}
		}
		if err := saasJSON(managed, saasSecondaryRegistryFile, newAliases); err != nil {
			return nil, err
		}
	}
	policyNow, err := saasRead(managed, "policy.json", 64<<10)
	if err != nil || !saasManagedFile(managed, "policy.json", gid) {
		return nil, errSaaSConflict
	}
	switch saasHash(policyNow) {
	case plan.PolicyFrom:
		if err := saasReplaceManagedFile(managed, "policy.json", policyBytes, gid, plan.PolicyFrom); err != nil {
			return nil, err
		}
	case plan.PolicyTo:
	default:
		return nil, errSaaSConflict
	}
	verify, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if err := newProbe(verify, false); err != nil {
		return nil, err
	}
	if err := saasJSON(managed, "active.json", plan.After); err != nil {
		return nil, err
	}
	next.Config["saasPolicyVersion"] = int(policy.Version)
	next.Config["saasPolicyDigest"] = plan.PolicyTo
	next.Config["saasTLSFingerprint"] = fingerprint
	next.Config["saasCertificateRequest"] = key.Request
	next.Config["certificateProvider"] = "acme"
	next.Config["certificateNotBefore"], next.Config["certificateExpires"] = issued.NotBefore, issued.NotAfter
	result, err := e.saasSaveManagedActive(next, plan.After)
	if err != nil {
		return nil, err
	}
	result["new_domain"], result["certificate_sha256"], result["certificate_not_before"], result["certificate_not_after"] = spec.Domain, fingerprint, issued.NotBefore, issued.NotAfter
	result["policy_version"], result["policy_sha256"] = int(policy.Version), plan.PolicyTo
	return result, ctx.Err()
}

func (e *Engine) saasInstallDomainCertificate(ref model.Resource, work *os.Root, proof saasCertificateIssued) (string, error) {
	if ref.Config.String("saasDomainCertificateRequest") == "" {
		return "", errSaaSConflict
	}
	dir, err := saasManagedCertificateDirectory(e.Root, ref)
	if err != nil {
		return "", err
	}
	return e.saasInstallIsolatedCertificate(dir, ref.Config.String("domains"), work, proof)
}

func (e *Engine) saasInstallIsolatedCertificate(dir, domain string, work *os.Root, proof saasCertificateIssued) (string, error) {
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return "", err
	}
	defer root.Close()
	rel, err := filepath.Rel(e.Root, dir)
	if err != nil || !filepath.IsLocal(rel) || !saasSafeAbs(dir) {
		return "", errSaaSConflict
	}
	for _, d := range []struct {
		path string
		mode os.FileMode
	}{
		{filepath.Dir(rel), 0755}, {rel, 0755}, {rel + "/cert", 0700},
		{rel + "/acme", 0755}, {rel + "/acme/.well-known", 0755}, {rel + "/acme/.well-known/acme-challenge", 0755},
	} {
		if err := saasManagedMkdir(root, d.path, 0, 0, d.mode); err != nil {
			return "", err
		}
	}
	bundle, err := saasReadCertificateBundle(work, "cert")
	if err != nil {
		return "", err
	}
	for _, input := range []struct {
		path, hash string
		limit      int64
		mode       os.FileMode
	}{
		{"cert/fullchain.pem", bundle.Chain, 256 << 10, 0644}, {"cert/key.pem", bundle.Key, 32 << 10, 0600},
	} {
		data, err := saasRead(work, input.path, input.limit)
		if err != nil || saasHash(data) != input.hash {
			return "", errSaaSConflict
		}
		name := filepath.Join(rel, input.path)
		if old, err := saasRead(root, name, input.limit); errors.Is(err, os.ErrNotExist) {
			if err := saasAtomic(root, name, input.mode, data); err != nil {
				return "", err
			}
		} else if err != nil || saasHash(old) != input.hash {
			return "", errSaaSConflict
		}
	}
	installed, err := root.OpenRoot(rel)
	if err != nil {
		return "", err
	}
	defer installed.Close()
	actual, err := saasReadCertificateBundle(installed, "cert")
	verified, verifyErr := saasReadCertificateProof(installed, domain)
	if err != nil || verifyErr != nil || actual != bundle || verified != proof {
		return "", errSaaSConflict
	}
	return dir, nil
}
