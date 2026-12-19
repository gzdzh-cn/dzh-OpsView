//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"opsview/internal/dao"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
)

// saasActivateManagedRelease is the worker-side path, never a panel ingress
// wrapper. The approved addresses must come from node operator configuration,
// and the worker context must be cancelled if the request's grant is revoked.
func (e *Engine) saasActivateManagedRelease(ctx context.Context, ref model.Resource, key saasintegration.ActivationKey, spec saasintegration.ActivationSpec, restore SaaSTargetHandoffBinding, manifest string, approved []netip.Addr, log func(string), aliasPlans ...saasintegration.SiteAliasPlan) (model.Config, error) {
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	if !key.Valid() || !spec.Valid() || !saasID.MatchString(ref.ID) || ref.Revision != spec.ResourceVersion ||
		!saasDigest.MatchString(manifest) || spec.Manifest != "" && spec.Manifest != manifest {
		return nil, errSaaSConflict
	}
	owner := saasCandidateOwner{Node: key.Node, Principal: key.Principal, Site: key.Site, Resource: ref.ID}
	statePath := filepath.Join(e.Root, "saas-managed", ref.ID)
	var active saasManagedActive
	if f, err := safePath(e.Root, filepath.Join("saas-managed", ref.ID)); err != nil || f != statePath {
		return nil, errSaaSConflict
	}
	if workspace, err := os.OpenRoot(statePath); err == nil {
		var installedOwner saasCandidateOwner
		ownerErr := saasLoad(workspace, "owner.json", &installedOwner)
		loadErr := saasLoad(workspace, "active.json", &active)
		workspace.Close()
		if ownerErr != nil && !errors.Is(ownerErr, os.ErrNotExist) || ownerErr == nil && installedOwner != owner {
			return nil, errSaaSConflict
		}
		if loadErr != nil && !errors.Is(loadErr, os.ErrNotExist) {
			return nil, loadErr
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if active.Version.Revision != "" && (active.Owner != owner || !saasID.MatchString(active.Version.Revision) || !saasDigest.MatchString(active.Version.Manifest) || !saasDigest.MatchString(active.ConfigHash)) {
		return nil, errSaaSConflict
	}
	var targetControl *os.Root
	if spec.TargetHandoff != "" {
		if !restore.ForActivation(key, ref.ID, spec) || restore.Ingress != ref.Config.String("configHash") ||
			(active.Version.Revision != "" && active.Version.Revision != key.Request) {
			return nil, errSaaSConflict
		}
		if err := e.verifySaaSTargetSource(restore); err != nil {
			return nil, err
		}
		receiving, releaseReceive, err := e.lockSaaSTargetReceive(ctx, ref.ID, false)
		if err != nil {
			return nil, err
		}
		defer releaseReceive()
		control, releaseControl, err := e.lockSaaSHandoff(ctx, ref.ID, false)
		if err != nil {
			return nil, err
		}
		defer releaseControl()
		before, beforeErr := receiving.Stat(".")
		now, nowErr := control.Stat(".")
		if beforeErr != nil || nowErr != nil || !os.SameFile(before, now) {
			return nil, errSaaSConflict
		}
		targetControl = control
	}
	if active.Version.Revision == key.Request {
		if active.Spec != spec || active.Version.Manifest != manifest {
			return nil, errSaaSConflict
		}
		if targetControl != nil {
			workspace, err := os.OpenRoot(statePath)
			if err != nil {
				return nil, err
			}
			defer workspace.Close()
			if err := checkTargetInstalled(targetControl, workspace, restore, spec.Candidate, manifest); err != nil {
				return nil, err
			}
			if restore.IsMySQL() {
				if err := e.verifyInstalledMySQLTarget(ctx, targetControl, ref, restore, true); err != nil {
					return nil, err
				}
			}
		}
		result, err := e.saasReconcileManagedActive(ctx, ref, active, approved, log, aliasPlans...)
		return withMySQLTargetProof(result, restore, err), err
	}
	if active.Version.Revision != spec.Expected || active.Version.Revision == "" && (!ref.Config.Bool("disabled") || ref.Status != "stopped") ||
		active.Version.Revision != "" && active.ConfigHash != ref.Config.String("configHash") {
		return nil, errSaaSConflict
	}
	if active.Version.Revision == "" && targetControl == nil {
		// A received visitor database must never be bypassed by ordinary
		// first activation. Only the bound restore may consume it.
		if ref.Config.String("saasMySQLTargetRequest") != "" {
			return nil, errSaaSConflict
		}
		control, unlock, err := e.lockSaaSTargetReceive(ctx, ref.ID, true)
		if err != nil {
			return nil, err
		}
		defer unlock()
		for _, staged := range []string{saasTargetHandoffFinal, saasMySQLTargetState} {
			if _, err := control.Lstat(staged); !errors.Is(err, os.ErrNotExist) {
				return nil, errSaaSConflict
			}
		}
	}
	target, err := e.saasResolveManagedTarget(ctx, ref, approved, net.DefaultResolver, nil)
	if err != nil {
		return nil, fmt.Errorf("managed activation ingress: %w", err)
	}
	var candidate *os.Root
	var layout saasLayout
	if spec.Rollback == "" {
		candidate, layout, err = e.saasLoadManagedCandidate(ctx, ref, owner, spec.Candidate, manifest)
	} else {
		candidate, layout, err = saasManagedRollbackSource(statePath, spec.Rollback, manifest, ref.ID, target.Instance.ID)
		if epoch := ref.Config.String("saasDomainCertificateRequest"); err == nil && epoch != "" {
			var archived saasManagedActive
			if err := saasLoad(candidate, "requests/"+spec.Rollback+".json", &archived); err != nil || archived.Owner != owner ||
				archived.Domain != target.Domain || archived.DomainEpoch != epoch || archived.Version != (saasActivated{Revision: spec.Rollback, Manifest: manifest}) {
				candidate.Close()
				return nil, errSaaSConflict
			}
		}
	}
	if err != nil {
		return nil, fmt.Errorf("managed activation candidate: %w", err)
	}
	defer candidate.Close()
	accountResource := target.Site
	accountResource.Config = model.Config{"user": "isolated", "documentRoot": target.Site.Config.String("documentRoot")}
	if !saasSafeAbs(accountResource.Config.String("documentRoot")) {
		return nil, errSaaSConflict
	}
	account, err := e.ensureSiteAccount(ctx, accountResource, log)
	if err != nil {
		return nil, err
	}
	var mysqlPacket saasMySQLTargetStateReceipt
	if restore.IsMySQL() {
		if targetControl == nil {
			return nil, errSaaSConflict
		}
		mysqlPacket, err = e.installMySQLTargetForActivation(ctx, targetControl, target, restore, key, spec, log)
		if err != nil {
			return nil, fmt.Errorf("managed activation MySQL restore: %w", err)
		}
	}
	service, err := saasServiceFor(e.Root, ref.ID, manifest, account, ref.Config.Bool("saasMySQLMessages"))
	if err != nil {
		return nil, err
	}
	policyRef := ref
	if targetControl != nil {
		policyRef = disabledHandoffPolicy(ref)
	}
	policy, err := saasManagedPolicy(statePath, policyRef, owner.Site, target.Domain)
	if err != nil {
		return nil, err
	}
	definition, err := service.install(ctx, candidate, layout, owner.Site, "https", policy)
	if err != nil {
		return nil, fmt.Errorf("managed activation runtime installation: %w", err)
	}
	workspace, err := os.OpenRoot(statePath)
	if err != nil {
		return nil, err
	}
	defer workspace.Close()
	var originalOwner saasCandidateOwner
	if err := saasLoad(workspace, "owner.json", &originalOwner); errors.Is(err, os.ErrNotExist) {
		if err := saasJSON(workspace, "owner.json", owner); err != nil {
			return nil, err
		}
	} else if err != nil || originalOwner != owner {
		return nil, errSaaSConflict
	}
	if targetControl != nil {
		if target.Site.Config.String("saasPrepareOwner") != saasPreparedOwnerDigest(key.Node, key.Principal, key.Site, ref.ID) {
			return nil, errSaaSConflict
		}
		if restore.IsMySQL() {
			err = e.installSaaSTargetCompanion(ctx, targetControl, workspace, service, restore, spec.Candidate, saasMySQLTargetState,
				mysqlPacket.RebuiltSHA, mysqlPacket.RebuiltBytes)
		} else {
			err = e.installSaaSTargetHandoff(ctx, targetControl, workspace, service, restore, spec.Candidate)
		}
		if err != nil {
			return nil, fmt.Errorf("managed activation companion restore: %w", err)
		}
	}
	platformPublic := ref.Config.Bool("saasPlatformPublic")
	if active.Version.Manifest != "" {
		prior := service
		prior.Manifest = active.Version.Manifest
		platformPublic, err = prior.platformPublic()
		if err != nil {
			return nil, err
		}
	} else if targetControl != nil && !restore.IsMySQL() {
		// The signed handoff fixes the original package, including the
		// runtime mode. An ordinary first release uses the provision record.
		platformPublic = definition.PlatformPublic
	}
	if definition.PlatformPublic != platformPublic {
		return nil, errSaaSConflict
	}
	if definition.PlatformPublic {
		if err := ensureSaaSPlatformRelay(ctx, owner, service.GID); err != nil {
			return nil, err
		}
	}
	if err := service.prepareSiteDirectory(ctx, layout, owner.Site); err != nil {
		return nil, fmt.Errorf("prepare site project: %w", err)
	}
	if err := service.start(ctx, definition, target.Domain); err != nil {
		return nil, err
	}
	// Bind the signed candidate and the actual service before reloading the
	// owned virtual host. The same manifest can be activated with a new request
	// revision, e.g. an explicit rollback to those immutable bytes.
	version := saasActivated{Revision: key.Request, Manifest: manifest}
	conf, err := layout.managedWebHTTPSConfig(target.Instance, filepath.Join(service.Directory, "versions", manifest), target.Domain, 80, 443, key.Request, service.socket(), definition, target.CertDir, target.Site.Config.Bool("redirectHTTPS"), slices.ContainsFunc(approved, netip.Addr.Is6))
	if err != nil {
		return nil, err
	}
	owned := saasManagedActive{Owner: owner, Spec: spec, Version: version, ConfigHash: saasHash(conf), Certificate: target.Certificate, Domain: target.Domain,
		DomainEpoch: ref.Config.String("saasDomainCertificateRequest")}
	// Persist exact request identity before any mutation of the shared ingress.
	if err := saasMkdir(workspace, "requests", 0700); err != nil {
		return nil, err
	}
	requestRecord := "requests/" + key.Request + ".json"
	var recorded saasManagedActive
	if err := saasLoad(workspace, requestRecord, &recorded); errors.Is(err, os.ErrNotExist) {
		if err := saasJSON(workspace, requestRecord, owned); err != nil {
			return nil, err
		}
	} else {
		if recorded.Domain == "" && ref.Config.String("saasDomainCertificateRequest") == "" {
			// Older receipts predate the explicit domain binding. They are
			// usable only while the site has never changed its authority.
			recorded.Domain = target.Domain
		}
		if err != nil || recorded != owned {
			return nil, errSaaSConflict
		}
	}
	ingressDir, err := safePath(e.Root, filepath.Join("instances", target.Instance.ID, "conf", "sites"))
	if err != nil {
		return nil, err
	}
	ingress, err := os.OpenRoot(ingressDir)
	if err != nil {
		return nil, err
	}
	defer ingress.Close()
	if _, err := ingress.Lstat(saasSecondaryChallengeName(ref.ID)); !errors.Is(err, os.ErrNotExist) {
		return nil, errSaaSConflict
	}
	registry, err := saasActivationSecondaryRegistry(workspace, owner, target.Domain)
	if err != nil || !registry.matchesActivation(aliasPlans) {
		return nil, errors.Join(errSaaSConflict, err)
	}
	if (active.Version == (saasActivated{}) || targetControl != nil) && len(registry.Registry.Items) != 0 {
		return nil, errSaaSConflict
	}
	oldSecondary, err := e.saasSecondaryForRelease(ctx, workspace, registry, active.Version, approved)
	if err != nil {
		return nil, err
	}
	newSecondary, err := e.saasSecondaryForRelease(ctx, workspace, registry, version, approved)
	if err != nil || !bytes.Equal(oldSecondary.Grant, newSecondary.Grant) ||
		saasCheckSecondaryGrant(workspace, newSecondary.Grant, service.GID) != nil {
		return nil, errors.Join(errSaaSConflict, err)
	}
	after, err := saasCombineIngress(conf, newSecondary.Conf)
	if err != nil {
		return nil, err
	}
	before, err := saasRead(ingress, ref.ID+".conf", 16<<20)
	if err == nil && bytes.Equal(before, after) {
		before, err = saasRead(workspace, "switches/"+key.Request+".before", 16<<20)
	}
	main, aliases, splitErr := saasSplitIngress(before)
	if err != nil || splitErr != nil || saasHash(main) != ref.Config.String("configHash") || !bytes.Equal(aliases, oldSecondary.Conf) {
		return nil, errors.Join(errSaaSConflict, err, splitErr)
	}
	change := saasManagedChange{Resource: ref.ID, Instance: target.Instance.ID, Request: key.Request, Old: active.Version, New: version,
		Before: saasHash(before), After: saasHash(after)}
	probe := func(ctx context.Context, revision saasActivated) error {
		if revision == (saasActivated{}) {
			if err := probeSaaSDisabled(ctx, target.Instance, target.Domain); err != nil {
				return err
			}
			return saasProbeManagedDisabledHTTPS(ctx, target.Domain, target.Addresses, owned.Certificate)
		}
		if targetControl != nil {
			// Candidate content and the private runtime were checked before
			// touching Nginx. Installing a recovered release does not reopen
			// a site that was stopped before recycling.
			return retrySaaSLifecycleProbe(ctx, func(probe context.Context) error {
				return saasProbeRestrictedPolicy(probe, target, revision, "disabled")
			})
		}
		currentLayout, err := saasLoadLayout(workspace, revision.Manifest)
		if err != nil {
			return err
		}
		if err := saasProbeManagedHTTPS(ctx, owner.Site, target.Domain, 443, target.Addresses, owned.Certificate, nil, revision, currentLayout); err != nil {
			return err
		}
		if revision == version {
			return e.saasProbePublicSecondaries(ctx, workspace, registry, revision, approved, "enabled")
		}
		return e.saasProbeSecondarySet(ctx, workspace, registry, revision, approved)
	}
	state, err := e.saasSwitchManagedIngress(ctx, workspace, ingress, target.Instance, change, before, after, probe, log)
	if err != nil || state != "active" {
		return model.Config{"state": state}, err
	}
	if err := ctx.Err(); err != nil {
		return model.Config{"state": "reconcile"}, err
	}
	if targetControl != nil {
		if err := checkTargetInstalled(targetControl, workspace, restore, spec.Candidate, manifest); err != nil {
			return model.Config{"state": "reconcile"}, err
		}
		if restore.IsMySQL() {
			if err := e.verifyInstalledMySQLTarget(ctx, targetControl, ref, restore, true); err != nil {
				return model.Config{"state": "reconcile"}, err
			}
		}
	}
	if err := service.publishSiteDirectory(ctx, layout, owner.Site); err != nil {
		return model.Config{"state": "reconcile"}, err
	}
	if err := service.retireSiteVersions(ctx, workspace, layout, owner.Site); err != nil {
		return model.Config{"state": "reconcile"}, err
	}
	if err := saasJSON(workspace, "active.json", owned); err != nil {
		return model.Config{"state": "reconcile"}, err
	}
	result, err := e.saasSaveManagedActive(target.Site, owned)
	return withMySQLTargetProof(result, restore, err), err
}

func withMySQLTargetProof(result model.Config, restore SaaSTargetHandoffBinding, err error) model.Config {
	if err == nil && result.String("state") == "active" && restore.IsMySQL() {
		result["mysql_content_sha256"] = restore.MySQL.Database.Content
	}
	return result
}

func saasManagedRollbackSource(base, revision, manifest, resource, instance string) (*os.Root, saasLayout, error) {
	var layout saasLayout
	root, err := os.OpenRoot(base)
	if err != nil {
		return nil, layout, err
	}
	var receipt saasManagedJournal
	if err := saasLoad(root, "switches/"+revision+".json", &receipt); err != nil || receipt.Phase != "active" || receipt.Change.Resource != resource || receipt.Change.Instance != instance ||
		receipt.Change.New != (saasActivated{Revision: revision, Manifest: manifest}) {
		root.Close()
		return nil, layout, errSaaSConflict
	}
	layout, err = saasLoadLayout(root, manifest)
	if err != nil || layout.Runtime == nil {
		root.Close()
		return nil, layout, errors.Join(err, errSaaSConflict)
	}
	return root, layout, nil
}

func disabledHandoffPolicy(site model.Resource) model.Resource {
	site.Config = maps.Clone(site.Config)
	site.Config["saasPolicyMode"] = "disabled"
	site.Config["saasPolicyVersion"] = dao.SiteInitialPolicyVersion(site)
	return site
}

func saasManagedPolicy(directory string, site model.Resource, siteID, authority string) (saasruntime.LocalPolicy, error) {
	var policy saasruntime.LocalPolicy
	root, err := os.OpenRoot(directory)
	if err == nil {
		defer root.Close()
		var raw []byte
		raw, err = saasRead(root, "policy.json", 64<<10)
		if err == nil {
			expectedDigest := site.Config.String("saasPolicyDigest")
			if expectedDigest == "" {
				expected, initErr := saasInitialManagedPolicy(site, siteID, authority)
				expectedJSON, marshalErr := json.Marshal(expected)
				if initErr != nil || marshalErr != nil || !bytes.Equal(raw, expectedJSON) {
					return policy, errSaaSConflict
				}
			} else if saasHash(raw) != expectedDigest {
				return policy, errSaaSConflict
			}
			if json.Unmarshal(raw, &policy) != nil || policy.Version < 1 || policy.Policy.Site != siteID ||
				!slices.Equal(policy.Policy.Authorities, []string{authority}) || policy.Policy.Enabled != (dao.SitePolicyMode(site) != "disabled") ||
				!policy.Policy.ContentEnabled || policy.Policy.Closed || !policy.Policy.Expires.After(time.Now()) {
				return policy, errors.New("local deployment is paused or its policy has changed")
			}
			return policy, nil
		}
	}
	if !errors.Is(err, os.ErrNotExist) {
		return policy, err
	}
	if site.Config.String("saasManagedRevision") != "" || site.Config.String("saasPolicyDigest") != "" {
		return policy, errSaaSConflict
	}
	policy, err = saasInitialManagedPolicy(site, siteID, authority)
	if err != nil || !policy.Policy.Expires.After(time.Now()) {
		return policy, errors.New("site access deadline is invalid or expired")
	}
	return policy, nil
}

func saasInitialManagedPolicy(site model.Resource, siteID, authority string) (saasruntime.LocalPolicy, error) {
	expires := time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)
	if deadline := site.Config.String("expiresAt"); deadline != "" {
		var err error
		expires, err = time.Parse(time.RFC3339, deadline)
		if err != nil {
			return saasruntime.LocalPolicy{}, err
		}
	}
	return saasruntime.LocalPolicy{Version: uint64(dao.SiteInitialPolicyVersion(site)), Policy: saasruntime.AccessPolicy{
		Site: siteID, Name: site.Name, Authorities: []string{authority}, Expires: expires, Enabled: dao.SitePolicyMode(site) != "disabled", ContentEnabled: true, FormsEnabled: true,
	}}, nil
}

func (e *Engine) saasSaveManagedActive(site model.Resource, active saasManagedActive) (model.Config, error) {
	if active.Spec.TargetHandoff != "" && site.Config.String("saasManagedRevision") == "" {
		site = disabledHandoffPolicy(site)
	}
	site.Config["disabled"] = false
	site.Config["configHash"] = active.ConfigHash
	site.Config["runtimeStatus"] = "ready"
	site.Config["saasManagedRevision"] = active.Version.Revision
	delete(site.Config, "renderedConfig")
	site.Status = "ready"
	if err := e.save(site); err != nil {
		return model.Config{"state": "reconcile"}, err
	}
	result := model.Config{"state": "active", "configHash": active.ConfigHash, "manifest_sha256": active.Version.Manifest, "active_revision": active.Version.Revision}
	location, err := os.OpenRoot(filepath.Join(e.Root, "saas-managed", site.ID))
	if err != nil {
		return nil, err
	}
	defer location.Close()
	layout, err := saasLoadLayout(location, active.Version.Manifest)
	if err != nil {
		return nil, err
	}
	if layout.SiteRuntime != nil && layout.SiteRuntime.Directory != nil {
		result["siteProjectRoot"] = layout.SiteRuntime.Directory.Root()
	}
	if active.Spec.TargetHandoff != "" {
		result["target_handoff_receipt_id"] = active.Spec.TargetHandoff
		result["access_mode"] = dao.SitePolicyMode(site)
	}
	return result, nil
}

func (e *Engine) saasReconcileManagedActive(ctx context.Context, ref model.Resource, active saasManagedActive, approved []netip.Addr, log func(string), aliasPlans ...saasintegration.SiteAliasPlan) (model.Config, error) {
	observed, err := e.saasVerifyManagedLive(ctx, ref, active, approved)
	if err != nil {
		return model.Config{"state": "reconcile"}, err
	}
	if err := e.saasVerifyActiveSecondary(ctx, ref, active, approved, aliasPlans, false); err != nil {
		return model.Config{"state": "reconcile"}, err
	}
	log("确认原发布请求仍在实际入口运行")
	return e.saasSaveManagedActive(observed, active)
}

func (e *Engine) saasObserveManagedRelease(ctx context.Context, ref model.Resource, key saasintegration.ActivationKey, manifest string, approved []netip.Addr, aliasPlans ...saasintegration.SiteAliasPlan) (model.Config, error) {
	return e.saasObserveManagedReleaseWithProbe(ctx, ref, key, manifest, approved, false, aliasPlans...)
}

func (e *Engine) saasObserveManagedReleaseWithProbe(ctx context.Context, ref model.Resource, key saasintegration.ActivationKey, manifest string, approved []netip.Addr, pinnedSecondaries bool, aliasPlans ...saasintegration.SiteAliasPlan) (model.Config, error) {
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	if !key.Valid() || !saasID.MatchString(ref.ID) || !saasDigest.MatchString(manifest) || ref.Config.String("saasManagedRevision") != key.Request {
		return nil, errSaaSConflict
	}
	base, err := safePath(e.Root, filepath.Join("saas-managed", ref.ID))
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	var active saasManagedActive
	if err := saasLoad(root, "active.json", &active); err != nil || active.Owner != (saasCandidateOwner{Node: key.Node, Principal: key.Principal, Site: key.Site, Resource: ref.ID}) ||
		active.Version != (saasActivated{Revision: key.Request, Manifest: manifest}) || active.ConfigHash != ref.Config.String("configHash") {
		return nil, fmt.Errorf("active release receipt mismatch: %w", errSaaSConflict)
	}
	result := model.Config{"state": "active", "configHash": active.ConfigHash, "manifest_sha256": manifest, "active_revision": key.Request}
	if active.Spec.TargetHandoff != "" {
		control, unlock, err := e.lockSaaSHandoff(ctx, ref.ID, false)
		if err != nil {
			return nil, err
		}
		defer unlock()
		var installed saasTargetInstallRecord
		if err := saasLoad(control, saasTargetInstallJournal, &installed); err != nil {
			return nil, fmt.Errorf("installed restore state unavailable: %w", errSaaSConflict)
		}
		bound := installed.Binding.ForActivation(key, ref.ID, active.Spec)
		if installed.Binding.IsDomainGroup() {
			group := saasintegration.TargetDomainReleaseBinding{Target: installed.Binding, Receipt: active.Spec.TargetHandoff}
			spec, ok := group.DisabledActivation(key, ref.ID)
			bound = ok && spec == active.Spec
		}
		if !bound || checkTargetInstalled(control, root, installed.Binding, active.Spec.Candidate, manifest) != nil {
			return nil, fmt.Errorf("installed restore state mismatch: %w", errSaaSConflict)
		}
		if installed.Binding.IsMySQL() {
			// At the initial disabled policy revision, this read-back is
			// the handoff proof. After a subsequent policy request, the
			// original content digest is a receipt for the installed state.
			frozen := dao.SitePolicyMode(ref) == "disabled" && ref.Config.String("saasPolicyDigest") == ""
			if err := e.verifyInstalledMySQLTarget(ctx, control, ref, installed.Binding, frozen); err != nil {
				return nil, fmt.Errorf("installed MySQL state mismatch: %w", err)
			}
			result = withMySQLTargetProof(result, installed.Binding, nil)
		}
		result["target_handoff_receipt_id"] = active.Spec.TargetHandoff
	}
	if _, err := e.saasVerifyManagedLive(ctx, ref, active, approved); err != nil {
		return model.Config{"state": "reconcile"}, err
	}
	if err := e.saasVerifyActiveSecondary(ctx, ref, active, approved, aliasPlans, pinnedSecondaries); err != nil {
		return model.Config{"state": "reconcile"}, err
	}
	if active.Spec.TargetHandoff != "" {
		result["access_mode"] = dao.SitePolicyMode(ref)
		result["access_policy_version"] = dao.SitePolicyVersion(ref)
	}
	return result, nil
}

func (e *Engine) saasVerifyManagedLive(ctx context.Context, ref model.Resource, active saasManagedActive, approved []netip.Addr) (model.Resource, error) {
	observed, err := e.load(ref.ID)
	if err != nil || (observed.Config.String("configHash") != ref.Config.String("configHash") && observed.Config.String("configHash") != active.ConfigHash) {
		return observed, errSaaSConflict
	}
	observed.Revision = ref.Revision
	target, err := e.saasResolveManagedTarget(ctx, observed, approved, net.DefaultResolver, nil)
	if err != nil || target.Certificate != active.Certificate || target.Instance.ID != ref.Config.String("instanceId") || target.Domain != ref.Config.String("domains") ||
		(active.Domain != "" && active.Domain != target.Domain) || active.DomainEpoch != ref.Config.String("saasDomainCertificateRequest") {
		return observed, fmt.Errorf("active TLS binding mismatch: %w", errSaaSConflict)
	}
	workspace, layout, err := saasManagedRollbackSource(filepath.Join(e.Root, "saas-managed", ref.ID), active.Version.Revision, active.Version.Manifest, ref.ID, target.Instance.ID)
	if err != nil {
		return observed, fmt.Errorf("active release history mismatch: %w", errSaaSConflict)
	}
	defer workspace.Close()
	if err := saasCheckVersion(ctx, workspace, active.Version.Manifest, layout); err != nil {
		return observed, err
	}
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return observed, err
	}
	defer root.Close()
	b, err := saasRead(root, filepath.Join("instances", target.Instance.ID, "conf", "sites", ref.ID+".conf"), 16<<20)
	canonical, _, splitErr := saasSplitIngress(b)
	if err != nil || splitErr != nil || saasHash(canonical) != active.ConfigHash {
		return observed, errors.Join(errSaaSConflict, err, splitErr)
	}
	policyRef := ref
	if active.Spec.TargetHandoff != "" && ref.Config.String("saasManagedRevision") == "" {
		policyRef = disabledHandoffPolicy(ref)
	}
	if active.Spec.TargetHandoff == "" && dao.SitePolicyMode(policyRef) == "disabled" {
		return observed, errSaaSConflict
	}
	policy, err := saasManagedPolicy(workspace.Name(), policyRef, active.Owner.Site, target.Domain)
	if err != nil || active.Spec.TargetHandoff != "" && policy.Version != uint64(dao.SitePolicyVersion(policyRef)) {
		return observed, fmt.Errorf("active access policy mismatch: %w", errSaaSConflict)
	}
	if active.Spec.TargetHandoff != "" && !policy.Policy.Enabled {
		raw, err := json.Marshal(policy)
		if err != nil {
			return observed, err
		}
		diag, err := e.saasManagedDiagnostic(ctx, ref.ID, target.Domain, active, layout)
		if err != nil {
			return observed, fmt.Errorf("restored runtime diagnostic unavailable: %w", errSaaSConflict)
		}
		if diag.Policy != "disabled" || diag.PolicyVersion != policy.Version || diag.PolicyDigest != saasHash(raw) {
			return observed, fmt.Errorf("restored runtime access policy mismatch: %w", errSaaSConflict)
		}
		if err := saasProbeRestrictedPolicy(ctx, target, active.Version, "disabled"); err != nil {
			return observed, fmt.Errorf("restored HTTPS ingress not disabled: %w", errSaaSConflict)
		}
	} else if err := saasProbeManagedHTTPS(ctx, active.Owner.Site, target.Domain, 443, target.Addresses, active.Certificate, nil, active.Version, layout); err != nil {
		return observed, err
	}
	return observed, ctx.Err()
}
