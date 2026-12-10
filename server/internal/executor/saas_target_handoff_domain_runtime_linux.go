//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"opsview/internal/dao"
	"opsview/internal/model"
	api "opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
)

const saasTargetDomainRuntimePlanFile = "domain-restore.json"
const saasTargetDomainRuntimePlanMax = 64 << 10

// The plan is derived from the held release and the certified original domain
// set, never from runtime request parameters. It persists before the switch.
type saasTargetDomainRuntimePlan struct {
	Binding  api.TargetDomainReleaseBinding
	Active   saasManagedActive
	Registry saasSecondaryRegistryState
	Primary  saasCertificateIssued
	Change   saasManagedChange
}

func (e *Engine) saasTargetHandoffDomainRuntime(ctx context.Context, op model.Operation, log func(string)) (model.Config, error) {
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	p, ref := op.Params, op.Resource
	key := api.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	var request api.TargetDomainReleaseBinding
	raw, err := json.Marshal(p["saasDomainRelease"])
	if err != nil || len(raw) > saasTargetHandoffMetaMax || json.Unmarshal(raw, &request) != nil {
		return nil, errSaaSConflict
	}
	q := request.Target
	spec, ok := request.DisabledActivation(key, ref.ID)
	approved, addrErr := saasOperationAddresses(p)
	if !ok || addrErr != nil || ref.Kind != "site" || ref.Status != "stopped" || !ref.Config.Bool("disabled") || ref.Config.Bool("tls") ||
		ref.Revision != q.Version || ref.Config.String("configHash") != q.Ingress || e.verifySaaSTargetSource(q) != nil {
		return nil, errSaaSConflict
	}
	adoption := op.Name == api.TargetHandoffDomainAdoptionVerify
	task := p.String("saasRuntimeTask")
	var retired api.SourceDomainRetirementAttestation
	if adoption {
		raw, err := json.Marshal(p["saasSourceDomainRetirement"])
		peer, peerErr := e.saasHandoffPeerKey(q.Claim().SourceNode)
		if err != nil || peerErr != nil || len(raw) > 4096 || json.Unmarshal(raw, &retired) != nil ||
			retired.Domain.Source != q.Claim() || retired.Domain.Spec != request.RuntimeSpec() ||
			retired.Domain.Task != task || !retired.Verify(peer, time.Now()) {
			return nil, errSaaSConflict
		}
	} else if p["saasSourceDomainRetirement"] != nil {
		return nil, errSaaSConflict
	}
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	certificates, certWorkspace, err := e.readStoppedDomainBinding(q, ref, root)
	if err != nil || !slices.Equal(approved, certificates.Addresses) ||
		!api.ConfirmTargetHandoffDomainDNS(ctx, certificates.Admission.Domains, approved) {
		return nil, errSaaSConflict
	}
	current, err := e.load(ref.ID)
	iid := ref.Config.String("instanceId")
	if err != nil || !saasID.MatchString(iid) || current.ID != ref.ID || current.Kind != "site" ||
		current.Config.String("instanceId") != iid || current.Config.String("domains") != certificates.Admission.Domains.Primary ||
		current.Config.String("expiresAt") != certificates.Admission.SiteExpiresAt || ref.Config.String("expiresAt") != certificates.Admission.SiteExpiresAt || current.Config.String("saasPrepareAdmissionSHA") != q.Group.Admission ||
		current.Config.String("saasPrepareOwner") != saasPreparedOwnerDigest(key.Node, key.Principal, key.Site, ref.ID) {
		return nil, errSaaSConflict
	}
	inst, err := e.load(iid)
	if err != nil || !e.saasManagedWebReady(ctx, inst) {
		return nil, errSaaSConflict
	}
	ingressDir := filepath.Join("instances", iid, "conf", "sites")
	if _, err := safePath(e.Root, ingressDir); err != nil {
		return nil, err
	}
	ingress, err := root.OpenRoot(ingressDir)
	if err != nil {
		return nil, err
	}
	defer ingress.Close()
	for _, name := range []string{"saas-target-challenge-" + ref.ID + ".conf", saasSecondaryChallengeName(ref.ID)} {
		if _, err := ingress.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return nil, errSaaSConflict
		}
	}
	before, err := saasRead(root, filepath.Join(saasTargetDomainCertificateRoot, ref.ID, key.Request, "stopped-ingress.after"), 16<<20)
	if err != nil || saasHash(before) != q.Group.Ingress {
		return nil, errSaaSConflict
	}
	actual, err := saasRead(ingress, ref.ID+".conf", 16<<20)
	if err != nil {
		return nil, err
	}
	workspacePath, err := safePath(e.Root, filepath.Join("saas-managed", ref.ID))
	if err != nil {
		return nil, err
	}
	var saved saasTargetDomainRuntimePlan
	planBytes, savedErr := saasRead(root, filepath.Join("saas-managed", ref.ID, saasTargetDomainRuntimePlanFile), saasTargetDomainRuntimePlanMax)
	if savedErr == nil {
		savedErr = json.Unmarshal(planBytes, &saved)
	}
	hasPlan := savedErr == nil
	version := saasActivated{Revision: key.Request, Manifest: spec.Manifest}
	if !hasPlan && !errors.Is(savedErr, os.ErrNotExist) || hasPlan &&
		(saved.Binding != request || saved.Active.Spec != spec || saved.Active.Version != version ||
			saved.Change.New != version || saved.Change.Resource != ref.ID || saved.Change.Instance != iid ||
			saved.Change.Request != key.Request || saved.Change.Before != q.Group.Ingress || !saasDigest.MatchString(saved.Change.After)) {
		return nil, errSaaSConflict
	}
	if !bytes.Equal(actual, before) && (!hasPlan || saasHash(actual) != saved.Change.After) {
		return nil, errSaaSConflict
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
	d1, err1 := receiving.Stat(".")
	d2, err2 := control.Stat(".")
	if err1 != nil || err2 != nil || !os.SameFile(d1, d2) {
		return nil, errSaaSConflict
	}
	observe := op.Name == api.TargetHandoffDomainRuntimeObserve || adoption
	if observe || current.Config.String("saasManagedRevision") != "" {
		if !hasPlan || current.Config.String("saasManagedRevision") != key.Request || current.Config.String("configHash") != saved.Active.ConfigHash ||
			current.Config.String("saasDomainCertificateRequest") != key.Request || !current.Config.Bool("tls") ||
			dao.SitePolicyMode(current) != "disabled" || current.Config.String("saasPolicyDigest") != "" {
			return nil, errSaaSConflict
		}
		data, err := e.observeTargetDomainRuntime(ctx, workspacePath, ingress, control, current, certificates, saved, approved)
		if err != nil || !observe || task == "" {
			return data, err
		}
		proof, valid := api.DomainRuntimeProofFromConfig(data, key, request)
		if !valid || !saasID.MatchString(task) {
			return nil, errSaaSConflict
		}
		evidence := api.TargetDomainRuntimeEvidence{Source: q.Claim(), Spec: request.RuntimeSpec(), Proof: proof, Task: task}
		if adoption {
			peer, err := e.saasHandoffPeerKey(q.Claim().SourceNode)
			if err != nil || retired.Domain != evidence || !retired.Verify(peer, time.Now()) {
				return nil, errSaaSConflict
			}
			// The caller gets only an independently verified baseline.
			// Registration and consumption of the hold are separate writes.
			data["source_retirement_verified"] = true
			data["source_retired_at"] = retired.RetiredAt
			return data, ctx.Err()
		}
		// Trust must have been provisioned beforehand; readback does not
		// create a replacement for a lost signing key.
		signer, err := e.openSaaSHandoffSigner(false)
		if err != nil {
			return nil, err
		}
		defer clear(signer)
		live, err := evidence.Sign(signer, time.Now())
		if err != nil {
			return nil, err
		}
		data["live_attestation"] = live
		return data, ctx.Err()
	}
	if current.Config.String("configHash") != q.Ingress || current.Status != "stopped" || !current.Config.Bool("disabled") ||
		current.Config.Bool("tls") || saasIncompatibleSiteSettings(current.Config) {
		return nil, errSaaSConflict
	}
	if bytes.Equal(actual, before) {
		if err := e.verifyStoppedDomainPayloadTarget(ctx, q, current, root); err != nil {
			return nil, err
		}
	} else {
		// An interrupted switch may already have loaded the exact replacement.
		// Reconcile only that switch; never install data into a running state.
		if err := targetDomainRuntimeJournal(root, ref.ID, saved, false); err != nil {
			return nil, err
		}
	}
	return e.installTargetDomainRuntime(ctx, key, ref, current, inst, request, spec, certificates, certWorkspace,
		root, ingress, control, workspacePath, before, approved, hasPlan, log)
}

func targetDomainRuntimeJournal(root *os.Root, resource string, plan saasTargetDomainRuntimePlan, committed bool) error {
	base := filepath.Join("saas-managed", resource)
	var journal saasManagedJournal
	err := saasLoad(root, filepath.Join(base, "pending-ingress.json"), &journal)
	if err == nil && !committed {
		if journal.Change == plan.Change && (journal.Phase == "restoring" || journal.Phase == "switching") {
			return nil
		}
		return errSaaSConflict
	}
	if !errors.Is(err, os.ErrNotExist) {
		return errSaaSConflict
	}
	if err := saasLoad(root, filepath.Join(base, "switches", plan.Change.Request+".json"), &journal); err != nil ||
		journal.Change != plan.Change || journal.Phase != "active" {
		return errSaaSConflict
	}
	return nil
}

func (e *Engine) targetDomainRuntimeCertificates(ctx context.Context, key api.ActivationKey, ref, inst model.Resource, proof saasTargetDomainIngressBindingRecord,
	directory string, root *os.Root) (string, saasCertificateIssued, saasSecondaryRegistryState, error) {
	names := proof.Admission.Domains
	state := saasSecondaryRegistryState{Generation: names.Generation, Registry: saasSecondaryRegistry{
		Owner: saasCandidateOwner{Node: key.Node, Principal: key.Principal, Site: key.Site, Resource: ref.ID}, Primary: names.Primary}}
	var primary saasCertificateIssued
	primaryDir, err := safePath(e.Root, filepath.Join("sites", ref.ID, "domain-tls", key.Request))
	if err != nil {
		return "", primary, state, err
	}
	base := saasTargetDomainCertificateBase{Admission: proof.Admission, Digest: proof.Set.Admission, Site: ref, Instance: inst, Addresses: proof.Addresses}
	for i, member := range proof.Set.Members {
		if err := ctx.Err(); err != nil {
			return "", primary, state, err
		}
		if err := verifyTargetHandoffStagedCertificate(root, key, base, proof.Set.Version, member); err != nil {
			return "", primary, state, err
		}
		work, err := os.OpenRoot(filepath.Join(directory, saasHash([]byte(member.Domain))))
		if err != nil {
			return "", primary, state, err
		}
		issued, err := saasReadCertificateProof(work, member.Domain)
		if err != nil || issued.Fingerprint != member.Leaf || issued.NotAfter != member.Expiry {
			work.Close()
			return "", primary, state, errSaaSConflict
		}
		dst := primaryDir
		if i == 0 {
			primary = issued
		} else {
			alias := names.Domains[i-1]
			dst, err = saasSecondaryCertificateDirectory(e.Root, ref.ID, member.Task)
			if err != nil {
				work.Close()
				return "", primary, state, err
			}
			// This directory is tied to the actual staged certificate task,
			// not a fabricated alias-add request. Registry provenance remains
			// the signed restore plan and its consumed reservation.
			state.Registry.Items = append(state.Registry.Items, saasSecondaryBinding{Domain: member.Domain,
				CertificateRequest: member.Task, Version: alias.Version, Redirect: alias.RedirectHTTP, Certificate: issued})
		}
		_, err = e.saasInstallIsolatedCertificate(dst, member.Domain, work, issued)
		work.Close()
		if err != nil {
			return "", primary, state, err
		}
	}
	if !state.Registry.valid() {
		return "", primary, state, errSaaSConflict
	}
	return primaryDir, primary, state, nil
}

func (e *Engine) installTargetDomainRuntime(ctx context.Context, key api.ActivationKey, ref, current, inst model.Resource,
	binding api.TargetDomainReleaseBinding, spec api.ActivationSpec, certificates saasTargetDomainIngressBindingRecord, certDir string,
	root, ingress, control *os.Root, workspacePath string, before []byte, approved []netip.Addr, hasPlan bool, log func(string)) (model.Config, error) {
	q := binding.Target
	candidate, layout, err := e.saasLoadTargetDomainCandidate(ctx, ref, key, binding)
	if err != nil {
		return nil, fmt.Errorf("read exact domain candidate: %w", err)
	}
	defer candidate.Close()
	primaryDir, primary, registry, err := e.targetDomainRuntimeCertificates(ctx, key, ref, inst, certificates, certDir, root)
	if err != nil {
		return nil, fmt.Errorf("prepare domain runtime certificates: %w", err)
	}
	actual, err := saasRead(ingress, ref.ID+".conf", 16<<20)
	if err != nil || !hasPlan && !bytes.Equal(actual, before) {
		return nil, errSaaSConflict
	}
	var mysqlPacket saasMySQLTargetStateReceipt
	if q.IsMySQL() {
		if bytes.Equal(actual, before) {
			mysqlPacket, err = e.installMySQLTargetWithFence(ctx, control, current, q, key, func() error {
				return e.verifyStoppedDomainPayloadTarget(ctx, q, current, root)
			}, log)
		} else {
			mysqlPacket, err = readSaaSMySQLTargetState(ctx, control, q)
			if err == nil {
				err = e.verifyInstalledMySQLTarget(ctx, control, current, q, true)
			}
		}
		if err != nil {
			return nil, err
		}
	}
	accountRef := current
	accountRef.Config = model.Config{"user": "isolated", "documentRoot": current.Config.String("documentRoot")}
	if !saasSafeAbs(accountRef.Config.String("documentRoot")) {
		return nil, errSaaSConflict
	}
	account, err := e.ensureSiteAccount(ctx, accountRef, log)
	if err != nil {
		return nil, err
	}
	service, err := saasServiceFor(e.Root, ref.ID, spec.Manifest, account, ref.Config.Bool("saasMySQLMessages"))
	if err != nil {
		return nil, err
	}
	policy, err := saasManagedPolicy(workspacePath, disabledHandoffPolicy(ref), key.Site, registry.Registry.Primary)
	if err != nil {
		return nil, err
	}
	definition, err := service.install(ctx, candidate, layout, key.Site, "https", policy)
	if err != nil {
		return nil, fmt.Errorf("prepare site runtime: %w", err)
	}
	workspace, err := os.OpenRoot(workspacePath)
	if err != nil {
		return nil, err
	}
	defer workspace.Close()
	var registeredOwner saasCandidateOwner
	if err := saasLoad(workspace, "owner.json", &registeredOwner); errors.Is(err, os.ErrNotExist) {
		if err := saasJSON(workspace, "owner.json", registry.Registry.Owner); err != nil {
			return nil, err
		}
	} else if err != nil || registeredOwner != registry.Registry.Owner {
		return nil, errSaaSConflict
	}
	rev := saasActivated{Revision: key.Request, Manifest: spec.Manifest}
	dir := filepath.Join(workspacePath, "versions", spec.Manifest)
	canonical, err := layout.managedWebHTTPSConfig(inst, dir, registry.Registry.Primary, 80, 443, key.Request, service.socket(), definition,
		primaryDir, ref.Config.Bool("redirectHTTPS"), slices.ContainsFunc(approved, netip.Addr.Is6))
	if err != nil {
		return nil, err
	}
	secondary, err := registry.Registry.render(e, layout, dir, service.socket(), definition, rev, approved)
	if err != nil {
		return nil, err
	}
	replacement, err := saasCombineIngress(canonical, secondary.Conf)
	if err != nil {
		return nil, err
	}
	plan := saasTargetDomainRuntimePlan{Binding: binding, Primary: primary, Registry: registry,
		Active: saasManagedActive{Owner: registry.Registry.Owner, Spec: spec, Version: rev, ConfigHash: saasHash(canonical),
			Certificate: primary.Fingerprint, Domain: registry.Registry.Primary, DomainEpoch: key.Request},
		Change: saasManagedChange{Resource: ref.ID, Instance: inst.ID, Request: key.Request, New: rev,
			Before: saasHash(before), After: saasHash(replacement)}}
	data, err := json.Marshal(plan)
	if err != nil || len(data) > saasTargetDomainRuntimePlanMax {
		return nil, errors.Join(err, errSaaSConflict)
	}
	// An active record may already exist only if this exact request wrote
	// it after the verified switch, but did not save the resource revision.
	var installed saasManagedActive
	if err := saasLoad(workspace, "active.json", &installed); err == nil {
		if installed != plan.Active || !hasPlan || targetDomainRuntimeJournal(root, ref.ID, plan, true) != nil {
			return nil, errSaaSConflict
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := saasStoreIngressProof(workspace, saasTargetDomainRuntimePlanFile, data); err != nil {
		return nil, err
	}
	if err := saasMkdir(workspace, "requests", 0700); err != nil {
		return nil, err
	}
	recorded, err := json.Marshal(plan.Active)
	if err != nil {
		return nil, err
	}
	if err := saasStoreIngressProof(workspace, "requests/"+key.Request+".json", recorded); err != nil {
		return nil, err
	}
	registryBytes, err := json.Marshal(registry)
	if err != nil {
		return nil, err
	}
	if err := saasStoreIngressProof(workspace, saasSecondaryRegistryFile, registryBytes); err != nil {
		return nil, err
	}
	if err := saasRegisterManagedFile(workspace, saasruntime.LocalAliasFile, secondary.Grant, service.GID); err != nil {
		return nil, err
	}
	if q.IsMySQL() {
		err = e.installSaaSTargetCompanion(ctx, control, workspace, service, q, key.Request, saasMySQLTargetState, mysqlPacket.RebuiltSHA, mysqlPacket.RebuiltBytes)
	} else {
		err = e.installSaaSTargetHandoff(ctx, control, workspace, service, q, key.Request)
	}
	if err != nil {
		return nil, fmt.Errorf("install restored site state: %w", err)
	}
	if definition.PlatformPublic {
		if q.IsMySQL() {
			return nil, errSaaSConflict
		}
		if err := ensureSaaSPlatformRelay(ctx, plan.Active.Owner, service.GID); err != nil {
			return nil, err
		}
	}
	if err := service.start(ctx, definition, registry.Registry.Primary); err != nil {
		return nil, fmt.Errorf("start disabled site runtime: %w", err)
	}
	var probeErr error
	probe := func(ctx context.Context, revision saasActivated) error {
		if revision == (saasActivated{}) {
			return saasProbeStoppedDomainGroup(ctx, certificates.Set, approved, func(domain string) string {
				return saasHash([]byte("target-stopped-ingress:v1:" + q.Group.Set + ":" + domain))
			})
		}
		// A graceful reload can still admit one connection on a worker
		// serving the temporary 403. Require the runtime's distinct 403
		// on every authority before recording the switch.
		tick := time.NewTicker(80 * time.Millisecond)
		defer tick.Stop()
		for {
			probeErr = e.probeTargetDomainRuntime(ctx, plan, ref, layout, policy, approved)
			if probeErr == nil {
				return nil
			}
			select {
			case <-ctx.Done():
				return errors.Join(ctx.Err(), probeErr)
			case <-tick.C:
			}
		}
	}
	state, err := e.saasSwitchManagedIngress(ctx, workspace, ingress, inst, plan.Change, before, replacement, probe, log)
	if err != nil || state != "active" {
		return model.Config{"state": state}, fmt.Errorf("verify domain runtime switch (%s): %w", state, errors.Join(err, probeErr, errSaaSConflict))
	}
	next := targetDomainRuntimeResource(current, plan)
	proof, err := e.verifyTargetDomainRuntime(ctx, workspace, ingress, control, next, certificates, plan, approved)
	if err != nil {
		return model.Config{"state": "reconcile"}, err
	}
	if err := saasJSON(workspace, "active.json", plan.Active); err != nil {
		return model.Config{"state": "reconcile"}, err
	}
	if _, err := e.saasSaveManagedActive(next, plan.Active); err != nil {
		return model.Config{"state": "reconcile"}, err
	}
	return proof, nil
}

func targetDomainRuntimeResource(site model.Resource, plan saasTargetDomainRuntimePlan) model.Resource {
	site = disabledHandoffPolicy(site)
	site.Config["tls"] = true
	site.Config["saasTLSFingerprint"] = plan.Primary.Fingerprint
	site.Config["saasCertificateRequest"] = plan.Change.Request
	site.Config["saasDomainCertificateRequest"] = plan.Change.Request
	site.Config["certificateProvider"] = "acme"
	site.Config["certificateNotBefore"], site.Config["certificateExpires"] = plan.Primary.NotBefore, plan.Primary.NotAfter
	return site
}

func (e *Engine) observeTargetDomainRuntime(ctx context.Context, workspacePath string, ingress, control *os.Root, site model.Resource,
	certificates saasTargetDomainIngressBindingRecord, plan saasTargetDomainRuntimePlan, approved []netip.Addr) (model.Config, error) {
	workspace, err := os.OpenRoot(workspacePath)
	if err != nil {
		return nil, err
	}
	defer workspace.Close()
	var active saasManagedActive
	if err := saasLoad(workspace, "active.json", &active); err != nil || active != plan.Active {
		return nil, errSaaSConflict
	}
	return e.verifyTargetDomainRuntime(ctx, workspace, ingress, control, site, certificates, plan, approved)
}

func (e *Engine) verifyTargetDomainRuntime(ctx context.Context, workspace, ingress, control *os.Root, site model.Resource,
	certificates saasTargetDomainIngressBindingRecord, plan saasTargetDomainRuntimePlan, approved []netip.Addr) (model.Config, error) {
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	active, q := plan.Active, plan.Binding.Target
	if targetDomainRuntimeJournal(root, site.ID, plan, true) != nil || checkTargetInstalled(control, workspace, q, active.Spec.Candidate, active.Version.Manifest) != nil {
		return nil, errSaaSConflict
	}
	if q.IsMySQL() {
		if err := e.verifyInstalledMySQLTarget(ctx, control, site, q, true); err != nil {
			return nil, err
		}
	}
	observed, err := saasRead(ingress, site.ID+".conf", 16<<20)
	if err != nil || saasHash(observed) != plan.Change.After {
		return nil, errSaaSConflict
	}
	main, aliases, err := saasSplitIngress(observed)
	if err != nil || saasHash(main) != active.ConfigHash {
		return nil, errSaaSConflict
	}
	primaryPath := filepath.Join("sites", site.ID, "domain-tls", active.Version.Revision)
	if _, err := safePath(e.Root, primaryPath); err != nil {
		return nil, err
	}
	primary, err := root.OpenRoot(primaryPath)
	if err != nil {
		return nil, err
	}
	leaf, proofErr := saasReadCertificateProof(primary, active.Domain)
	primary.Close()
	if proofErr != nil || leaf != plan.Primary || leaf.Fingerprint != certificates.Set.Members[0].Leaf {
		return nil, errSaaSConflict
	}
	registry, err := saasActivationSecondaryRegistry(workspace, active.Owner, active.Domain)
	if err != nil || !registry.matches(targetDomainAliasPlan(plan.Registry)) || registry.Registry.Primary != certificates.Admission.Domains.Primary {
		return nil, errSaaSConflict
	}
	expected, err := e.saasSecondaryForRelease(ctx, workspace, registry, active.Version, approved)
	f, policyErr := workspace.Lstat("policy.json")
	if err != nil || !bytes.Equal(aliases, expected.Conf) || policyErr != nil ||
		saasCheckSecondaryGrant(workspace, expected.Grant, int(f.Sys().(*syscall.Stat_t).Gid)) != nil {
		return nil, errSaaSConflict
	}
	policy, err := saasManagedPolicy(workspace.Name(), site, active.Owner.Site, active.Domain)
	deadline, deadlineOK := api.DomainHandoffDeadline(certificates.Admission.SiteExpiresAt)
	if err != nil || !deadlineOK || !policy.Policy.Expires.Equal(deadline) || policy.Policy.Enabled || policy.Version != uint64(dao.SitePolicyVersion(site)) {
		return nil, errSaaSConflict
	}
	layout, err := saasLoadLayout(workspace, active.Version.Manifest)
	if err != nil || saasCheckVersion(ctx, workspace, active.Version.Manifest, layout) != nil {
		return nil, errSaaSConflict
	}
	if err := e.probeTargetDomainRuntime(ctx, plan, site, layout, policy, approved); err != nil {
		return nil, err
	}
	result := model.Config{"state": "installed_disabled", "configHash": active.ConfigHash, "active_revision": active.Version.Revision,
		"manifest_sha256": active.Version.Manifest, "target_handoff_receipt_id": plan.Binding.Receipt, "access_mode": "disabled",
		"access_policy_version": int(policy.Version), "domains_sha256": q.Claim().DomainsSHA, "certificate_set_sha256": q.Group.Set,
		"ingress_sha256": plan.Change.After, "certificate_sha256": plan.Primary.Fingerprint,
		"certificate_not_before": plan.Primary.NotBefore, "certificate_not_after": plan.Primary.NotAfter,
		"alias_plan": targetDomainAliasPlan(registry)}
	if q.IsMySQL() {
		result["mysql_content_sha256"] = q.MySQL.Database.Content
	}
	return result, ctx.Err()
}

func targetDomainAliasPlan(registry saasSecondaryRegistryState) api.SiteAliasPlan {
	plan := api.SiteAliasPlan{Generation: registry.Generation}
	for _, item := range registry.Registry.Items {
		plan.Bindings = append(plan.Bindings, api.SiteAliasBinding{Domain: item.Domain, Version: item.Version,
			RedirectHTTP: item.Redirect, CertificateHash: item.Certificate.Fingerprint, CertificateEnd: item.Certificate.NotAfter})
	}
	return plan
}

func (e *Engine) probeTargetDomainRuntime(ctx context.Context, plan saasTargetDomainRuntimePlan, ref model.Resource,
	layout saasLayout, policy saasruntime.LocalPolicy, approved []netip.Addr) error {
	active := plan.Active
	raw, err := json.Marshal(policy)
	if err != nil {
		return err
	}
	diag, err := e.saasManagedDiagnostic(ctx, ref.ID, active.Domain, active, layout)
	if err != nil || diag.Policy != "disabled" || diag.PolicyVersion != policy.Version || diag.PolicyDigest != saasHash(raw) {
		return errSaaSConflict
	}
	type authority struct {
		name, leaf string
		redirect   bool
	}
	names := []authority{{active.Domain, active.Certificate, ref.Config.Bool("redirectHTTPS")}}
	for _, item := range plan.Registry.Registry.Items {
		names = append(names, authority{item.Domain, item.Certificate.Fingerprint, item.Redirect})
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	checks := make(chan error, len(names))
	for _, item := range names {
		go func() {
			addresses, err := api.VerifyIngressDNS(ctx, net.DefaultResolver, item.name, approved)
			if err == nil {
				target := saasManagedTarget{Domain: item.name, Certificate: item.leaf, Addresses: addresses}
				err = saasProbeRestrictedPolicy(ctx, target, active.Version, "disabled")
			}
			if err == nil {
				for _, ip := range addresses {
					err = saasProbeSecondaryHTTP(ctx, item.name, ip, item.redirect)
					if err != nil {
						break
					}
				}
			}
			checks <- err
		}()
	}
	var failed error
	for range names {
		if err := <-checks; err != nil && failed == nil {
			failed = err
			stop()
		}
	}
	return failed
}
