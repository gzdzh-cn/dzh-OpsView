//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"opsview/internal/dao"
	"opsview/internal/logic"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

const siteLifecycleCurrent = "current.json"
const saasSourceHandoffCommitted = "SaaS source handoff sealed before task receipt"

type saasRecyclePointer struct{ Request string }

type saasRecycleRecord struct {
	Binding                                 saasSiteBackupBinding
	Archive, Domain, Certificate, Tombstone string
	Phase, Restore                          string
	Addresses                               []netip.Addr `json:",omitempty"`
	DomainsSHA                              string       `json:",omitempty"`
}

// Recycled sites keep their reserved authority, certificate, and private
// files. Only the matching restore may remount the original disabled entry.
// The immutable backup remains independent of the retained files.
func (e *Engine) saasSiteLifecycle(ctx context.Context, op model.Operation, emit func(string)) (_ model.Config, resultErr error) {
	e.siteMu.Lock()
	defer e.siteMu.Unlock()

	p, ref := op.Params, op.Resource
	request := p.String("saasRequest")
	stage := "validate_binding"
	defer func() {
		if resultErr != nil && saasID.MatchString(ref.ID) && saasID.MatchString(request) {
			log.Printf("SaaS site lifecycle resource=%s request=%s operation=%s stage=%s: %v", ref.ID, request, op.Name, stage, resultErr)
		}
	}()
	retiring := op.Name == saasSourceHandoffRetire || op.Name == saasSourceRetireObserve
	deleting := op.Name == saasSiteDeleteRetired
	handoff := op.Name == saasSourceHandoffSeal || op.Name == saasSourceHandoffObserve || retiring
	sourceDomains := op.Name == saasSourceDomainObserve
	sourcePreflight := op.Name == saasSourceRecycleObserve || sourceDomains
	recycle := handoff || sourcePreflight || deleting || op.Name == saasSiteRecycle || op.Name == saasSiteRecycleObserve
	observe := handoff || sourcePreflight || deleting || op.Name == saasSiteRecycleObserve || op.Name == saasSiteRecoverObserve
	original := request
	if !recycle || handoff {
		original = p.String("saasRecycleRequest")
	}
	b := siteBackupBinding(ref, p, original)
	if ref.Kind != "site" || dao.SitePolicyMode(ref) != "disabled" || !b.valid() ||
		!saasID.MatchString(request) || request == b.Installed.Revision || original == b.Installed.Revision ||
		((!recycle || handoff) && (request == original || !saasDigest.MatchString(p.String("saasArchiveSHA")))) {
		return nil, errSaaSConflict
	}
	var control *os.Root
	if !recycle || handoff || deleting {
		var unlock func()
		var err error
		control, unlock, err = e.lockSaaSHandoff(ctx, ref.ID, !retiring && op.Name != saasSourceHandoffObserve)
		if err != nil {
			return nil, err
		}
		defer unlock()
		if !handoff && !saasHandoffOpen(control) {
			return nil, errSaaSConflict
		}
	}
	addresses, err := saasOperationAddresses(p)
	if err != nil {
		return nil, err
	}
	var target saasManagedTarget
	if handoff || sourcePreflight {
		target, err = e.saasResolveHandoffSourceTarget(ctx, ref, addresses)
	} else {
		target, err = e.saasResolveManagedTargetWithExpiry(ctx, ref, addresses, net.DefaultResolver, nil, true)
	}
	if err != nil {
		return nil, err
	}
	plans, err := saasLifecycleAliasPlan(p)
	if err != nil {
		return nil, err
	}
	marker := saasHash([]byte("site-recycled:" + b.Owner.Resource + ":" + original))
	path, err := safePath(e.Root, filepath.Join("saas-managed", ref.ID))
	if err != nil {
		return nil, err
	}
	managed, err := os.OpenRoot(path)
	if errors.Is(err, os.ErrNotExist) && !handoff && !sourcePreflight && !deleting && (recycle && observe || !recycle && !observe) {
		// The archive is stored outside the runtime directory. Rebuild
		// only from an independently recorded, live recycled entrance.
		expected := p.String("saasArchiveSHA")
		if observe {
			expected = p.String("saasExpectedArchive")
		}
		archive, receipt, backupErr := e.originalSaaSSiteArchive(ctx, b, expected)
		if backupErr != nil {
			return nil, backupErr
		}
		defer archive.Close()
		aliases, aliasErr := saasArchivedLifecycleAliases(archive, receipt, target.Domain, plans)
		if aliasErr != nil {
			return nil, aliasErr
		}
		conf, endpoints, tombErr := e.saasLifecycleTombstones(target, addresses, aliases, marker)
		if tombErr != nil {
			return nil, tombErr
		}
		tomb := saasHash(conf)
		if err := saasCheckLifecycleTombstone(p, tomb, len(aliases.Registry.Items) != 0 || observe); err != nil {
			return nil, err
		}
		verify := func() error { return e.verifyLostSaaSManagedEntry(ctx, b, endpoints, marker, tomb) }

		if observe {
			if err := verify(); err != nil {
				return nil, err
			}
			domainsSHA, err := aliases.portableDomainsSHA()
			if err != nil {
				return nil, err
			}
			return model.Config{"state": "recycled", "request_id": request, "recycle_request_id": original, "domains_sha256": domainsSHA,
				"installed_revision": b.Installed.Revision, "manifest_sha256": b.Installed.Manifest, "config_hash": tomb,
				"sha256": receipt.SHA256, "bytes": receipt.Bytes, "created_at": receipt.Created.Format(time.RFC3339Nano)}, nil
		}
		if err := e.restoreLostSaaSManagedTree(ctx, archive, receipt, target, request, tomb, verify, emit); err != nil {
			return nil, err
		}
		emit("已从原加密备份恢复本站运行目录，入口仍处于回收状态")
		managed, err = os.OpenRoot(path)
	}
	if err != nil {
		return nil, err
	}
	defer managed.Close()
	var owner saasCandidateOwner
	var active saasManagedActive
	if saasLoad(managed, "owner.json", &owner) != nil || owner != b.Owner ||
		saasLoad(managed, "active.json", &active) != nil || active.Owner != owner ||
		active.Version != b.Installed || active.ConfigHash != b.Ingress || active.Certificate != target.Certificate {
		return nil, errSaaSConflict
	}
	if _, err := managed.Lstat("pending-ingress.json"); !errors.Is(err, os.ErrNotExist) {
		return nil, errSaaSConflict
	}
	aliases, err := saasActivationSecondaryRegistry(managed, owner, target.Domain)
	if err != nil || !aliases.matchesLifecycle(plans) || len(aliases.Registry.Items) != 0 && sourcePreflight && !sourceDomains {
		return nil, errors.Join(errSaaSConflict, err)
	}
	domainsSHA, err := aliases.portableDomainsSHA()
	if err != nil {
		return nil, err
	}
	if handoff && domainsSHA != p.String("saasSourceDomainsSHA") {
		return nil, errSaaSConflict
	}
	if sourceDomains && (domainsSHA == "" || !saasDigest.MatchString(p.String("saasExpectedArchive"))) {
		return nil, errSaaSConflict
	}
	b, err = e.saasBindBackupRegistry(ctx, managed, b, aliases, addresses)
	if err != nil {
		return nil, err
	}
	if recycle && !observe {
		if err := saasMkdir(managed, "lifecycle", 0700); err != nil {
			return nil, err
		}
	}
	lifecycleDir, err := managed.Lstat("lifecycle")
	if err != nil || !lifecycleDir.IsDir() || lifecycleDir.Mode().Perm() != 0700 {
		return nil, errSaaSConflict
	}
	root, err := managed.OpenRoot("lifecycle")
	if err != nil {
		return nil, err
	}
	defer root.Close()
	ingressDir, err := safePath(e.Root, filepath.Join("instances", target.Instance.ID, "conf", "sites"))
	if err != nil {
		return nil, err
	}
	ingress, err := os.OpenRoot(ingressDir)
	if err != nil {
		return nil, err
	}
	defer ingress.Close()

	name := "recycle-" + original + ".json"
	savedIngress := "recycle-" + original + ".conf"
	var current saasRecyclePointer
	if err := saasLoad(root, siteLifecycleCurrent, &current); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if current.Request != "" && current.Request != original {
		return nil, errSaaSConflict
	}
	var record saasRecycleRecord
	lookup := saasLoad(root, name, &record)
	if lookup == nil && (handoff || sourcePreflight) && len(record.Addresses) != 0 {
		if err := saasintegration.ValidateActivationAddresses(record.Addresses); err != nil {
			return nil, errSaaSConflict
		}
		for _, archived := range record.Addresses {
			if !slices.Contains(target.Addresses, archived.Unmap()) {
				return nil, errSaaSConflict
			}
		}
		target.Addresses = slices.Clone(record.Addresses)
	}
	tombstone, endpoints, err := e.saasLifecycleTombstones(target, addresses, aliases, marker)
	if err != nil {
		return nil, err
	}
	tombHash := saasHash(tombstone)
	if sourceDomains || handoff && domainsSHA != "" {
		if lookup != nil || record.Phase != "recycled" || current.Request != original || record.DomainsSHA != domainsSHA || len(record.Addresses) == 0 ||
			saasCheckLifecycleTombstone(p, tombHash, true) != nil || (sourceDomains && p.String("saasExpectedArchive") != record.Archive) {
			return nil, errSaaSConflict
		}
	}
	if !handoff && !sourcePreflight && (!recycle || observe) {
		if err := saasCheckLifecycleTombstone(p, tombHash, len(aliases.Registry.Items) != 0 && (!recycle || observe)); err != nil {
			return nil, err
		}
	}
	if lookup == nil {
		if record.Binding != b || record.Tombstone != tombHash || record.Domain != target.Domain ||
			record.Certificate != target.Certificate || !saasDigest.MatchString(record.Archive) ||
			record.DomainsSHA != "" && record.DomainsSHA != domainsSHA {
			return nil, errSaaSConflict
		}
	} else if !errors.Is(lookup, os.ErrNotExist) || current.Request != "" || !recycle || observe {
		return nil, errSaaSConflict
	}

	checkStopped := func(restoreCtx context.Context) error {
		return e.verifySaaSStoppedSite(restoreCtx, ref, p, b)
	}
	checkRecycled := func(probeCtx context.Context) error {
		return retrySaaSLifecycleProbe(probeCtx, func(ctx context.Context) error {
			return saasProbeRecycledSet(ctx, endpoints, marker)
		})
	}
	readOriginalIngress := func(root *os.Root, file string) ([]byte, error) {
		data, err := saasRead(root, file, 16<<20)
		if err != nil || !b.matchesIngress(data) {
			return nil, errors.Join(errSaaSConflict, err)
		}
		return data, nil
	}
	archive := func() (saasSiteBackupReceipt, error) {
		return e.sealSaaSSiteBackup(ctx, b, func() error { return checkStopped(ctx) })
	}
	report := func(state, hash string, receipt saasSiteBackupReceipt) model.Config {
		out := model.Config{"state": state, "request_id": request, "recycle_request_id": original,
			"installed_revision": b.Installed.Revision, "manifest_sha256": b.Installed.Manifest, "config_hash": hash,
			"sha256": receipt.SHA256, "bytes": receipt.Bytes, "created_at": receipt.Created.Format(time.RFC3339Nano)}
		if state == "recycled" {
			out["domains_sha256"] = domainsSHA
		}
		return out
	}
	validateArchive := func() (saasSiteBackupReceipt, error) {
		path, err := safePath(e.Root, filepath.Join("saas-site-backups", b.Owner.Resource))
		if err != nil {
			return saasSiteBackupReceipt{}, err
		}
		archives, err := os.OpenRoot(path)
		if err != nil {
			return saasSiteBackupReceipt{}, err
		}
		defer archives.Close()
		backup, err := readSaaSSiteBackup(ctx, archives, b)
		if err != nil || backup.SHA256 != record.Archive || ((!recycle || handoff) && backup.SHA256 != p.String("saasArchiveSHA")) {
			return saasSiteBackupReceipt{}, errors.Join(errSaaSConflict, err)
		}
		return backup, nil
	}

	// Do not create a durable operation with a foreign or drifted unit.
	stage = "verify_runtime_units"
	services, err := e.saasOwnedRuntimeServices(ctx, managed, b)
	if err != nil {
		return nil, err
	}

	if recycle && lookup != nil {
		stage = "verify_stopped_site"
		if err := checkStopped(ctx); err != nil {
			return nil, err
		}
		prev, err := readOriginalIngress(ingress, ref.ID+".conf")
		if err != nil {
			return nil, err
		}
		stage = "seal_site_archive"
		backup, err := archive()
		if err != nil {
			return nil, err
		}
		if err := saasStoreIngressProof(root, savedIngress, prev); err != nil {
			return nil, err
		}
		record = saasRecycleRecord{Binding: b, Archive: backup.SHA256, Domain: target.Domain,
			Certificate: target.Certificate, Tombstone: tombHash, Phase: "recycling", Addresses: slices.Clone(target.Addresses),
			DomainsSHA: domainsSHA}
		if err := saasJSON(root, name, record); err != nil {
			return nil, err
		}
	}
	if recycle && record.Phase == "recycling" && current.Request == "" && !observe {
		// The record can exist without its pointer only before any ingress
		// change. Prove that boundary before reattaching it after a crash.
		if err := checkStopped(ctx); err != nil {
			return nil, err
		}
		if err := saasJSON(root, siteLifecycleCurrent, saasRecyclePointer{original}); err != nil {
			return nil, err
		}
		current.Request = original
	}
	stage = "validate_site_archive"
	backup, err := validateArchive()
	if err != nil {
		return nil, err
	}

	proveDisabled := func(ctx context.Context) error {
		if _, err := readOriginalIngress(ingress, ref.ID+".conf"); err != nil {
			return err
		}
		return checkStopped(ctx)
	}
	proveRecycled := func(ctx context.Context) error {
		if data, err := saasRead(ingress, ref.ID+".conf", 16<<20); err != nil || saasHash(data) != tombHash {
			return errors.Join(errSaaSConflict, err)
		}
		return checkRecycled(ctx)
	}
	if !handoff && recycle && record.Phase == "recycle_rolled_back" {
		if err := proveDisabled(ctx); err != nil {
			return nil, err
		}
		if !observe && current.Request == original {
			if err := saasFinishManagedSwitch(root, siteLifecycleCurrent); err != nil {
				return nil, err
			}
		}
		return report("rolled_back", b.Ingress, backup), nil
	}
	if !recycle && record.Phase == "restored" && record.Restore == request {
		if err := proveDisabled(ctx); err != nil {
			return nil, err
		}
		if !observe && current.Request == original {
			if err := saasFinishManagedSwitch(root, siteLifecycleCurrent); err != nil {
				return nil, err
			}
		}
		return report("restored", b.Ingress, backup), nil
	}
	if current.Request != original {
		return nil, errSaaSConflict
	}
	if recycle && record.Phase == "recycled" {
		if deleting {
			stage = "remove_retired_ingress"
			local := target.Site.Config
			if len(endpoints) != 1 || p.String("saasExpectedArchive") != backup.SHA256 || p.String("saasExpectedTombstone") != tombHash ||
				ref.Config.String("databaseId") != "" || ref.Config.Bool("saasMySQLMessages") ||
				local.String("databaseId") != "" || local.Bool("saasMySQLMessages") {
				return nil, errSaaSConflict
			}
			return e.deleteRetiredSaaSIngress(ctx, root, ingress, target, services, record, proveRecycled, emit)
		}
		if retiring {
			return e.saasRetireHandoffSource(ctx, op, control, managed, ingress, target, endpoints, services, b, backup, tombHash, proveRecycled, emit)
		}
		if err := proveRecycled(ctx); err != nil {
			return nil, err
		}
		if err := saasVerifySuspendedServices(ctx, services); err != nil {
			return nil, err
		}
		if handoff {
			result, err := e.saasSealSourceHandoff(ctx, op, control, managed, services, b, backup, tombHash, proveRecycled)
			if err == nil && op.Name == saasSourceHandoffSeal {
				emit(saasSourceHandoffCommitted)
			}
			return result, err
		}
		out := report("recycled", tombHash, backup)
		if sourceDomains {
			local, err := e.load(ref.ID)
			binding := ref.Config.String("databaseId")
			if err != nil || local.Config.String("databaseId") != binding ||
				local.Config.Bool("saasMySQLMessages") != ref.Config.Bool("saasMySQLMessages") {
				return nil, errors.Join(errSaaSConflict, err)
			}
			out["domains"] = aliases.portableDomains()
			switch {
			case saasID.MatchString(binding):
				out["database_binding"] = "dedicated"
			case binding == "" && !local.Config.Bool("saasMySQLMessages"):
				out["database_binding"] = "none"
			default:
				return nil, errSaaSConflict
			}
		}
		return out, nil
	}
	if handoff {
		return nil, errSaaSConflict
	}
	if !recycle && record.Phase == "recycled" && record.Restore == request {
		if err := proveRecycled(ctx); err != nil {
			return nil, err
		}
		if err := saasVerifySuspendedServices(ctx, services); err != nil {
			return nil, err
		}
		return report("rolled_back", tombHash, backup), nil
	}
	if observe {
		// Observation never boots services, reloads Nginx or advances the
		// journal. The task may continue the exact original write.
		return report("reconcile", "", backup), nil
	}

	prior, err := readOriginalIngress(root, savedIngress)
	if err != nil {
		return nil, err
	}
	parked := saasActivated{Revision: original, Manifest: tombHash}
	revived := saasActivated{Revision: request, Manifest: b.Installed.Manifest}
	switching := saasManagedChange{Resource: ref.ID, Instance: target.Instance.ID, Request: request,
		Old: b.Installed, New: parked, Before: saasHash(prior), After: tombHash}
	if recycle {
		if record.Phase != "recycling" {
			return nil, errSaaSConflict
		}
	} else {
		if record.Phase == "recycled" {
			if err := proveRecycled(ctx); err != nil {
				return nil, err
			}
			if err := saasVerifySuspendedServices(ctx, services); err != nil {
				return nil, err
			}
			if err := e.restoreMissingSaaSState(ctx, managed, services, b, backup); err != nil {
				return nil, err
			}
			record.Phase, record.Restore = "restoring", request
			if err := saasJSON(root, name, record); err != nil {
				return nil, err
			}
		} else if record.Phase != "restoring" || record.Restore != request {
			return nil, errSaaSConflict
		}
		// Check both possible exact disk states before starting the service.
		if data, err := saasRead(ingress, ref.ID+".conf", 16<<20); err != nil ||
			(saasHash(data) != tombHash && !b.matchesIngress(data)) {
			return nil, errSaaSConflict
		}
		if err := e.resumeSaaSSiteService(ctx, managed, services, b, target.Domain); err != nil {
			return nil, err
		}
		switching.Old, switching.New = parked, revived
		switching.Before, switching.After = tombHash, saasHash(prior)
		prior, tombstone = tombstone, prior
	}
	probe := func(ctx context.Context, revision saasActivated) error {
		if revision == parked {
			return checkRecycled(ctx)
		}
		// The original install revision and disabled policy never change.
		return retrySaaSLifecycleProbe(ctx, checkStopped)
	}
	// Lifecycle probes revalidate the release and every bound authority as
	// well as the socket. Give that complete proof time on slower disks.
	stage = "switch_ingress"
	state, err := e.saasSwitchManagedIngressWithProbeBudget(ctx, root, ingress, target.Instance, switching, prior, tombstone, 12*time.Second, probe, emit)
	if err != nil || (state != "active" && state != "rolled_back") {
		return report("reconcile", "", backup), errors.Join(errSaaSConflict, err)
	}
	stage = "commit_lifecycle"
	switch {
	case recycle && state == "active":
		if err := saasSuspendOwnedServices(ctx, services); err != nil {
			return report("reconcile", "", backup), err
		}
		record.Phase = "recycled"
	case !recycle && state == "rolled_back":
		if err := saasSuspendOwnedServices(ctx, services); err != nil {
			return report("reconcile", "", backup), err
		}
		record.Phase = "recycled"
	case recycle:
		record.Phase = "recycle_rolled_back"
	default:
		record.Phase = "restored"
	}
	if err := saasJSON(root, name, record); err != nil {
		return report("reconcile", "", backup), err
	}
	if record.Phase == "restored" || record.Phase == "recycle_rolled_back" {
		if err := saasFinishManagedSwitch(root, siteLifecycleCurrent); err != nil {
			return report("reconcile", "", backup), err
		}
	}
	hash := tombHash
	if record.Phase != "recycled" {
		hash = b.Ingress
	}
	if state == "rolled_back" {
		return report(state, hash, backup), nil
	}
	return report(record.Phase, hash, backup), nil
}

func (e *Engine) verifyLostSaaSManagedEntry(ctx context.Context, b saasSiteBackupBinding, endpoints []saasManagedTarget, marker, tomb string) error {
	if len(endpoints) == 0 || endpoints[0].Instance.ID != b.Instance || endpoints[0].Site.ID != b.Owner.Resource {
		return errSaaSConflict
	}
	path, err := safePath(e.Root, filepath.Join("instances", b.Instance, "conf", "sites"))
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	defer root.Close()
	data, err := saasRead(root, b.Owner.Resource+".conf", 16<<20)
	if err != nil || saasHash(data) != tomb {
		return errors.Join(errSaaSConflict, err)
	}
	return retrySaaSLifecycleProbe(ctx, func(ctx context.Context) error {
		return saasProbeRecycledSet(ctx, endpoints, marker)
	})
}

func saasRecycleConfig(t saasManagedTarget, marker string) ([]byte, error) {
	if !logic.Domain.MatchString(t.Domain) || !saasSafeAbs(t.CertDir) || !saasDigest.MatchString(marker) {
		return nil, errSaaSConflict
	}
	if t.Instance.Config.String("software") == "caddy" {
		return saasCaddyStoppedIngress(t.Domain, filepath.Join(t.CertDir, "cert"), "", "X-OpsView-Recycle", marker, 410), nil
	}
	var data []byte
	for _, port := range []int{80, 443} {
		tls := ""
		if port == 443 {
			tls = " ssl"
		}
		data = fmt.Appendf(data, "server { listen %d%s; ", port, tls)
		if slices.ContainsFunc(t.Addresses, netip.Addr.Is6) {
			data = fmt.Appendf(data, "listen [::]:%d%s; ", port, tls)
		}
		data = fmt.Appendf(data, "server_name %s;\n", t.Domain)
		if tls != "" {
			data = fmt.Appendf(data, "ssl_certificate %s/cert/fullchain.pem; ssl_certificate_key %s/cert/key.pem; ssl_protocols TLSv1.2 TLSv1.3;\n", t.CertDir, t.CertDir)
		}
		host, _ := saasIngressAuthority(t.Domain, port, port)
		data = fmt.Appendf(data, "if ($http_host !~* \"^%s$\") { return 404; }\nif ($host != %s) { return 404; }\n", host, t.Domain)
		data = fmt.Appendf(data, "add_header Cache-Control no-store always; add_header X-OpsView-Recycle %s always;\nreturn 410; }\n", marker)
	}
	return data, nil
}

func retrySaaSLifecycleProbe(ctx context.Context, probe func(context.Context) error) error {
	for {
		err := probe(ctx)
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.Join(err, ctx.Err())
		case <-time.After(65 * time.Millisecond):
		}
	}
}

func saasProbeRecycled(ctx context.Context, t saasManagedTarget, marker string) error {
	long := &net.Dialer{}
	for _, ip := range t.Addresses {
		for _, scheme := range []string{"http", "https"} {
			transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return long.DialContext(ctx, network, net.JoinHostPort(ip.String(), "80"))
			}}
			client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			var err error
			closeProbe := transport.CloseIdleConnections
			if scheme == "https" {
				client, closeProbe, err = saasPinnedTLSProbe(t.Domain, ip, 443, t.Certificate, nil)
				if err != nil {
					return err
				}
			}
			err = func() error {
				defer closeProbe()
				for _, route := range []string{"/", "/__site/forms/0/17/challenge"} {
					req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+t.Domain+route, nil)
					if err != nil {
						return err
					}
					resp, err := client.Do(req)
					if err != nil {
						return err
					}
					resp.Body.Close()
					if resp.StatusCode != http.StatusGone || resp.Header.Get("X-OpsView-Recycle") != marker {
						return errSaaSConflict
					}
				}
				return nil
			}()
			if err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}
