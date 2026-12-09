//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
)

const saasSourceRetirementJournal = "source-retirement.json"
const saasSourceRetirementUnmounted = "source handoff ingress removed; awaiting worker drain"

type saasSourceRetirementBinding struct {
	Seal                            saasSourceHandoffBinding
	Payload, TargetTask, TargetHold string
	TargetVersion                   int
	MySQLContent                    string                          `json:",omitempty"`
	TargetPolicy                    int                             `json:",omitempty"`
	Domain                          api.TargetDomainRuntimeEvidence `json:",omitzero"`
}

type saasSourceRetirementRecord struct {
	Binding   saasSourceRetirementBinding
	RetiredAt time.Time
}

// Retire the source's real ingress, not merely its management association.
// The caller has checked the original sealed recycle, archive, certificate
// and resource. A different activation cannot reuse this retirement intent.
// The original archives and disabled private tree remain for recovery/audit.
func (e *Engine) saasRetireHandoffSource(ctx context.Context, op model.Operation, control, managed, ingress *os.Root,
	target saasManagedTarget, endpoints []saasManagedTarget, services []saasService, source saasSiteBackupBinding, archive saasSiteBackupReceipt,
	tombstone string, proveRecycled func(context.Context) error, emit func(string)) (model.Config, error) {
	p := op.Params
	want := saasSourceRetirementBinding{
		Seal: saasSourceHandoffBinding{Source: source, Request: p.String("saasRequest"), Target: p.String("saasTargetNode"),
			TargetRequest: p.String("saasTargetRequest"), Archive: archive.SHA256, Tombstone: tombstone, MySQL: api.SourceMySQLBinding(p), DomainsSHA: p.String("saasSourceDomainsSHA")},
		Payload: p.String("saasRetirePayload"), TargetTask: p.String("saasRetireTargetTask"), TargetHold: p.String("saasRetireTargetHold"),
		TargetVersion: p.Int("saasRetireTargetVersion"), MySQLContent: p.String("saasRetireMySQLContent"), TargetPolicy: p.Int("saasRetireTargetPolicy"),
	}
	var saved saasSourceRetirementRecord
	observe := op.Name == saasSourceRetireObserve
	journalErr := saasLoad(control, saasSourceRetirementJournal, &saved)
	var live api.TargetDomainRuntimeAttestation
	group := want.Seal.DomainsSHA != ""
	if group && !observe {
		raw, err := json.Marshal(p["saasRetireDomainAttestation"])
		if err != nil || len(raw) > 4096 || json.Unmarshal(raw, &live) != nil {
			return nil, errSaaSConflict
		}
		want.Domain = live.TargetDomainRuntimeEvidence
	} else if p["saasRetireDomainAttestation"] != nil {
		return nil, errSaaSConflict
	}

	if observe {
		if errors.Is(journalErr, os.ErrNotExist) {
			return model.Config{"state": "missing"}, nil
		}
		if journalErr != nil {
			return nil, journalErr
		}
		if saved.Binding.Seal != want.Seal {
			return nil, errSaaSConflict
		}
		want = saved.Binding
	}
	claim := want.Seal.MySQL
	hasMySQL := claim != (api.MySQLHandoffSourceBinding{})
	key := api.ActivationKey{Node: source.Owner.Node, Principal: source.Owner.Principal, Site: source.Owner.Site, Request: want.Seal.Request}
	spec := api.SourceRetirementSpec{TargetNode: want.Seal.Target, TargetRequest: want.Seal.TargetRequest, TargetTask: want.TargetTask, TargetHold: want.TargetHold,
		TargetVersion: want.TargetVersion, AccessMode: "disabled", Manifest: source.Installed.Manifest, Payload: want.Payload,
		MySQLContent: want.MySQLContent, TargetPolicy: want.TargetPolicy, Domain: want.Domain}
	if !spec.Valid(key) || group != (want.Domain != (api.TargetDomainRuntimeEvidence{})) || (len(endpoints) > 1) != group || p.String("saasExpectedTombstone") != tombstone ||
		op.Resource.Config.String("databaseId") != claim.Database || op.Resource.Config.Bool("saasMySQLMessages") != claim.Messages ||
		hasMySQL != (want.MySQLContent != "") || hasMySQL && !claim.Valid() {
		return nil, errSaaSConflict
	}
	local, err := e.load(source.Owner.Resource)
	if err != nil || local.Config.String("databaseId") != claim.Database || local.Config.Bool("saasMySQLMessages") != claim.Messages {
		return nil, errSaaSConflict
	}
	sealed, err := readSaaSSourceHandoff(ctx, control, want.Seal)
	if err != nil || sealed.Payload.SHA256 != want.Payload {
		return nil, errors.Join(errSaaSConflict, err)
	}
	if group && want.Domain.Source != sealed.claim() {
		return nil, errSaaSConflict
	}
	checkTargetProof := func() error {
		if !group || observe {
			return ctx.Err()
		}
		pin, err := e.saasHandoffPeerKey(want.Seal.Target)
		if err != nil || !live.Verify(pin, time.Now()) || live.TargetDomainRuntimeEvidence != want.Domain {
			return errSaaSConflict
		}
		return ctx.Err()
	}
	if err := checkTargetProof(); err != nil {
		return nil, err
	}
	privatelyStopped := func() error {
		if err := saasVerifySuspendedServices(ctx, services); err != nil {
			return err
		}
		for _, service := range services {
			conn, err := (&net.Dialer{}).DialContext(ctx, "unix", service.socket())
			if err == nil {
				conn.Close()
				return errSaaSConflict
			}
			if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ECONNREFUSED) {
				return errors.Join(errSaaSConflict, err)
			}
			if service.Manifest == source.Installed.Manifest {
				if err := saasHandoffRelay(ctx, source.Owner.Resource, managed.Name(), service, false); err != nil {
					return err
				}
			}
		}
		return ctx.Err()
	}
	proveFrozen := func() error {
		if !hasMySQL {
			return privatelyStopped()
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		db, err := e.load(claim.Database)
		if err != nil || db.Config.String("instanceId") != claim.Instance || db.Name != p.String("saasSourceDatabaseName") ||
			db.Config.Bool("saasMySQLMessages") != claim.Messages {
			return errSaaSConflict
		}
		db.Revision = claim.Version
		if err := e.fenceSaaSMySQLHandoff(ctx, key, want.Seal.Target, want.Seal.TargetRequest, claim.TargetInstance, db, control, false, privatelyStopped); err != nil {
			return err
		}
		proof, err := e.readSaaSMySQLSourceSeal(ctx, control, sealed)
		if err != nil || proof == nil || proof.Database.Content != want.MySQLContent {
			return errors.Join(errSaaSConflict, err)
		}
		_, inst, ok := e.saasMySQLLocalDatabase(db, source.Owner.Site)
		if !ok {
			return errSaaSConflict
		}
		current, err := e.saasMySQLRecycleSnapshot(ctx, inst, db)
		if err != nil || current.Content != proof.Database.Content || current.Identity != proof.Database.Identity {
			return errors.Join(errSaaSConflict, err)
		}
		return ctx.Err()
	}
	if err := proveFrozen(); err != nil {
		return nil, err
	}
	switch {
	case journalErr == nil:
		if saved.Binding != want {
			return nil, errSaaSConflict
		}
	case !observe && errors.Is(journalErr, os.ErrNotExist):
		if err := proveRecycled(ctx); err != nil {
			return nil, err
		}
		saved.Binding = want
		if err := saasJSON(control, saasSourceRetirementJournal, saved); err != nil {
			return nil, err
		}
	default:
		return nil, journalErr
	}
	name := source.Owner.Resource + ".conf"
	blocked := []string{managed.Name(), "/" + name}
	for _, entry := range endpoints {
		blocked = append(blocked, entry.Domain, entry.CertDir)
	}
	for _, service := range services {
		blocked = append(blocked, service.SockDir)
	}
	verifyGone := func() error {
		if _, err := ingress.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return errSaaSConflict
		}
		if err := proveFrozen(); err != nil {
			return err
		}
		if err := e.saasWebReclaimSafe(ctx, target.Instance, blocked); err != nil {
			return err
		}
		if target.Instance.Config.String("software") == "caddy" {
			return saasCheckRetiredSourceSockets(ctx, endpoints, source.Owner.Resource, source.Request)
		}
		if _, err := saasNginxProcesses(ctx, filepath.Join(e.Root, "instances", target.Instance.ID)); err != nil {
			return err
		}
		if group {
			return saasCheckRetiredSourceSockets(ctx, endpoints, source.Owner.Resource, source.Request)
		}
		return nil
	}
	result := model.Config{
		"state": "reconcile", "node_id": source.Owner.Node, "site_id": source.Owner.Site,
		"request_id": want.Seal.Request, "target_node_id": want.Seal.Target, "target_request_id": want.Seal.TargetRequest,
		"archive_sha256": archive.SHA256, "entrance_sha256": tombstone, "payload_sha256": want.Payload,
		"manifest_sha256": source.Installed.Manifest, "target_task_id": want.TargetTask, "target_hold_id": want.TargetHold,
		"target_resource_version": want.TargetVersion, "target_access_mode": "disabled",
	}
	if hasMySQL || group {
		result["target_access_policy_version"] = want.TargetPolicy
	}
	if hasMySQL {
		result["mysql_content_sha256"] = want.MySQLContent
	}
	if group {
		result["domain_installation"] = want.Domain
	}
	if saved.RetiredAt.IsZero() {
		if observe {
			return result, nil
		}
		data, err := saasConfigRead(ingress, name)
		if err != nil || len(data) > 0 && saasHash(data) != tombstone {
			return nil, errors.Join(errSaaSConflict, err)
		}
		if len(data) > 0 {
			if err := proveRecycled(ctx); err != nil {
				return nil, err
			}
			if err := checkTargetProof(); err != nil {
				return nil, err
			}
			if err := saasRemoveConfig(ingress, name); err != nil {
				return nil, err
			}
			emit(saasSourceRetirementUnmounted)
		}
		// A missing file or a new response is insufficient. Reload and wait
		// for all previous workers, including ones still draining requests.
		if err := e.saasDrainReclaimWeb(ctx, target.Instance, blocked); err != nil {
			return nil, err
		}
		if err := verifyGone(); err != nil {
			return nil, err
		}
		saved.RetiredAt = time.Now().UTC()
		if err := saasJSON(control, saasSourceRetirementJournal, saved); err != nil {
			return nil, err
		}
	} else if err := verifyGone(); err != nil {
		return nil, err
	}
	result["state"] = "retired"
	result["retired_at"] = saved.RetiredAt.Format(time.RFC3339Nano)
	if group && observe {
		signer, err := e.openSaaSHandoffSigner(false)
		if err != nil {
			return nil, err
		}
		defer clear(signer)
		proof, err := want.Domain.SignSourceRetired(signer, saved.RetiredAt, time.Now())
		if err != nil {
			return nil, err
		}
		result["live_attestation"] = proof
	}
	return result, nil
}
