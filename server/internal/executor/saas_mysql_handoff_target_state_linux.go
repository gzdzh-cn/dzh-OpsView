//go:build linux

package executor

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
)

func readSaaSMySQLTargetState(ctx context.Context, control *os.Root, q SaaSTargetHandoffBinding) (saasMySQLTargetStateReceipt, error) {
	var r saasMySQLTargetStateReceipt
	if !q.IsMySQL() || saasCheckManagedDir(control, saasMySQLTargetState, 0, 0, 0700) != nil {
		return r, errSaaSConflict
	}
	if _, err := control.Lstat(saasTargetHandoffFinal); !errors.Is(err, os.ErrNotExist) {
		return r, errSaaSConflict
	}
	pack, err := control.OpenRoot(saasMySQLTargetState)
	if err != nil {
		return r, err
	}
	defer pack.Close()
	if saasLoad(pack, "receipt.json", &r) != nil || r.verify(ctx, pack, q) != nil {
		return saasMySQLTargetStateReceipt{}, errSaaSConflict
	}
	return r, nil
}

func mysqlTargetHoldBinding(q SaaSTargetHandoffBinding) saasMySQLHandoffHoldBinding {
	return saasMySQLHandoffHoldBinding{Target: saasMySQLTargetKey(q), SiteResource: q.Resource, SiteRevision: q.Version,
		Database: q.Database, DatabaseVersion: q.DatabaseVersion, Signature: q.MySQL.Signature}
}

// The prepared entrance may already have started switching after a crash.
// Recognize only the exact journal for this request, with HTTPS still closed.
// An unrelated managed workspace or replacement virtual host is ineligible.
func (e *Engine) verifyMySQLTargetActivationClosed(ctx context.Context, target saasManagedTarget, q SaaSTargetHandoffBinding,
	key saasintegration.ActivationKey, spec saasintegration.ActivationSpec) error {
	raw, err := os.OpenRoot(e.Root)
	if err != nil {
		return err
	}
	defer raw.Close()
	conf, err := saasRead(raw, filepath.Join("instances", target.Instance.ID, "conf", "sites", q.Resource+".conf"), 16<<20)
	if err != nil {
		return err
	}
	digest := saasHash(conf)
	priorPath := filepath.Join("saas-managed", q.Resource)
	ownedPath := filepath.Join(priorPath, "requests", key.Request+".json")
	var owned saasManagedActive
	err = saasLoad(raw, ownedPath, &owned)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if digest != q.Ingress {
			return errSaaSConflict
		}
	case err != nil:
		return err
	default:
		if owned.Owner != (saasCandidateOwner{Node: key.Node, Principal: key.Principal, Site: key.Site, Resource: q.Resource}) ||
			owned.Spec != spec || owned.Version != (saasActivated{Revision: key.Request, Manifest: spec.Manifest}) ||
			owned.Domain != target.Domain || owned.Certificate != target.Certificate || !saasDigest.MatchString(owned.ConfigHash) {
			return errSaaSConflict
		}
		if digest != q.Ingress {
			change := saasManagedChange{Resource: q.Resource, Instance: target.Instance.ID, Request: key.Request,
				New: owned.Version, Before: q.Ingress, After: owned.ConfigHash}
			if digest != change.After {
				return errSaaSConflict
			}
			var journal saasManagedJournal
			if err := saasLoad(raw, filepath.Join(priorPath, "pending-ingress.json"), &journal); errors.Is(err, os.ErrNotExist) {
				if err := saasLoad(raw, filepath.Join(priorPath, "switches", key.Request+".json"), &journal); err != nil || journal.Phase != "active" {
					return errSaaSConflict
				}
			} else if err != nil || journal.Phase != "switching" && journal.Phase != "restoring" {
				return errSaaSConflict
			}
			if journal.Change != change {
				return errSaaSConflict
			}
		}
	}
	probe, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if owned.Version.Revision == "" {
		if err := probeSaaSDisabled(probe, target.Instance, target.Domain); err != nil {
			return err
		}
	}
	return saasProbeManagedDisabledHTTPS(probe, target.Domain, target.Addresses, target.Certificate)
}

func (e *Engine) installMySQLTargetForActivation(ctx context.Context, control *os.Root, target saasManagedTarget,
	q SaaSTargetHandoffBinding, key saasintegration.ActivationKey, spec saasintegration.ActivationSpec, log func(string)) (saasMySQLTargetStateReceipt, error) {
	if !q.ForActivation(key, target.Site.ID, spec) {
		return saasMySQLTargetStateReceipt{}, errSaaSConflict
	}
	return e.installMySQLTargetWithFence(ctx, control, target.Site, q, key, func() error {
		return e.verifyMySQLTargetActivationClosed(ctx, target, q, key, spec)
	}, log)
}

func (e *Engine) installMySQLTargetWithFence(ctx context.Context, control *os.Root, site model.Resource, q SaaSTargetHandoffBinding,
	key saasintegration.ActivationKey, closed func() error, log func(string)) (saasMySQLTargetStateReceipt, error) {
	var none saasMySQLTargetStateReceipt
	if !q.IsMySQL() || !q.For(key, site.ID) || closed == nil {
		return none, errSaaSConflict
	}
	packet, err := readSaaSMySQLTargetState(ctx, control, q)
	if err != nil {
		return none, err
	}
	var hold saasMySQLHandoffHoldReceipt
	if saasLoad(control, saasMySQLHandoffHold, &hold) != nil || hold.Binding != mysqlTargetHoldBinding(q) ||
		hold.Staged.Content != q.MySQL.Database.Content {
		return none, errSaaSConflict
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	db, err := e.load(q.Database)
	if err != nil || db.Config.String("instanceId") != q.MySQL.Database.TargetServer ||
		site.Config.String("saasMySQLTargetRequest") != key.Request || db.Config.String("saasMySQLTargetRequest") != key.Request ||
		site.Config.Bool("saasMySQLMessages") != q.MySQL.Database.Messages {
		return none, errSaaSConflict
	}
	// The hold records panel revisions, while the executor's stored resource
	// can still carry its creation revision after an edit or certificate job.
	// Keep the verified native identity and configuration, as staging does,
	// and compare the hold using the activation's already verified revisions.
	site.Revision, db.Revision = q.Version, q.DatabaseVersion
	if err := e.installSaaSMySQLHandoffTarget(ctx, key, site, db, control, true, closed, log); err != nil {
		return none, fmt.Errorf("install verified target database: %w", err)
	}
	return packet, nil
}

// Check the immutable installation record and the current dedicated binding.
// Compare frozen rows only before handoff is released to visitors. An
// ordinary later publish or verification must not undo committed messages.
func (e *Engine) verifyInstalledMySQLTarget(ctx context.Context, control *os.Root, site model.Resource, q SaaSTargetHandoffBinding, frozen bool) error {
	if !q.IsMySQL() || e.verifySaaSTargetSource(q) != nil || site.Config.String("databaseId") != q.Database ||
		site.Config.Bool("saasMySQLMessages") != q.MySQL.Database.Messages {
		return errSaaSConflict
	}
	var r saasMySQLHandoffInstallRecord
	desc := q.MySQL.Database
	if saasLoad(control, saasMySQLHandoffInstall, &r) != nil || r.Phase != "installed" ||
		r.Hold.Binding != mysqlTargetHoldBinding(q) || !saasID.MatchString(r.MarkerToken) || r.TableID == "" ||
		!r.Hold.Staged.valid() || r.Hold.Staged.Content != desc.Content || r.Hold.TargetServer.Instance != desc.TargetServer {
		return errSaaSConflict
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	ref, err := e.load(q.Database)
	if err != nil {
		return err
	}
	db, instance, ok := e.saasMySQLLocalDatabase(ref, q.Claim().Site)
	if !ok || instance.ID != desc.TargetServer || db.Config.Bool("saasMySQLMessages") != desc.Messages {
		return errSaaSConflict
	}
	if !frozen {
		return ctx.Err()
	}
	server, err := e.saasMySQLMigrationServer(ctx, instance, true)
	if err != nil || server != r.Hold.TargetServer ||
		e.saasMySQLIsolatedRecycle(ctx, instance, db) != nil {
		return errSaaSConflict
	}
	now, err := e.saasMySQLObserveRecycle(ctx, instance, db, q.Claim().Site)
	if err != nil || now != r.Hold.TargetAccount || now.Locked {
		return errSaaSConflict
	}
	snapshot, err := e.saasMySQLRecycleSnapshot(ctx, instance, db)
	if err != nil || snapshot != r.Hold.Staged {
		return errSaaSConflict
	}
	return ctx.Err()
}

func saasMySQLTargetKey(b SaaSTargetHandoffBinding) saasintegration.ActivationKey {
	a := b.MySQL
	return saasintegration.ActivationKey{Node: a.TargetNode, Principal: b.Principal, Site: a.Site, Request: a.TargetRequest}
}

func saasMySQLTargetStateMatches(b SaaSTargetHandoffBinding, site, db model.Resource, peer ed25519.PublicKey) bool {
	a := b.MySQL
	key := saasMySQLTargetKey(b)
	return b.IsMySQL() && b.For(key, site.ID) && b.Version == site.Revision && b.Database == db.ID && b.DatabaseVersion == db.Revision &&
		site.Config.String("configHash") == b.Ingress && db.Config.String("instanceId") == a.Database.TargetServer &&
		a.Verify(peer) && saasMySQLHandoffPrepared(key, site, db)
}

type saasMySQLTargetStateReceipt struct {
	Binding                                     SaaSTargetHandoffBinding
	CompanionSHA, RebuiltSHA, DatabaseSHA       string
	CompanionBytes, RebuiltBytes, DatabaseBytes int64
}

func (r saasMySQLTargetStateReceipt) verify(ctx context.Context, pack *os.Root, binding SaaSTargetHandoffBinding) error {
	if r.Binding != binding || !saasDigest.MatchString(r.RebuiltSHA) || r.RebuiltBytes <= 0 ||
		r.RebuiltBytes > saasruntime.MaxPortableSQLiteStateBytes || r.CompanionBytes <= r.RebuiltBytes ||
		r.DatabaseBytes <= binding.MySQL.Database.DumpBytes {
		return errSaaSConflict
	}
	for _, f := range []struct {
		name, sha string
		bytes     int64
	}{
		{saasTargetHandoffData, r.CompanionSHA, r.CompanionBytes},
		{saasMySQLHandoffCapture, r.DatabaseSHA, r.DatabaseBytes},
	} {
		digest, size, err := saasSiteArchiveDigest(ctx, pack, f.name)
		if err != nil || digest != f.sha || size != f.bytes {
			return errors.Join(errSaaSConflict, err)
		}
	}
	return ctx.Err()
}

// This is reachable only through the executor Unix socket. The panel
// provides the registered resource versions; no address or credentials are
// taken from the request. Do not report "missing" before checking the actual
// closed entrance and the approved source signing key.
func (e *Engine) receiveSaaSMySQLTargetOperation(ctx context.Context, q SaaSTargetHandoffBinding, in io.Reader) (SaaSTargetHandoffStage, error) {
	var none SaaSTargetHandoffStage
	if !q.Valid() || !q.IsMySQL() {
		return none, errSaaSConflict
	}
	peer, err := e.saasHandoffPeerKey(q.MySQL.SourceNode)
	if err != nil || !q.MySQL.Verify(peer) {
		return none, errSaaSConflict
	}
	verifyClosed := func() error { return e.verifySaaSTargetPrepared(ctx, q) }
	e.siteMu.Lock()
	err = verifyClosed()
	site, siteErr := e.load(q.Resource)
	db, dbErr := e.load(q.Database)
	e.siteMu.Unlock()
	if err != nil || siteErr != nil || dbErr != nil {
		return none, errors.Join(errSaaSConflict, err, siteErr, dbErr)
	}
	// These are panel revisions; observed local ingress bytes and the
	// private runtime account prove the executor registration separately.
	site.Revision, db.Revision = q.Version, q.DatabaseVersion
	if _, _, err := e.stageSaaSMySQLTargetState(ctx, q, site, db, peer, in, verifyClosed); err != nil {
		return none, err
	}
	return q.Stage(), nil
}

// Hold only the per-site receive lock during network I/O. Recheck the
// original ingress before publishing the private packet and before staging
// the database. A lost response can recheck the same files and database
// hold without accepting any new bytes or moving live tables.
func (e *Engine) stageSaaSMySQLTargetState(ctx context.Context, b SaaSTargetHandoffBinding, site, db model.Resource,
	peer ed25519.PublicKey, source io.Reader, verifyStopped func() error) (saasMySQLTargetStateReceipt, saasMySQLHandoffHoldReceipt, error) {
	var receipt saasMySQLTargetStateReceipt
	var hold saasMySQLHandoffHoldReceipt
	if !saasMySQLTargetStateMatches(b, site, db, peer) || verifyStopped == nil {
		return receipt, hold, errSaaSConflict
	}
	receive, release, err := e.lockSaaSTargetReceive(ctx, b.Resource, source != nil)
	if errors.Is(err, os.ErrNotExist) {
		return receipt, hold, saasintegration.ErrActivationMissing
	}
	if err != nil {
		return receipt, hold, err
	}
	defer release()
	withStopped := func(run func(*os.Root) error) error {
		e.siteMu.Lock()
		defer e.siteMu.Unlock()
		control, closeControl, err := e.lockSaaSHandoff(ctx, b.Resource, source != nil)
		if errors.Is(err, os.ErrNotExist) {
			return saasintegration.ErrActivationMissing
		}
		if err != nil {
			return err
		}
		defer closeControl()
		parent, parentErr := receive.Stat(".")
		current, currentErr := control.Stat(".")
		if parentErr != nil || currentErr != nil || !os.SameFile(parent, current) {
			return errSaaSConflict
		}
		if err := verifyStopped(); err != nil {
			return err
		}
		// A separate protocol must never replace already staged SQLite state.
		if _, err := control.Lstat(saasTargetHandoffFinal); !errors.Is(err, os.ErrNotExist) {
			return errSaaSConflict
		}
		return run(control)
	}
	if err := withStopped(func(control *os.Root) error {
		return saasCheckManagedDir(control, saasMySQLTargetState, 0, 0, 0700)
	}); errors.Is(err, os.ErrNotExist) {
		if source == nil {
			return receipt, hold, saasintegration.ErrActivationMissing
		}
		if err := e.storeSaaSMySQLTargetState(ctx, receive, b, peer, source, func(stage *os.Root) error {
			return withStopped(func(control *os.Root) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				if err := renameFileEntry(stage, "package", control, saasMySQLTargetState, true); err != nil {
					return err
				}
				return errors.Join(saasSyncDir(stage, "."), saasSyncDir(control, "."))
			})
		}); err != nil {
			return receipt, hold, err
		}
	} else if err != nil {
		return receipt, hold, err
	}
	err = withStopped(func(control *os.Root) error {
		pack, err := control.OpenRoot(saasMySQLTargetState)
		if err != nil {
			return err
		}
		defer pack.Close()
		if saasLoad(pack, "receipt.json", &receipt) != nil || receipt.verify(ctx, pack, b) != nil {
			return errSaaSConflict
		}
		vault, err := e.saasTargetHandoffVault(false)
		if err != nil {
			return err
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		hold, err = e.holdSaaSMySQLHandoffTarget(ctx, saasMySQLTargetKey(b), b.MySQL, peer, site, db, control, pack, vault, source != nil, verifyStopped)
		return err
	})
	if err != nil {
		return saasMySQLTargetStateReceipt{}, saasMySQLHandoffHoldReceipt{}, err
	}
	return receipt, hold, nil
}

func (e *Engine) storeSaaSMySQLTargetState(ctx context.Context, control *os.Root, b SaaSTargetHandoffBinding,
	peer ed25519.PublicKey, source io.Reader, commit func(*os.Root) error) error {
	size := uint64(b.MySQL.Database.DumpBytes) + 3*uint64(b.MySQL.Payload.Bytes)
	disk := saasintegration.AvailableDisk(control.Name())
	if disk == nil || *disk < (128<<20)+size {
		return fmt.Errorf("insufficient private MySQL handoff staging space: %w", errSaaSConflict)
	}
	staging := ".mysql-receive-" + b.MySQL.TargetRequest
	if err := clearSaaSTargetReceive(control, staging, b); err != nil {
		return err
	}
	if err := control.Mkdir(staging, 0700); err != nil {
		return err
	}
	defer func() { _ = clearSaaSTargetReceive(control, staging, b) }()
	stage, err := control.OpenRoot(staging)
	if err != nil {
		return err
	}
	defer stage.Close()
	if err := saasJSON(stage, "binding.json", b); err != nil {
		return err
	}
	vault, err := e.saasTargetHandoffVault(true)
	if err != nil {
		return err
	}
	if err := receiveSaaSMySQLHandoff(ctx, saasMySQLTargetKey(b), b.MySQL, peer, stage, vault, source); err != nil {
		return err
	}
	if err := stage.Mkdir("rebuilt", 0700); err != nil {
		return err
	}
	desc := b.MySQL.Payload
	if err := saasruntime.PreparePortableSQLiteRestore(ctx, filepath.Join(stage.Name(), saasMySQLHandoffCompanion), filepath.Join(stage.Name(), "rebuilt"), b.MySQL.Site, desc); err != nil {
		return errSaaSConflict
	}
	if err := stage.Mkdir("package", 0700); err != nil {
		return err
	}
	pack, err := stage.OpenRoot("package")
	if err != nil {
		return err
	}
	defer pack.Close()
	const restored = "rebuilt/messages.sqlite"
	r := saasMySQLTargetStateReceipt{Binding: b}
	r.RebuiltSHA, r.RebuiltBytes, err = saasSiteArchiveDigest(ctx, stage, restored)
	if err != nil {
		return err
	}
	if err := encryptBackup(vault, filepath.Join(stage.Name(), restored), filepath.Join(pack.Name(), saasTargetHandoffData)); err != nil {
		return err
	}
	if err := renameFileEntry(stage, saasMySQLHandoffCapture, pack, saasMySQLHandoffCapture, true); err != nil {
		return err
	}
	r.DatabaseSHA, r.DatabaseBytes, err = saasSiteArchiveDigest(ctx, pack, saasMySQLHandoffCapture)
	if err != nil {
		return err
	}
	r.CompanionSHA, r.CompanionBytes, err = saasSiteArchiveDigest(ctx, pack, saasTargetHandoffData)
	if err != nil {
		return err
	}
	if err := r.verify(ctx, pack, b); err != nil {
		return err
	}
	if err := saasJSON(pack, "receipt.json", r); err != nil {
		return err
	}
	return commit(stage)
}
