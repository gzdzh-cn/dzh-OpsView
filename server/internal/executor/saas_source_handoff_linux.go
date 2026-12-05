//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
	"opsview/internal/security"
)

const (
	saasHandoffFinal   = "sealed"
	saasHandoffSeal    = "receipt.json"
	saasHandoffPayload = "visitor-state.enc"
)

type saasSourceHandoffBinding struct {
	Source                                             saasSiteBackupBinding
	Request, Target, TargetRequest, Archive, Tombstone string
	MySQL                                              saasintegration.MySQLHandoffSourceBinding `json:",omitzero"`
	DomainsSHA                                         string                                    `json:",omitempty"`
}
type saasSourceHandoffReceipt struct {
	Binding     saasSourceHandoffBinding
	Payload     saasruntime.PortableSQLiteState
	CipherSHA   string
	CipherBytes int64
	SealedAt    time.Time
}

// This lock is shared by the worker and the separately invoked relay CLI.
// The site account cannot write in this directory, including its lock or receipt.
func (e *Engine) lockSaaSHandoff(ctx context.Context, resource string, create bool) (*os.Root, func(), error) {
	return e.openSaaSHandoffLock(ctx, resource, "lock", create, true)
}

func (e *Engine) lockSaaSTargetReceive(ctx context.Context, resource string, create bool) (*os.Root, func(), error) {
	return e.openSaaSHandoffLock(ctx, resource, "target-receive.lock", create, false)
}

func (e *Engine) openSaaSHandoffLock(ctx context.Context, resource, file string, create, wait bool) (*os.Root, func(), error) {
	if !saasID.MatchString(resource) || !saasSafeAbs(e.Root) {
		return nil, nil, errSaaSConflict
	}
	base, err := os.OpenRoot(e.Root)
	if err != nil {
		return nil, nil, err
	}
	defer base.Close()
	name := filepath.Join("saas-site-handoffs", resource)
	for _, dir := range []string{"saas-site-handoffs", name} {
		if create {
			if err := base.Mkdir(dir, 0700); err == nil {
				if err := saasSyncDir(base, filepath.Dir(dir)); err != nil {
					return nil, nil, err
				}
			} else if !errors.Is(err, os.ErrExist) {
				return nil, nil, err
			}
		}
		if err := saasCheckManagedDir(base, dir, 0, 0, 0700); err != nil {
			return nil, nil, err
		}
	}
	scoped, err := base.OpenRoot(name)
	if err != nil {
		return nil, nil, err
	}
	flags := unix.O_NOFOLLOW | unix.O_NONBLOCK
	if create {
		flags |= os.O_CREATE | os.O_RDWR
	}
	lock, err := scoped.OpenFile(file, flags, 0600)
	if err != nil {
		scoped.Close()
		return nil, nil, err
	}
	closeLock := func() { _ = lock.Close(); _ = scoped.Close() }
	var st unix.Stat_t
	if err := unix.Fstat(int(lock.Fd()), &st); err != nil || st.Mode != unix.S_IFREG|0600 ||
		st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 || st.Size != 0 {
		closeLock()
		return nil, nil, errSaaSConflict
	}
	for {
		if err := ctx.Err(); err != nil {
			closeLock()
			return nil, nil, err
		}
		if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err == nil {
			return scoped, closeLock, nil
		} else if !errors.Is(err, unix.EWOULDBLOCK) {
			closeLock()
			return nil, nil, err
		}
		if !wait {
			closeLock()
			return nil, nil, saasintegration.ErrActivationBusy
		}
		select {
		case <-ctx.Done():
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func saasHandoffOpen(root *os.Root) bool {
	for _, name := range []string{saasHandoffFinal, saasMySQLHandoffFence, saasMySQLHandoffFence + ".next"} {
		if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

func (e *Engine) saasSealSourceHandoff(ctx context.Context, op model.Operation, control, managed *os.Root, services []saasService,
	source saasSiteBackupBinding, backup saasSiteBackupReceipt, tombstone string, verifyEntrance func(context.Context) error) (model.Config, error) {
	p := op.Params
	key := saasSourceHandoffBinding{Source: source, Request: p.String("saasRequest"), Target: p.String("saasTargetNode"),
		TargetRequest: p.String("saasTargetRequest"), Archive: backup.SHA256, Tombstone: tombstone,
		MySQL: saasintegration.SourceMySQLBinding(p), DomainsSHA: p.String("saasSourceDomainsSHA")}
	if !saasID.MatchString(key.Target) || key.Target == source.Owner.Node || !saasID.MatchString(key.TargetRequest) ||
		key.TargetRequest == key.Request || key.TargetRequest == source.Request || key.TargetRequest == source.Installed.Revision ||
		p.String("saasExpectedTombstone") != tombstone {
		return nil, errSaaSConflict
	}
	local, err := e.load(source.Owner.Resource)
	if err != nil || local.Config.String("databaseId") != key.MySQL.Database || op.Resource.Config.String("databaseId") != key.MySQL.Database ||
		local.Config.Bool("saasMySQLMessages") != key.MySQL.Messages || op.Resource.Config.Bool("saasMySQLMessages") != key.MySQL.Messages {
		return nil, errSaaSConflict
	}
	mysql := key.MySQL != (saasintegration.MySQLHandoffSourceBinding{})
	var database model.Resource
	if mysql {
		if !key.MySQL.Valid() {
			return nil, errSaaSConflict
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		database, err = e.load(key.MySQL.Database)
		if err != nil || database.Config.String("instanceId") != key.MySQL.Instance ||
			database.Config.Bool("saasMySQLMessages") != key.MySQL.Messages || database.Name != p.String("saasSourceDatabaseName") {
			return nil, errSaaSConflict
		}
		// Note edits update the panel revision only. The panel binds that
		// revision; the fence separately proves the live account and server.
		database.Revision = key.MySQL.Version
	} else {
		for _, name := range []string{saasMySQLHandoffFence, saasMySQLHandoffFence + ".next"} {
			if _, err := control.Lstat(name); !errors.Is(err, os.ErrNotExist) {
				return nil, errSaaSConflict
			}
		}
	}
	var service saasService
	for _, candidate := range services {
		if candidate.Manifest == source.Installed.Manifest {
			service = candidate
			break
		}
	}
	if service.Manifest == "" || saasCheckManagedDir(managed, "state", service.UID, service.GID, 0700) != nil {
		return nil, errSaaSConflict
	}
	verify := func() error {
		if err := verifyEntrance(ctx); err != nil {
			return err
		}
		if err := saasVerifySuspendedServices(ctx, services); err != nil {
			return err
		}
		return saasHandoffRelay(ctx, source.Owner.Resource, managed.Name(), service, false)
	}
	write := op.Name == saasSourceHandoffSeal
	fence := func(mutate bool) error {
		if !mysql {
			return nil
		}
		owner := source.Owner
		return e.fenceSaaSMySQLHandoff(ctx, saasintegration.ActivationKey{Node: owner.Node, Principal: owner.Principal,
			Site: owner.Site, Request: key.Request}, key.Target, key.TargetRequest, key.MySQL.TargetInstance, database, control, mutate, verify)
	}
	if _, err := control.Lstat(saasHandoffFinal); !errors.Is(err, os.ErrNotExist) {
		rec, err := readSaaSSourceHandoff(ctx, control, key)
		if err != nil {
			return nil, err
		}
		if err := verify(); err != nil {
			return nil, err
		}
		if err := fence(false); err != nil {
			return nil, err
		}
		proof, err := e.readSaaSMySQLSourceSeal(ctx, control, rec)
		if err != nil {
			return nil, err
		}
		if write {
			if err := clearSaaSSourceCapture(control, key); err != nil {
				return nil, err
			}
		}
		return e.saasSourceHandoffResult(rec, proof)
	}
	if !write {
		return nil, os.ErrNotExist
	}
	// Resolve trust before suspending the relay or fencing MySQL. A
	// domain-bound request requires the key operators already exchanged.
	// Observing an existing seal must never recreate a lost signing key.
	signer, err := e.openSaaSHandoffSigner(key.DomainsSHA == "")
	if err != nil {
		return nil, err
	}
	defer clear(signer)
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		st, err := managed.Lstat("state/messages.sqlite" + suffix)
		if suffix != "" && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
			return nil, errSaaSConflict
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != uint32(service.UID) || owner.Gid != uint32(service.GID) || owner.Nlink != 1 {
			return nil, errSaaSConflict
		}
	}
	if err := saasHandoffRelay(ctx, source.Owner.Resource, managed.Name(), service, true); err != nil {
		return nil, fmt.Errorf("source relay suspension: %w", err)
	}
	if err := verify(); err != nil {
		return nil, err
	}
	if err := fence(true); err != nil {
		return nil, err
	}
	if err := clearSaaSSourceCapture(control, key); err != nil {
		return nil, err
	}
	staging := ".capture-" + key.Request
	if err := control.Mkdir(staging, 0700); err != nil {
		return nil, err
	}
	defer clearSaaSSourceCapture(control, key)
	stage, err := control.OpenRoot(staging)
	if err != nil {
		return nil, err
	}
	defer stage.Close()
	if err := saasJSON(stage, "binding.json", key); err != nil {
		return nil, err
	}
	stageDir := stage.Name()
	if err := stage.Mkdir("result", 0700); err != nil {
		return nil, err
	}
	if err := saasruntime.SnapshotState(ctx, filepath.Join(managed.Name(), "state"), stageDir, source.Owner.Site); err != nil {
		return nil, fmt.Errorf("source SQLite snapshot: %w", err)
	}
	desc, err := saasruntime.ExportPortableSQLiteState(ctx, filepath.Join(stageDir, "messages.sqlite"), stageDir, source.Owner.Site)
	if err != nil {
		return nil, fmt.Errorf("portable SQLite snapshot: %w", err)
	}
	result, err := stage.OpenRoot("result")
	if err != nil {
		return nil, err
	}
	defer result.Close()
	vault, err := e.saasHandoffVault()
	if err != nil {
		return nil, err
	}
	if err := encryptBackup(vault, filepath.Join(stageDir, saasruntime.PortableSQLiteStateFilename), filepath.Join(result.Name(), saasHandoffPayload)); err != nil {
		return nil, err
	}
	sum, size, err := saasSiteArchiveDigest(ctx, result, saasHandoffPayload)
	if err != nil {
		return nil, err
	}
	f, err := result.Open(saasHandoffPayload)
	if err != nil {
		return nil, err
	}
	plain := sha256.New()
	err = security.DecryptFileTo(vault, &contextReader{ctx: ctx, r: f}, plain)
	if err := errors.Join(err, f.Close()); err != nil || hex.EncodeToString(plain.Sum(nil)) != desc.SHA256 {
		return nil, errors.Join(errSaaSConflict, err)
	}
	if err := verify(); err != nil {
		return nil, err
	}
	rec := saasSourceHandoffReceipt{Binding: key, Payload: desc, CipherSHA: sum, CipherBytes: size, SealedAt: time.Now().UTC()}
	var proof *saasintegration.MySQLHandoffAttestation
	if mysql {
		db, err := e.captureSaaSMySQLHandoff(ctx, database, source.Owner.Site, key.MySQL.TargetInstance, key.MySQL.Messages, result, verify)
		if err != nil || !key.MySQL.Matches(db) {
			return nil, errors.Join(errSaaSConflict, err)
		}
		rec.SealedAt = time.Now().UTC()
		attestation, err := sealSaaSMySQLHandoffBundle(ctx, result, vault, saasintegration.MySQLHandoffClaim{
			HandoffClaim: rec.claim(), Format: saasintegration.MySQLHandoffFormat, Database: db,
		}, signer)
		if err != nil {
			return nil, err
		}
		proof = &attestation
		if err := fence(false); err != nil {
			return nil, err
		}
	}
	if err := saasJSON(result, saasHandoffSeal, rec); err != nil {
		return nil, err
	}
	// The package and the no-restore/no-relay fence publish together.
	if err := renameFileEntry(stage, "result", control, saasHandoffFinal, true); err != nil {
		return nil, err
	}
	if err := errors.Join(saasSyncDir(control, "."), saasSyncDir(stage, ".")); err != nil {
		return nil, err
	}
	return e.saasSourceHandoffResult(rec, proof)
}

// Retry may clean only the exact request's root-owned capture, never a
// whole private workspace or a package which has already been sealed.
func clearSaaSSourceCapture(root *os.Root, key saasSourceHandoffBinding) error {
	name := ".capture-" + key.Request
	st, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	path := filepath.Join(root.Name(), name)
	if err != nil || !st.IsDir() || saasCheckManagedDir(root, name, 0, 0, 0700) != nil || hasNestedMount(path) {
		return errSaaSConflict
	}
	var owner saasSourceHandoffBinding
	match := saasLoad(root, name+"/binding.json", &owner)
	if match == nil && owner != key {
		return errSaaSConflict
	}
	if match != nil {
		// An interruption before the binding was durably written may only
		// leave an empty directory or the matching JSON's temporary file.
		folder, err := root.Open(name)
		if err != nil {
			return err
		}
		items, err := folder.ReadDir(2)
		_ = folder.Close()
		if err != nil && !errors.Is(err, io.EOF) || len(items) > 1 {
			return errSaaSConflict
		}
		if len(items) == 1 {
			if items[0].Name() != "binding.json.next" ||
				saasLoad(root, name+"/binding.json.next", &owner) != nil || owner != key {
				return errSaaSConflict
			}
		}
	}
	if err := root.RemoveAll(name); err != nil {
		return err
	}
	return saasSyncDir(root, ".")
}

func readSaaSSourceHandoff(ctx context.Context, control *os.Root, want saasSourceHandoffBinding) (saasSourceHandoffReceipt, error) {
	var rec saasSourceHandoffReceipt
	if err := saasCheckManagedDir(control, saasHandoffFinal, 0, 0, 0700); err != nil {
		return rec, err
	}
	root, err := control.OpenRoot(saasHandoffFinal)
	if err != nil {
		return rec, err
	}
	defer root.Close()
	if saasLoad(root, saasHandoffSeal, &rec) != nil || rec.Binding != want || rec.SealedAt.IsZero() ||
		rec.Payload.Format != 1 || rec.Payload.Site != want.Source.Owner.Site || rec.Payload.Bytes < 1 ||
		!saasDigest.MatchString(rec.Payload.SHA256) || !saasDigest.MatchString(rec.CipherSHA) || rec.CipherBytes < 1 {
		return rec, errSaaSConflict
	}
	sha, n, err := saasSiteArchiveDigest(ctx, root, saasHandoffPayload)
	if err != nil || sha != rec.CipherSHA || n != rec.CipherBytes {
		return rec, errors.Join(errSaaSConflict, err)
	}
	return rec, nil
}

func (e *Engine) saasHandoffVault() (*security.Vault, error) {
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	st, err := root.Lstat("backup.key")
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
		return nil, errSaaSConflict
	}
	uid, gid, _ := fileOwner(st)
	if uid != 0 || gid != 0 {
		return nil, errSaaSConflict
	}
	key, err := saasRead(root, "backup.key", 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return security.VaultFromKey(key)
}

// A live status check revalidates both encrypted files against the signed
// claim. Merely finding a result directory is not evidence that it can be used.
func (e *Engine) readSaaSMySQLSourceSeal(ctx context.Context, control *os.Root, receipt saasSourceHandoffReceipt) (*saasintegration.MySQLHandoffAttestation, error) {
	if !receipt.Binding.MySQL.Valid() {
		return nil, nil
	}
	root, err := control.OpenRoot(saasHandoffFinal)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	var proof saasintegration.MySQLHandoffAttestation
	if saasLoad(root, saasMySQLHandoffManifest, &proof) != nil || proof.HandoffClaim != receipt.claim() ||
		!receipt.Binding.MySQL.Matches(proof.Database) {
		return nil, errSaaSConflict
	}
	vault, err := e.saasHandoffVault()
	if err != nil {
		return nil, err
	}
	key, err := e.openSaaSHandoffSigner(false)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	if !proof.Verify(key.Public().(ed25519.PublicKey)) {
		return nil, errSaaSConflict
	}
	if err := visitSaaSMySQLHandoffBundle(ctx, root, vault, proof.MySQLHandoffClaim, nil); err != nil {
		return nil, err
	}
	return &proof, nil
}

func (r saasSourceHandoffReceipt) claim() saasintegration.HandoffClaim {
	b := r.Binding
	return saasintegration.HandoffClaim{
		SourceNode: b.Source.Owner.Node, Site: b.Source.Owner.Site, SourceRequest: b.Request, TargetNode: b.Target, TargetRequest: b.TargetRequest,
		Recycle: b.Source.Request, Archive: b.Archive, Entrance: b.Tombstone, SourceVersion: b.Source.Version,
		Release: b.Source.Installed.Revision, Manifest: b.Source.Installed.Manifest, Payload: r.Payload,
		SealedAt: r.SealedAt.Format(time.RFC3339Nano), DomainsSHA: b.DomainsSHA,
	}
}

func (e *Engine) saasSourceHandoffResult(r saasSourceHandoffReceipt, proof *saasintegration.MySQLHandoffAttestation) (model.Config, error) {
	if r.Binding.MySQL.Valid() {
		if proof == nil || proof.HandoffClaim != r.claim() || !r.Binding.MySQL.Matches(proof.Database) {
			return nil, errSaaSConflict
		}
		wire, err := json.Marshal(proof)
		if err != nil {
			return nil, err
		}
		return model.Config{"state": "sealed", "mysql_attestation": string(wire)}, nil
	}
	claim := r.claim()
	key, err := e.openSaaSHandoffSigner(false)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	attestation, err := claim.Sign(key)
	if err != nil {
		return nil, err
	}
	return model.Config{"state": "sealed", "request_id": claim.SourceRequest, "node_id": claim.SourceNode,
		"site_id": claim.Site, "target_node_id": claim.TargetNode, "target_request_id": claim.TargetRequest,
		"recycle_request_id": claim.Recycle, "archive_sha256": claim.Archive, "entrance_sha256": claim.Entrance,
		"resource_version": claim.SourceVersion, "installed_revision": claim.Release, "manifest_sha256": claim.Manifest,
		"sqlite_format": r.Payload.Format, "sqlite_sha256": r.Payload.SHA256, "sqlite_bytes": r.Payload.Bytes,
		"sealed_at": claim.SealedAt, "signature": attestation.Signature, "domains_sha256": claim.DomainsSHA}, nil
}

// Do not stop a service with a foreign fragment, drop-in or unexpected bytes.
// The caller already holds the cross-process lock and verified the site's units.
func saasHandoffRelay(ctx context.Context, resource, directory string, service saasService, pause bool) error {
	unit := managedSaaSRelayUnit(resource)
	const fragments = "/etc/systemd/system"
	units, err := os.OpenRoot(fragments)
	if err != nil {
		return err
	}
	defer units.Close()
	data, err := saasRead(units, unit, 16<<10)
	missing := errors.Is(err, os.ErrNotExist)
	if !missing && (err != nil || !saasProtectedFile(filepath.Join(fragments, unit), false) ||
		!bytes.Equal(data, saasRelayUnitConfig(resource, directory, "", service.UID, service.GID))) {
		return errSaaSConflict
	}
	read := func() ([]string, error) {
		out, err := output(ctx, "systemctl", "show", "--property=FragmentPath,DropInPaths,LoadState,ActiveState,UnitFileState,MainPID", "--", unit)
		lines := strings.Split(strings.TrimSpace(out), "\n")
		if err != nil || len(lines) != 6 || !slices.Contains(lines, "DropInPaths=") {
			return nil, errSaaSConflict
		}
		return lines, nil
	}
	props, err := read()
	if err != nil {
		return err
	}
	inactive := func(p []string) bool {
		return slices.Contains(p, "ActiveState=inactive") && slices.Contains(p, "MainPID=0")
	}
	if missing {
		if !slices.Contains(props, "LoadState=not-found") || !slices.Contains(props, "FragmentPath=") || !inactive(props) {
			return errSaaSConflict
		}
		return nil
	}
	registered := func(p []string) bool {
		return slices.Contains(p, "LoadState=loaded") && slices.Contains(p, "FragmentPath="+filepath.Join(fragments, unit))
	}
	if !registered(props) {
		return errSaaSConflict
	}
	if !inactive(props) || !slices.Contains(props, "UnitFileState=disabled") {
		if !pause {
			return errSaaSConflict
		}
		if _, err := output(ctx, "systemctl", "disable", "--now", "--", unit); err != nil {
			return err
		}
		props, err = read()
		if err != nil || !registered(props) || !inactive(props) || !slices.Contains(props, "UnitFileState=disabled") {
			return errSaaSConflict
		}
	}
	return ctx.Err()
}
