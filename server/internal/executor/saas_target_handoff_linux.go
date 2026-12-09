//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"opsview/internal/logic"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
	"opsview/internal/security"
)

const saasTargetHandoffData = "payload.enc"

type saasTargetStageReceipt struct {
	Binding     SaaSTargetHandoffBinding
	CipherSHA   string
	CipherBytes int64
	StateSHA    string
	StateBytes  int64
}

func (e *Engine) handleSaaSTargetHandoff(w http.ResponseWriter, r *http.Request) {
	upload := r.URL.Path == saasTargetHandoffUploadPath && r.Method == http.MethodPut
	status := r.URL.Path == saasTargetHandoffStatusPath && r.Method == http.MethodPost
	if r.URL.RawQuery != "" || !upload && !status {
		http.NotFound(w, r)
		return
	}
	meta := r.Header.Get(saasTargetHandoffHeader)
	if len(meta) > base64.RawURLEncoding.EncodedLen(saasTargetHandoffMetaMax) || len(r.Header.Values(saasTargetHandoffHeader)) != 1 {
		http.Error(w, "invalid handoff binding", http.StatusBadRequest)
		return
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(meta)
	var q SaaSTargetHandoffBinding
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err != nil || dec.Decode(&q) != nil || !errors.Is(dec.Decode(new(any)), io.EOF) || !q.Valid() ||
		(upload && (r.ContentLength != q.TransferBytes() || r.Header.Get("Content-Type") != "application/octet-stream" || r.Header.Get("Content-Encoding") != "")) ||
		(status && r.ContentLength != 0) {
		http.Error(w, "invalid handoff binding or stream", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	var in io.Reader
	if upload {
		deadline, _ := ctx.Deadline()
		_ = http.NewResponseController(w).SetReadDeadline(deadline)
		in = http.MaxBytesReader(w, r.Body, q.TransferBytes())
	}
	var proof SaaSTargetHandoffStage
	if q.IsMySQL() {
		proof, err = e.receiveSaaSMySQLTargetOperation(ctx, q, in)
	} else {
		var receipt saasTargetStageReceipt
		if upload {
			receipt, err = e.stageSaaSTargetHandoff(ctx, q, in)
		} else {
			receipt, err = e.observeSaaSTargetHandoff(ctx, q)
		}
		proof = receipt.Binding.Stage()
	}

	if err != nil {
		if errors.Is(err, saasintegration.ErrActivationMissing) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "target handoff not verified", http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(proof)
}

// Called under siteMu. Verify the executor's actual stopped registration and
// current ingress bytes; a prepared site may not have any runtime state yet.
func (e *Engine) verifySaaSTargetPrepared(ctx context.Context, q SaaSTargetHandoffBinding) error {
	claim := q.Claim()
	site, err := e.load(q.Resource)
	if err != nil || site.Kind != "site" || site.ID != q.Resource || site.Config.String("type") != "static" ||
		site.Status != "stopped" || !site.Config.Bool("disabled") || site.Config.Bool("expirySuspended") ||
		siteExpired(site, time.Now()) || site.Config.String("saasManagedRevision") != "" ||
		site.Config.String("saasPrepareOwner") != saasPreparedOwnerDigest(claim.TargetNode, q.Principal, claim.Site, q.Resource) ||
		!saasDigest.MatchString(site.Config.String("saasPrepareProof")) || site.Config.Bool("saasMySQLMessages") != q.MySQL.Database.Messages ||
		site.Config.String("databaseId") != q.Database || site.Config.String("configHash") != q.Ingress {
		return errSaaSConflict
	}
	if q.IsMySQL() && site.Config.String("saasMySQLTargetRequest") != claim.TargetRequest {
		return errSaaSConflict
	}
	domain, iid := site.Config.String("domains"), site.Config.String("instanceId")
	if !logic.Domain.MatchString(domain) || !saasID.MatchString(iid) {
		return errSaaSConflict
	}
	nginx, err := e.load(iid)
	if err != nil || nginx.Kind != "instance" || !model.IsWebServer(nginx.Config.String("software")) ||
		nginx.Config.String("mode") != "native" || nginx.Config.Int("port") != 80 || nginx.Config.Bool("installationIncomplete") {
		return errSaaSConflict
	}
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return err
	}
	defer root.Close()
	if _, err := root.Lstat("saas-managed/" + q.Resource); !errors.Is(err, os.ErrNotExist) {
		return errSaaSConflict
	}
	if q.IsDomainGroup() {
		return e.verifyStoppedDomainPayloadTarget(ctx, q, site, root)
	}
	if site.Config.String("saasPrepareDomainGroup") != "" {
		return errSaaSConflict
	}

	raw, err := saasRead(root, "instances/"+iid+"/conf/sites/"+q.Resource+".conf", 1<<20)
	if err != nil || saasHash(raw) != q.Ingress {
		return errSaaSConflict
	}
	probe, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := probeSaaSWebConfig(probe, nginx, raw); err != nil {
		return errSaaSConflict
	}
	if err := probeSaaSDisabled(probe, nginx, domain); err != nil || !q.IsMySQL() {
		return err
	}
	// The target cannot receive dedicated data unless its HTTPS entrance
	// also proves it cannot yet accept visitors.
	if !site.Config.Bool("tls") {
		return errSaaSConflict
	}
	dir, err := saasManagedCertificateDirectory(e.Root, site)
	if err != nil {
		return err
	}
	certs, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer certs.Close()
	fp, err := saasVerifyInstalledCertificateAtLeast(certs, domain, nil, time.Now(), 5*time.Minute)
	if err != nil {
		return err
	}
	return saasProbeManagedDisabledHTTPS(probe, domain, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, fp)
}

func (e *Engine) verifySaaSTargetSource(q SaaSTargetHandoffBinding) error {
	if !q.Valid() {
		return errSaaSConflict
	}
	peer, err := e.saasHandoffPeerKey(q.Claim().SourceNode)
	if err != nil || q.IsMySQL() && !q.MySQL.Verify(peer) || !q.IsMySQL() && !q.Attestation.Verify(peer) {
		return errSaaSConflict
	}
	return nil
}

func (e *Engine) stageSaaSTargetHandoff(ctx context.Context, q SaaSTargetHandoffBinding, source io.Reader) (saasTargetStageReceipt, error) {
	var none saasTargetStageReceipt
	if !e.targetHandoffMu.TryLock() {
		return none, saasintegration.ErrActivationBusy
	}
	defer e.targetHandoffMu.Unlock()
	if q.IsMySQL() {
		return none, errSaaSConflict
	}
	if err := e.verifySaaSTargetSource(q); err != nil {
		return none, err
	}
	// A separate per-site lock owns the scratch during receipt and rebuild.
	// Never hold the shared handoff lock while acquiring the site lock.
	control, unlock, err := e.lockSaaSTargetReceive(ctx, q.Resource, true)
	if err != nil {
		return none, err
	}
	defer unlock()
	rec, err := e.observeSaaSTargetHandoff(ctx, q)
	if !errors.Is(err, saasintegration.ErrActivationMissing) {
		return rec, err
	}
	// Source, rebuilt copy and ciphertext coexist during verification.
	disk := saasintegration.AvailableDisk(control.Name())
	if disk == nil || *disk < uint64(128<<20)+3*uint64(q.Attestation.Payload.Bytes) {
		return none, errors.New("insufficient private staging space")
	}
	staging := ".target-" + q.Attestation.TargetRequest
	if err := clearSaaSTargetReceive(control, staging, q); err != nil {
		return none, err
	}
	if err := control.Mkdir(staging, 0700); err != nil {
		return none, err
	}
	stage, err := control.OpenRoot(staging)
	if err != nil {
		return none, err
	}
	defer stage.Close()
	defer func() { _ = clearSaaSTargetReceive(control, staging, q) }()
	if err := saasJSON(stage, "binding.json", q); err != nil {
		return none, err
	}
	desc := q.Attestation.Payload
	if err := saasWriteNew(stage, "source.sqlite", 0600, func(out io.Writer) error {
		h := sha256.New()
		n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(&contextReader{ctx: ctx, r: source}, desc.Bytes+1))
		if err != nil || n != desc.Bytes || hex.EncodeToString(h.Sum(nil)) != desc.SHA256 {
			return errSaaSConflict
		}
		return ctx.Err()
	}); err != nil {
		return none, err
	}
	if err := stage.Mkdir("rebuilt", 0700); err != nil {
		return none, err
	}
	if err := saasruntime.PreparePortableSQLiteRestore(ctx, filepath.Join(stage.Name(), "source.sqlite"), filepath.Join(stage.Name(), "rebuilt"), desc.Site, desc); err != nil {
		return none, errSaaSConflict
	}
	stateSHA, stateBytes, err := saasSiteArchiveDigest(ctx, stage, "rebuilt/messages.sqlite")
	if err != nil || stateBytes <= 0 {
		return none, errSaaSConflict
	}
	if err := stage.Mkdir("package", 0700); err != nil {
		return none, err
	}
	pack, err := stage.OpenRoot("package")
	if err != nil {
		return none, err
	}
	defer pack.Close()
	vault, err := e.saasTargetHandoffVault(true)
	if err != nil {
		return none, err
	}
	if err := encryptBackup(vault, filepath.Join(stage.Name(), "rebuilt/messages.sqlite"), filepath.Join(pack.Name(), saasTargetHandoffData)); err != nil {
		return none, err
	}
	rec = saasTargetStageReceipt{Binding: q, StateSHA: stateSHA, StateBytes: stateBytes}
	rec.CipherSHA, rec.CipherBytes, err = saasSiteArchiveDigest(ctx, pack, saasTargetHandoffData)
	if err != nil || rec.CipherBytes < 1 {
		return none, errSaaSConflict
	}
	cipher, err := pack.OpenFile(saasTargetHandoffData, fileNoFollow(), 0)
	if err != nil {
		return none, err
	}
	h := sha256.New()
	counter := &saasHandoffWriter{remaining: rec.StateBytes, out: h}
	err = security.DecryptFileTo(vault, &contextReader{ctx: ctx, r: cipher}, counter)
	if errors.Join(err, cipher.Close()) != nil || counter.remaining != 0 || hex.EncodeToString(h.Sum(nil)) != stateSHA {
		return none, errSaaSConflict
	}
	if err := saasJSON(pack, "receipt.json", rec); err != nil {
		return none, err
	}
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	if err := e.verifySaaSTargetSource(q); err != nil {
		return none, err
	}
	if err := e.verifySaaSTargetPrepared(ctx, q); err != nil {
		return none, err
	}
	lockAgain, finish, err := e.lockSaaSHandoff(ctx, q.Resource, true)
	if err != nil {
		return none, err
	}
	defer finish()
	// Completion must be published beneath the same pinned parent as receipt.
	before, beforeErr := control.Stat(".")
	now, nowErr := lockAgain.Stat(".")
	if beforeErr != nil || nowErr != nil || !os.SameFile(before, now) {
		return none, errSaaSConflict
	}
	if err := ctx.Err(); err != nil {
		return none, err
	}
	if err := renameFileEntry(stage, "package", lockAgain, saasTargetHandoffFinal, true); err != nil {
		return none, err
	}
	if err := errors.Join(saasSyncDir(stage, "."), saasSyncDir(lockAgain, ".")); err != nil {
		return none, err
	}
	return rec, nil
}

func (e *Engine) readSaaSTargetHandoff(ctx context.Context, control *os.Root, q SaaSTargetHandoffBinding) (saasTargetStageReceipt, error) {
	var rec saasTargetStageReceipt
	if q.IsMySQL() {
		return rec, errSaaSConflict
	}
	if err := saasCheckManagedDir(control, saasTargetHandoffFinal, 0, 0, 0700); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return rec, saasintegration.ErrActivationMissing
		}
		return rec, errSaaSConflict
	}
	pack, err := control.OpenRoot(saasTargetHandoffFinal)
	if err != nil {
		return rec, err
	}
	defer pack.Close()
	if saasLoad(pack, "receipt.json", &rec) != nil || rec.Binding != q || !saasDigest.MatchString(rec.CipherSHA) ||
		!saasDigest.MatchString(rec.StateSHA) || rec.CipherBytes < 1 || rec.StateBytes < 1 || rec.StateBytes > saasruntime.MaxPortableSQLiteStateBytes {
		return saasTargetStageReceipt{}, errSaaSConflict
	}
	sh, n, err := saasSiteArchiveDigest(ctx, pack, saasTargetHandoffData)
	if err != nil || sh != rec.CipherSHA || n != rec.CipherBytes {
		return saasTargetStageReceipt{}, errSaaSConflict
	}
	return rec, nil
}

func (e *Engine) observeSaaSTargetHandoff(ctx context.Context, q SaaSTargetHandoffBinding) (saasTargetStageReceipt, error) {
	var none saasTargetStageReceipt
	if q.IsMySQL() {
		return none, errSaaSConflict
	}
	if err := e.verifySaaSTargetSource(q); err != nil {
		return none, err
	}
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	if err := e.verifySaaSTargetPrepared(ctx, q); err != nil {
		return none, err
	}
	control, unlock, err := e.lockSaaSHandoff(ctx, q.Resource, false)
	if errors.Is(err, os.ErrNotExist) {
		return none, saasintegration.ErrActivationMissing
	}
	if err != nil {
		return none, err
	}
	defer unlock()
	if _, err := control.Lstat(saasMySQLTargetState); !errors.Is(err, os.ErrNotExist) {
		return none, errSaaSConflict
	}
	return e.readSaaSTargetHandoff(ctx, control, q)
}

func clearSaaSTargetReceive[T comparable](control *os.Root, stage string, q T) error {
	if err := saasCheckManagedDir(control, stage, 0, 0, 0700); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil || hasNestedMount(filepath.Join(control.Name(), stage)) {
		return errSaaSConflict
	}
	folder, err := control.OpenRoot(stage)
	if err != nil {
		return err
	}
	defer folder.Close()
	var bound T
	switch err := saasLoad(folder, "binding.json", &bound); {
	case err == nil && bound == q:
	case errors.Is(err, os.ErrNotExist):
		d, err := folder.Open(".")
		if err != nil {
			return err
		}
		files, err := d.ReadDir(2)
		_ = d.Close()
		if err != nil && !errors.Is(err, io.EOF) || len(files) > 1 {
			return errSaaSConflict
		}
		if len(files) == 1 && (files[0].Name() != "binding.json.next" || saasLoad(folder, "binding.json.next", &bound) != nil || bound != q) {
			return errSaaSConflict
		}
	default:
		return errSaaSConflict
	}
	if err := control.RemoveAll(stage); err != nil {
		return err
	}
	return saasSyncDir(control, ".")
}
