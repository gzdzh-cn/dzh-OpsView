package saasintegration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"time"
)

var (
	releaseRoute = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/uploads/([a-f0-9]{32})(?:/(verify|blobs/([a-f0-9]{64})))?$")
	errRevoked   = errors.New("PRINCIPAL_DENIED")
	errNode      = errors.New("NODE_UNAVAILABLE")
	errInboxBusy = errors.New("RELEASE_STORE_BUSY")
)

func machineAccess(cfg Config, node string, r *http.Request) (access, error) {
	client, _, err := machineAccessWithPolicy(cfg, node, r)
	return client, err
}

func machineAccessWithPolicy(cfg Config, node string, r *http.Request) (access, allowlist, error) {
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		return access{}, allowlist{}, errInput
	}
	policy, err := readAllowlist(cfg.Allowlist)
	if err != nil || policy.NodeID != node {
		return access{}, allowlist{}, errNode
	}
	leaf := r.TLS.PeerCertificates[0]
	fp := sha256.Sum256(leaf.Raw)
	client, ok := policy.Clients[hex.EncodeToString(fp[:])]
	now := time.Now()
	if !ok || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return access{}, allowlist{}, errRevoked
	}
	return client, policy, nil
}

func methodFailure(w http.ResponseWriter, methods string) {
	w.Header().Set("Allow", methods)
	failure(w, http.StatusMethodNotAllowed, errInput.Error())
}

func writeReleaseError(w http.ResponseWriter, err error) {
	status := http.StatusServiceUnavailable
	switch err {
	case errInput:
		status = http.StatusBadRequest
	case errRevoked:
		status = http.StatusForbidden
	case errReleaseMissing:
		status = http.StatusNotFound
	case errCapacity:
		status = http.StatusInsufficientStorage
	case errIncomplete, errOffset, errConflict, errDeltaBaseline:
		status = http.StatusConflict
	case errDeltaUnsupported:
		status = http.StatusUnsupportedMediaType
	case errDigest:
		status = http.StatusUnprocessableEntity
	case errInboxBusy:
		w.Header().Set("Retry-After", "1")
	}
	failure(w, status, err.Error())
}

func receiveBytes(w http.ResponseWriter, r *http.Request, kind string, limit int64) ([]byte, error) {
	t, p, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || t != kind || len(p) > 0 || len(r.Header.Values("Content-Type")) != 1 ||
		r.ContentLength < 1 || r.ContentLength > limit || r.Header.Get("Content-Encoding") != "" {
		return nil, errInput
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil || int64(len(raw)) != r.ContentLength {
		return nil, errInput
	}
	return raw, nil
}

func requireReleaseNode(node string, w http.ResponseWriter, r *http.Request) bool {
	if len(r.Header.Values("SaaS-Node-ID")) != 1 || r.Header.Get("SaaS-Node-ID") != node {
		failure(w, http.StatusPreconditionFailed, "NODE_IDENTITY_MISMATCH")
		return false
	}
	return true
}

func serveRelease(cfg Config, node string, w http.ResponseWriter, r *http.Request, match []string, group bool) {
	site, request, action, digest := match[1], match[2], match[3], match[4]
	var scope string
	switch {
	case digest != "":
		switch r.Method {
		case http.MethodGet:
			scope = "release.read"
		case http.MethodPut:
			scope = "release.write"
		default:
			methodFailure(w, "GET, PUT")
			return
		}
	case action == "verify":
		if r.Method != http.MethodPost {
			methodFailure(w, "POST")
			return
		}
		scope = "release.write"
	default:
		switch r.Method {
		case http.MethodGet:
			scope = "release.read"
		case http.MethodPut:
			scope = "release.write"
		case http.MethodDelete:
			scope = "release.cancel"
		default:
			methodFailure(w, "GET, PUT, DELETE")
			return
		}
	}
	client, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	allowed := func(policy access) bool {
		if policy.Principal != client.Principal || !slices.Contains(policy.Scopes, scope) {
			return false
		}
		if cfg.IsSiteDetached != nil {
			detached, err := cfg.IsSiteDetached(r.Context(), node, site, policy.ManagedSites[site])
			if err != nil || detached {
				return false
			}
		}
		if slices.Contains(policy.ReleaseSites, site) {
			return true
		}
		if cfg.provisionSlots == nil || !policy.ReleaseOwnedSites || !slices.Contains(policy.Scopes, "site.provision") || (!policy.ProvisionAutoEnroll && !slices.Contains(policy.ProvisionSites, site)) {
			return false
		}
		own, err := cfg.Provision.OwnsPrepared(r.Context(), ProvisionKey{Node: node, Principal: client.Principal, Site: site})
		return err == nil && own
	}
	if !group && !allowed(client) {
		writeReleaseError(w, errRevoked)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	if r.Header.Get("Content-Encoding") != "" ||
		r.Method != http.MethodPut && (r.ContentLength != 0 || len(r.TransferEncoding) != 0) {
		writeReleaseError(w, errInput)
		return
	}
	authorize := func() bool {
		latest, err := machineAccess(cfg, node, r)
		return err == nil && allowed(latest)
	}
	var binding TargetDomainReleaseBinding
	if group {
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		live := action == "verify" || action == "" && r.Method == http.MethodPut
		binding, err = resolveTargetDomainRelease(ctx, cfg, node, r, client, site, request, scope, live)
		if err != nil {
			writeActivationError(w, targetDomainActivationError(err))
			return
		}
		authorize = func() bool {
			latest, err := resolveTargetDomainRelease(ctx, cfg, node, r, client, site, request, scope, false)
			return err == nil && latest == binding
		}
	}

	s := cfg.inbox
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		writeReleaseError(w, errInboxBusy)
		return
	}
	key := releaseRecord{releaseReceipt: releaseReceipt{Node: node, Site: site, Request: request}, Principal: client.Principal}
	if group {
		key.Namespace = binding.Namespace()
		key.Manifest = binding.Target.Claim().Manifest
	}
	var result any
	audit := ""
	switch {
	case digest != "" && r.Method == http.MethodPut:
		raw, readErr := receiveBytes(w, r, "application/octet-stream", maxChunkBytes)
		offset, decodeErr := strconv.ParseInt(r.Header.Get("Upload-Offset"), 10, 64)
		if readErr != nil || decodeErr != nil || offset < 0 || strconv.FormatInt(offset, 10) != r.Header.Get("Upload-Offset") ||
			len(r.Header.Values("Upload-Offset")) != 1 || len(r.Header.Values("Upload-SHA256")) != 1 {
			err = errInput
		} else if r.Header.Get("Upload-SHA256") != hashBytes(raw) {
			err = errDigest
		} else {
			var receipt blobReceipt
			receipt, err = s.blob(key, digest, offset, raw, authorize)
			result = receipt
			if err == errOffset {
				w.Header().Set("Upload-Offset", strconv.FormatInt(receipt.Offset, 10))
			}
		}
	case digest != "":
		result, err = s.blob(key, digest, 0, nil, authorize)
	case action == "verify":
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		defer cancel()
		result, err = s.finish(ctx, key, authorize)
		audit = "verify"
	case r.Method == http.MethodPut:
		var m releaseManifest
		var delta *ReleaseDelta
		var readErr error
		if r.Header.Get("Content-Type") == releaseDeltaMedia && !group {
			var envelope deltaReleaseEnvelope
			raw, e := receiveBytes(w, r, releaseDeltaMedia, 9<<20)
			readErr = e
			if readErr == nil {
				readErr = decodeJSON(raw, &envelope)
				if envelope.Delta == nil || envelope.Manifest.ReleaseID != request {
					readErr = errInput
				}
			}
			m, delta = envelope.Manifest, envelope.Delta
		} else {
			var raw []byte
			raw, readErr = receiveBytes(w, r, "application/json", maxManifestBytes)
			if readErr == nil {
				readErr = decodeJSON(raw, &m)
			}
		}
		if readErr != nil {
			err = errInput
		} else {
			if group {
				canonical, encodeErr := json.Marshal(m)
				claim := binding.Target.Claim()
				if encodeErr != nil || m.Runtime == nil || hashBytes(canonical) != claim.Manifest {
					writeReleaseError(w, errConflict)
					return
				}
			}
			canWrite := authorize
			if m.Schema == 3 {
				canWrite = func() bool {
					current, lookupErr := machineAccess(cfg, node, r)
					return cfg.candidateSlots != nil && lookupErr == nil && slices.Contains(current.Scopes, candidateScope) && authorize()
				}
			}
			if delta == nil {
				result, err = s.begin(key, m, canWrite)
			} else {
				result, err = openDeltaRelease(r.Context(), cfg, node, client, key, m, delta, canWrite)
			}
		}
		audit = "open"
	case r.Method == http.MethodDelete:
		result, err = s.cancel(key, authorize)
		audit = "cancel"
	default:
		s.mu.Lock()
		var rec releaseRecord
		if authorize() {
			rec, err = s.boundRecord(key)
			result = rec.releaseReceipt
		} else {
			err = errRevoked
		}
		s.mu.Unlock()
	}
	if err != nil {
		stage := "upload"
		if action == "verify" {
			stage = "verify"
		}
		if authorize() {
			s.recordPublishFault(key, stage, err.Error())
		}
		writeReleaseError(w, err)
		return
	}
	if audit != "" && cfg.AuditRelease != nil {
		if group {
			audit = "domain-handoff-" + audit
		}
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		cfg.AuditRelease(audit, site, request, client.Principal, ip)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}

func openDeltaRelease(ctx context.Context, cfg Config, node string, client access, key releaseRecord, m releaseManifest, delta *ReleaseDelta, authorize func() bool) (releaseReceipt, error) {
	backend, ok := cfg.Activation.(releaseDeltaBackend)
	if !ok || cfg.candidateSlots == nil || !slices.Contains(client.Scopes, candidateScope) {
		return releaseReceipt{}, errDeltaUnsupported
	}
	resource, err := resolveManagedSite(ctx, cfg, node, client, key.Site)
	if err != nil || resource == "" {
		return releaseReceipt{}, errDeltaBaseline
	}
	out, err := cfg.inbox.beginWithDelta(key, m, delta, authorize)
	if err != nil || out.State != "receiving" {
		return out, err
	}
	ref := LocalPackage{Node: node, Principal: client.Principal, Site: key.Site, Upload: key.Request, Manifest: out.Manifest}
	if err := backend.SeedRelease(ctx, ref, resource, delta, cfg.InboxParent); err != nil {
		if ctx.Err() != nil {
			return releaseReceipt{}, errInbox
		}
		return releaseReceipt{}, errDeltaBaseline
	}
	cfg.inbox.mu.Lock()
	defer cfg.inbox.mu.Unlock()
	if !authorize() {
		return releaseReceipt{}, errRevoked
	}
	current, err := cfg.inbox.boundRecord(key)
	if err != nil || current.Manifest != out.Manifest || current.State == "canceled" {
		return releaseReceipt{}, errConflict
	}
	return current.releaseReceipt, nil
}
