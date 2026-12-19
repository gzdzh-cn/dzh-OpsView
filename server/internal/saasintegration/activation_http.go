package saasintegration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"regexp"
	"slices"
	"time"
)

type ActivationBackend interface {
	Versions(context.Context, ProvisionKey, string, int) (ManagedVersions, error)
	Submit(context.Context, ActivationKey, ActivationSpec, string, ProvisionGrant, string, func() bool) (ActivationRecord, error)
	Cancel(context.Context, ActivationKey, string, ProvisionGrant, string, func() bool) (ActivationRecord, error)
	Continue(context.Context, ActivationKey, string, ProvisionGrant, string, func() bool) (ActivationRecord, error)
	AuthorizedStatus(context.Context, ActivationKey, string, ProvisionGrant, func() bool) (ActivationRecord, error)
	Difference(context.Context, ActivationKey, string, string) (VersionDifference, error)
}

var managedActivationPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/activations/([a-f0-9]{32})(/continue|/cancel|/diff/([a-f0-9]{32}))?$")

func serveManagedActivation(cfg Config, node string, w http.ResponseWriter, r *http.Request, site, request string, action, baseline string) {
	continuation := action == "/continue" || action == "/cancel"
	if continuation && r.Method != http.MethodPost {
		methodFailure(w, "POST")
		return
	}
	if baseline != "" && r.Method != http.MethodGet {
		methodFailure(w, "GET")
		return
	}
	if !continuation && r.Method != http.MethodGet && r.Method != http.MethodPut {
		methodFailure(w, "GET, PUT")
		return
	}
	client, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	if !slices.Contains(client.Scopes, activationScope) {
		writeReleaseError(w, errRevoked)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	cert := r.TLS.PeerCertificates[0]
	fp := sha256.Sum256(cert.Raw)
	grant := ProvisionGrant{Fingerprint: hex.EncodeToString(fp[:]), Expires: cert.NotAfter.Unix()}
	key := ActivationKey{Node: node, Principal: client.Principal, Site: site, Request: request}
	var spec ActivationSpec
	if r.Method == http.MethodPut {
		body, err := receiveBytes(w, r, "application/json", 2048)
		if err != nil || decodeJSON(body, &spec) != nil || !spec.Valid() {
			writeReleaseError(w, errInput)
			return
		}
	} else if r.ContentLength != 0 {
		writeReleaseError(w, errInput)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	resource, err := resolveManagedSite(ctx, cfg, node, client, site)
	if err != nil {
		failure(w, http.StatusServiceUnavailable, "ACTIVATION_UNAVAILABLE")
		return
	}
	if resource == "" {
		failure(w, http.StatusNotFound, "SITE_NOT_FOUND")
		return
	}
	registered, err := cfg.ReadManagedSite(ctx, resource)
	if err != nil {
		failure(w, http.StatusServiceUnavailable, "ACTIVATION_UNAVAILABLE")
		return
	}
	if registered == nil {
		failure(w, http.StatusNotFound, "SITE_NOT_FOUND")
		return
	}
	if len(registered.Domains) != 1 || !validPreflightDomain(registered.Domains[0]) {
		failure(w, http.StatusConflict, "ACTIVATION_DOMAIN_UNAVAILABLE")
		return
	}
	if !registered.TLS {
		failure(w, http.StatusConflict, "ACTIVATION_HTTPS_REQUIRED")
		return
	}
	authorize := func() bool {
		return ctx.Err() == nil && AuthorizeActivation(cfg.Allowlist, key, resource, registered.Domains[0], grant)
	}
	if !authorize() {
		writeReleaseError(w, errRevoked)
		return
	}
	if r.Method == http.MethodGet {
		select {
		case cfg.managedReadSlots <- struct{}{}:
			defer func() { <-cfg.managedReadSlots }()
		default:
			writeReleaseError(w, errInboxBusy)
			return
		}
	}
	if baseline != "" {
		out, err := cfg.Activation.Difference(ctx, key, resource, baseline)
		if !authorize() {
			writeReleaseError(w, errRevoked)
			return
		}
		if err != nil {
			writeActivationError(w, err)
			return
		}
		if out.Node != key.Node || out.Site != key.Site || out.Base != baseline || out.Target != key.Request || !out.Pages.Valid() || !out.Assets.Valid() {
			failure(w, http.StatusServiceUnavailable, "ACTIVATION_UNAVAILABLE")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
		return
	}
	var out ActivationRecord
	status := http.StatusAccepted
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	switch r.Method {
	case http.MethodGet:
		status = http.StatusOK
		out, err = cfg.Activation.AuthorizedStatus(ctx, key, resource, grant, authorize)
	case http.MethodPut:
		out, err = cfg.Activation.Submit(ctx, key, spec, resource, grant, ip, authorize)
	case http.MethodPost:
		if action == "/cancel" {
			status = http.StatusOK
			out, err = cfg.Activation.Cancel(ctx, key, resource, grant, ip, authorize)
		} else {
			out, err = cfg.Activation.Continue(ctx, key, resource, grant, ip, authorize)
		}
	}
	if !authorize() {
		writeReleaseError(w, errRevoked)
		return
	}
	recordFault := func(code string) {
		cfg.inbox.recordPublishFault(releaseRecord{releaseReceipt: releaseReceipt{Node: node, Site: site, Request: request}, Principal: client.Principal}, "activate", code)
	}
	if err != nil {
		if !errors.Is(err, ErrActivationMissing) && !errors.Is(err, ErrActivationConflict) && !errors.Is(err, ErrActivationDenied) && !errors.Is(err, ErrActivationBusy) {
			recordFault("ACTIVATION_UNAVAILABLE")
		}
		writeActivationError(w, err)
		return
	}
	if out.Node != key.Node || out.Site != key.Site || out.Request != key.Request || !idPattern.MatchString(out.Task) || out.ResourceVersion < 1 ||
		!certPattern.MatchString(out.Manifest) || out.TargetHandoff != "" && !idPattern.MatchString(out.TargetHandoff) || (status != http.StatusOK && out.State == "active") ||
		!slices.Contains([]string{"queued", "running", "interrupted", "cancelled", "failed", "recorded", "reconcile", "superseded", "active"}, out.State) {
		failure(w, http.StatusServiceUnavailable, "ACTIVATION_UNAVAILABLE")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if out.State == "failed" && out.Fault == nil {
		recordFault("ACTIVATION_FAILED")
	} else if out.State == "reconcile" {
		recordFault("ACTIVATION_RECONCILIATION_REQUIRED")
	}
	out.CanCancel = out.State == "queued" && !out.Started && !out.DomainSwitch
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(out)
}

func writeActivationError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrACMEEmailRequired):
		failure(w, http.StatusConflict, "ACME_EMAIL_REQUIRED")
	case errors.Is(err, ErrACMETermsRequired):
		failure(w, http.StatusConflict, "ACME_TERMS_REQUIRED")
	case errors.Is(err, ErrActivationMissing):
		failure(w, http.StatusNotFound, "ACTIVATION_NOT_FOUND")
	case errors.Is(err, ErrActivationConflict):
		failure(w, http.StatusConflict, "ACTIVATION_CONFLICT")
	case errors.Is(err, ErrActivationBusy):
		failure(w, http.StatusConflict, "ACTIVATION_RECONCILIATION_REQUIRED")
	case errors.Is(err, ErrActivationDenied):
		writeReleaseError(w, errRevoked)
	default:
		failure(w, http.StatusServiceUnavailable, "ACTIVATION_UNAVAILABLE")
	}
}
