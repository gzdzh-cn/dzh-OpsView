package saasintegration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"time"

	"opsview/internal/saasruntime"
)

const SiteTargetHandoffScope = "site.handoff.target.stage"
const TargetHandoffDomainPayloadScope = "site.handoff.target.domains_stage"

var targetHandoffDomainPayloadPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/target-handoffs/([a-f0-9]{32})/domain-payload(/(payload|reconcile))?$")

type TargetHandoffDomainPayloadBackend interface {
	ResolveDomainHandoffPayload(context.Context, ActivationKey, DomainPreparationAuthorization) (SaaSTargetHandoffBinding, TargetHandoffDomainAdmission, error)
	ReserveDomainHandoffPayload(context.Context, ActivationKey, SaaSTargetHandoffBinding, string, TargetHandoffAuthorization) (TargetHandoffReceipt, error)
}

func targetHandoffDomainPayloadAllowed(cfg Config, client access) bool {
	_, implemented := cfg.SiteTargetHandoff.(TargetHandoffDomainPayloadBackend)
	return implemented && targetHandoffDomainIngressAllowed(cfg, client) && slices.Contains(client.Scopes, TargetHandoffDomainPayloadScope)
}

var siteTargetHandoffPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/target-handoffs/([a-f0-9]{32})(/(payload|reconcile))?$")

type TargetHandoffAuthorization func(mysqlInstance string) bool

type SiteTargetHandoffBackend interface {
	PrepareTargetHandoff(context.Context, ActivationKey, string, TargetHandoffSpec, string, TargetHandoffAuthorization) (TargetHandoffReceipt, error)
	ObserveTargetHandoff(context.Context, ActivationKey, string, TargetHandoffAuthorization) (TargetHandoffReceipt, error)
	UploadTargetHandoff(context.Context, ActivationKey, string, string, int64, io.Reader, TargetHandoffAuthorization) (TargetHandoffReceipt, error)
	ReconcileTargetHandoff(context.Context, ActivationKey, string, string, TargetHandoffAuthorization) (TargetHandoffReceipt, error)
}

func serveTargetHandoff(cfg Config, node string, w http.ResponseWriter, r *http.Request, site, request, step string, group bool) {
	switch {
	case step == "payload" && r.Method != http.MethodPut:
		methodFailure(w, "PUT")
		return
	case step == "reconcile" && r.Method != http.MethodPost:
		methodFailure(w, "POST")
		return
	case step == "" && r.Method != http.MethodPut && r.Method != http.MethodGet:
		methodFailure(w, "GET, PUT")
		return
	}
	client, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	if !slices.Contains(client.Scopes, SiteTargetHandoffScope) || group && !targetHandoffDomainPayloadAllowed(cfg, client) {
		writeReleaseError(w, errRevoked)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	if r.URL.RawQuery != "" || r.Header.Get("Content-Encoding") != "" {
		writeReleaseError(w, errInput)
		return
	}
	key := ActivationKey{Node: node, Principal: client.Principal, Site: site, Request: request}
	var input TargetHandoffSpec
	var groupInput TargetHandoffGroupProof
	timeout := 15 * time.Second
	maxTransfer := int64(saasruntime.MaxPortableSQLiteStateBytes)
	if cfg.EnableSiteMySQLTargetHandoff {
		maxTransfer += MaxMySQLHandoffDumpBytes
	}
	if step == "payload" {
		if r.ContentLength <= 0 || r.ContentLength > maxTransfer || r.Header.Get("Content-Type") != "application/octet-stream" {
			writeReleaseError(w, errInput)
			return
		}
		timeout = 10 * time.Minute
		select {
		case cfg.siteTargetHandoffSlots <- struct{}{}:
			defer func() { <-cfg.siteTargetHandoffSlots }()
		default:
			writeActivationError(w, ErrActivationBusy)
			return
		}
		deadline := time.Now().Add(timeout)
		controller := http.NewResponseController(w)
		if controller.SetReadDeadline(deadline) != nil || controller.SetWriteDeadline(deadline) != nil {
			failure(w, http.StatusServiceUnavailable, "ACTIVATION_UNAVAILABLE")
			return
		}
	} else if r.Method == http.MethodPut {
		raw, err := receiveBytes(w, r, "application/json", 4096)
		if err != nil || group && (decodeJSON(raw, &groupInput) != nil || !groupInput.Valid()) ||
			!group && (decodeJSON(raw, &input) != nil || !input.Valid(key)) {
			writeReleaseError(w, errInput)
			return
		}
	} else if r.ContentLength != 0 {
		writeReleaseError(w, errInput)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	peer := r.TLS.PeerCertificates[0]
	fp := sha256.Sum256(peer.Raw)
	grant := ProvisionGrant{Fingerprint: hex.EncodeToString(fp[:]), Expires: peer.NotAfter.Unix()}
	owner := ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site}
	var resource string
	var binding SaaSTargetHandoffBinding
	var authorize TargetHandoffAuthorization
	if group {
		backend := cfg.SiteTargetHandoff.(TargetHandoffDomainPayloadBackend)
		allowed := func(in TargetHandoffDomainInput, spec ProvisionSpec) bool {
			current, policy, err := machineAccessWithPolicy(cfg, node, r)
			return ctx.Err() == nil && err == nil && managedAdmissionEqual(client, current) &&
				targetHandoffDomainPayloadAllowed(cfg, current) && domainPreparationAllowed(policy, current, site, in, spec) &&
				(spec.MySQL == "" || cfg.EnableSiteMySQLTargetHandoff && slices.Contains(current.Scopes, MySQLHandoffPrepareScope)) &&
				(spec.MessageStorage != "mysql" || cfg.EnableMySQLMessages)
		}
		resolved, admit, err := backend.ResolveDomainHandoffPayload(ctx, key, allowed)
		if err != nil {
			writeActivationError(w, targetDomainActivationError(err))
			return
		}
		if step == "" && r.Method == http.MethodPut && groupInput != resolved.Group {
			writeActivationError(w, ErrActivationConflict)
			return
		}
		binding, resource = resolved, resolved.Resource
		target, valid := admit.PreparationSpec(key)
		authorize = func(instance string) bool {
			return valid && (instance == "" || instance == target.MySQL) && allowed(admit.TargetHandoffDomainInput, target)
		}
	} else {
		resource, err = resolveManagedSite(ctx, cfg, node, client, site)
		if err != nil || resource == "" {
			if err == nil {
				err = ErrActivationMissing
			}
			writeActivationError(w, err)
			return
		}
		registered, err := cfg.ReadManagedSite(ctx, resource)
		if err != nil || registered == nil {
			if err == nil {
				err = ErrActivationMissing
			}
			writeActivationError(w, err)
			return
		}
		authorize = func(instance string) bool {
			return ctx.Err() == nil && len(registered.Domains) == 1 &&
				authorizeManagedBinding(cfg.Allowlist, owner, resource, registered.Domains[0], grant, SiteTargetHandoffScope) &&
				(instance == "" || cfg.EnableSiteMySQLTargetHandoff &&
					AuthorizeMySQLTargetHandoff(cfg.Allowlist, key, resource, registered.Domains[0], instance, grant))
		}
	}
	if !authorize(input.MySQL.Database.TargetServer) {
		writeReleaseError(w, errRevoked)
		return
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	var out TargetHandoffReceipt
	status := http.StatusOK
	switch {
	case step == "payload":
		out, err = cfg.SiteTargetHandoff.UploadTargetHandoff(ctx, key, resource, ip, r.ContentLength,
			http.MaxBytesReader(w, r.Body, r.ContentLength), authorize)
	case step == "reconcile":
		out, err = cfg.SiteTargetHandoff.ReconcileTargetHandoff(ctx, key, resource, ip, authorize)
	case r.Method == http.MethodPut:
		status = http.StatusAccepted
		if group {
			out, err = cfg.SiteTargetHandoff.(TargetHandoffDomainPayloadBackend).ReserveDomainHandoffPayload(ctx, key, binding, ip, authorize)
		} else {
			out, err = cfg.SiteTargetHandoff.PrepareTargetHandoff(ctx, key, resource, input, ip, authorize)
		}
	default:
		out, err = cfg.SiteTargetHandoff.ObserveTargetHandoff(ctx, key, resource, authorize)
	}
	if !authorize(out.MySQLInstance) {
		writeReleaseError(w, errRevoked)
		return
	}
	if err != nil {
		writeActivationError(w, err)
		return
	}
	if group {
		expected := binding.Stage()
		if out.State == "activated" || out.ResourceVersion != binding.Version || out.SHA256 != expected.SHA256 || out.Bytes != expected.Bytes ||
			out.MySQLContentSHA256 != expected.MySQLContentSHA256 || out.MySQLDumpSHA256 != expected.MySQLDumpSHA256 {
			writeActivationError(w, ErrActivationConflict)
			return
		}
	}
	if out.Node != node || out.Site != site || out.Request != request || !idPattern.MatchString(out.Receipt) ||
		out.ResourceVersion < 1 || out.Bytes < 1 || out.Bytes > maxTransfer || !certPattern.MatchString(out.SHA256) ||
		out.MySQLInstance == "" && (out.Bytes > saasruntime.MaxPortableSQLiteStateBytes || out.MySQLDumpSHA256 != "" || out.MySQLContentSHA256 != "") ||
		out.MySQLInstance != "" && (!certPattern.MatchString(out.MySQLDumpSHA256) || !certPattern.MatchString(out.MySQLContentSHA256)) ||
		!slices.Contains([]string{"reserved", "staged", "reconcile", "activated"}, out.State) ||
		(step == "payload" || step == "reconcile") && out.State != "staged" {
		failure(w, http.StatusServiceUnavailable, "ACTIVATION_UNAVAILABLE")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(out)
}
