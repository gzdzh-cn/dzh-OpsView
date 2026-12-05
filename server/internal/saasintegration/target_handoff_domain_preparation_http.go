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

const TargetHandoffDomainPreparationScope = "site.handoff.target.domains_prepare"

var targetHandoffDomainPreparationPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/target-handoffs/([a-f0-9]{32})/domain-preparation(?:/(resume|reconcile))?$")

type DomainPreparationAuthorization func(TargetHandoffDomainInput, ProvisionSpec) bool

type TargetHandoffDomainPreparationBackend interface {
	PrepareHandoffDomains(context.Context, ActivationKey, TargetHandoffDomainAdmission, ProvisionGrant, string, DomainPreparationAuthorization) (ProvisionReceipt, error)
	ReadHandoffDomainPreparation(context.Context, ActivationKey, DomainPreparationAuthorization) (ProvisionReceipt, error)
	ContinueHandoffDomainPreparation(context.Context, ActivationKey, TargetHandoffDomainAdmission, ProvisionGrant, string, bool, DomainPreparationAuthorization) (ProvisionReceipt, error)
}

func targetHandoffDomainPreparationAllowed(cfg Config, client access) bool {
	return cfg.HandoffDomainPreparation != nil && targetHandoffDomainReservationAllowed(cfg, client) &&
		slices.Contains(client.Scopes, TargetHandoffDomainPreparationScope)
}

func domainPreparationAllowed(policy allowlist, client access, site string, in TargetHandoffDomainInput, spec ProvisionSpec) bool {
	for _, scope := range []string{TargetHandoffDomainPreparationScope, TargetHandoffDomainReservationScope, SiteTargetHandoffScope, SiteAliasScope,
		DomainPreflightScope, preparedCertificateScope, "release.read", "release.write", candidateScope, activationScope} {
		if !slices.Contains(client.Scopes, scope) {
			return false
		}
	}
	return client.ReleaseOwnedSites && validProvisionSpec(spec) && spec.Domain == in.Domains.Primary &&
		provisionAllowed(policy, client, site, &spec) &&
		!slices.ContainsFunc(in.Domains.Domains, func(a HandoffDomainEntry) bool { return !domainPreflightAllowed(client, site, a.Domain) })
}

func AuthorizeTargetDomainPreparation(path string, key ActivationKey, in TargetHandoffDomainAdmission, grant ProvisionGrant) bool {
	spec, ok := in.PreparationSpec(key)
	if !ok || grant.Expires <= time.Now().Unix() {
		return false
	}
	p, err := readAllowlist(path)
	if err != nil || p.NodeID != key.Node {
		return false
	}
	client := p.Clients[grant.Fingerprint]
	return client.Principal == key.Principal && domainPreparationAllowed(p, client, key.Site, in.TargetHandoffDomainInput, spec)
}

func serveTargetHandoffDomainPreparation(cfg Config, node string, w http.ResponseWriter, r *http.Request, site, request, step string) {
	if step != "" && r.Method != http.MethodPost {
		methodFailure(w, "POST")
		return
	}
	if step == "" && r.Method != http.MethodGet && r.Method != http.MethodPut {
		methodFailure(w, "GET, PUT")
		return
	}
	initial, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	if !targetHandoffDomainPreparationAllowed(cfg, initial) {
		writeReleaseError(w, errRevoked)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	if r.URL.RawQuery != "" || r.Header.Get("Content-Encoding") != "" ||
		r.Method == http.MethodGet && (r.ContentLength != 0 || len(r.TransferEncoding) != 0) {
		writeReleaseError(w, errInput)
		return
	}
	key := ActivationKey{Node: node, Principal: initial.Principal, Site: site, Request: request}
	ctx, cancel := context.WithTimeout(r.Context(), 28*time.Second)
	defer cancel()
	authorize := func(in TargetHandoffDomainInput, spec ProvisionSpec) bool {
		client, policy, err := machineAccessWithPolicy(cfg, node, r)
		return ctx.Err() == nil && err == nil && managedAdmissionEqual(initial, client) &&
			targetHandoffDomainPreparationAllowed(cfg, client) && domainPreparationAllowed(policy, client, site, in, spec) &&
			(spec.MessageStorage != "mysql" || cfg.EnableMySQLMessages) && (spec.MySQL == "" || cfg.EnableSiteMySQLTargetHandoff)
	}
	if r.Method == http.MethodGet {
		out, err := cfg.HandoffDomainPreparation.ReadHandoffDomainPreparation(ctx, key, authorize)
		writeTargetDomainPreparation(w, key, out, "", err, http.StatusOK)
		return
	}
	var in TargetHandoffDomainAdmission
	body, err := receiveBytes(w, r, "application/json", 16<<10)
	if err != nil || decodeJSON(body, &in) != nil {
		writeReleaseError(w, errInput)
		return
	}
	spec, ok := in.PreparationSpec(key)
	if !ok {
		writeReleaseError(w, errInput)
		return
	}
	if !authorize(in.TargetHandoffDomainInput, spec) {
		writeReleaseError(w, errRevoked)
		return
	}
	select {
	case cfg.handoffDomainSlots <- struct{}{}:
		defer func() { <-cfg.handoffDomainSlots }()
	default:
		provisionError(w, ErrProvisionBusy)
		return
	}
	peer := r.TLS.PeerCertificates[0]
	fp := sha256.Sum256(peer.Raw)
	grant := ProvisionGrant{Fingerprint: hex.EncodeToString(fp[:]), Expires: peer.NotAfter.Unix()}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	var out ProvisionReceipt
	if step == "" {
		out, err = cfg.HandoffDomainPreparation.PrepareHandoffDomains(ctx, key, in, grant, ip, authorize)
	} else {
		out, err = cfg.HandoffDomainPreparation.ContinueHandoffDomainPreparation(ctx, key, in, grant, ip, step == "reconcile", authorize)
	}
	digest, _ := in.Digest(key)
	writeTargetDomainPreparation(w, key, out, digest, err, http.StatusAccepted)
}

func writeTargetDomainPreparation(w http.ResponseWriter, key ActivationKey, out ProvisionReceipt, expected string, err error, code int) {
	if errors.Is(err, ErrActivationMissing) {
		err = ErrProvisionMissing
	}
	if errors.Is(err, ErrActivationConflict) || errors.Is(err, ErrDomainTaken) {
		err = ErrProvisionConflict
	}
	if err != nil {
		provisionError(w, err)
		return
	}
	if out.Node != key.Node || out.Site != key.Site || out.Request != key.Request || !idPattern.MatchString(out.Task) ||
		!certPattern.MatchString(out.DomainAdmission) || expected != "" && expected != out.DomainAdmission {
		provisionError(w, ErrProvisionConflict)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(out)
}
