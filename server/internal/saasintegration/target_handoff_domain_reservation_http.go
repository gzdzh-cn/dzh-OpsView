package saasintegration

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"regexp"
	"slices"
	"time"
)

const TargetHandoffDomainReservationScope = "site.handoff.target.domains_reserve"

var targetHandoffDomainReservationPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/target-handoffs/([a-f0-9]{32})/domain-reservation$")

type TargetHandoffDomainReservationBackend interface {
	ReserveHandoffDomains(context.Context, ActivationKey, TargetHandoffDomainCheck, TargetHandoffDomainAdmission, string, func() bool) error
	ReadHandoffDomainReservation(context.Context, ActivationKey, func(TargetHandoffDomainInput, string) bool) (TargetHandoffDomainReservation, error)
}

func targetHandoffDomainReservationAllowed(cfg Config, client access) bool {
	return cfg.HandoffDomainReservation != nil && targetHandoffDomainPreflightAllowed(cfg, client) &&
		slices.Contains(client.Scopes, TargetHandoffDomainReservationScope)
}

func serveTargetHandoffDomainReservation(cfg Config, node string, w http.ResponseWriter, r *http.Request, site, request string) {
	if r.Method != http.MethodGet && r.Method != http.MethodPut {
		methodFailure(w, "GET, PUT")
		return
	}
	initial, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	if !targetHandoffDomainReservationAllowed(cfg, initial) {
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
	authorize := func(in TargetHandoffDomainInput, mysql string) bool {
		client, policy, err := machineAccessWithPolicy(cfg, node, r)
		main := ProvisionSpec{Domain: in.Domains.Primary, MySQL: mysql}
		return ctx.Err() == nil && err == nil && managedAdmissionEqual(initial, client) &&
			targetHandoffDomainReservationAllowed(cfg, client) && provisionAllowed(policy, client, site, &main) &&
			(mysql == "" || cfg.EnableSiteMySQLTargetHandoff && slices.Contains(client.Scopes, MySQLHandoffPrepareScope)) &&
			!slices.ContainsFunc(in.Domains.Domains, func(a HandoffDomainEntry) bool { return !domainPreflightAllowed(client, site, a.Domain) })
	}
	if r.Method == http.MethodGet {
		out, err := cfg.HandoffDomainReservation.ReadHandoffDomainReservation(ctx, key, authorize)
		writeTargetDomainReservation(w, out, err)
		return
	}
	var in struct {
		TargetHandoffDomainAdmission
		Nginx         string `json:"nginx_id"`
		NginxRevision int    `json:"nginx_revision"`
	}
	body, err := receiveBytes(w, r, "application/json", 16<<10)
	if err != nil || decodeJSON(body, &in) != nil || !idPattern.MatchString(in.Nginx) || in.NginxRevision < 1 {
		writeReleaseError(w, errInput)
		return
	}
	digest, valid := in.Digest(key)
	if !valid {
		writeReleaseError(w, errInput)
		return
	}
	allow := func() bool { return authorize(in.TargetHandoffDomainInput, in.TargetMySQL()) }
	if !allow() {
		writeReleaseError(w, errRevoked)
		return
	}
	read := func() (TargetHandoffDomainReservation, error) {
		out, err := cfg.HandoffDomainReservation.ReadHandoffDomainReservation(ctx, key, authorize)
		if err == nil && (!out.Valid(key, in.TargetHandoffDomainInput) || out.ProofSHA != digest ||
			out.Nginx != in.Nginx || out.NginxRevision != in.NginxRevision || out.MySQLInstance != in.TargetMySQL()) {
			return TargetHandoffDomainReservation{}, ErrActivationConflict
		}
		return out, err
	}
	select {
	case cfg.handoffDomainSlots <- struct{}{}:
		defer func() { <-cfg.handoffDomainSlots }()
	default:
		writeActivationError(w, ErrActivationBusy)
		return
	}
	// Once held, checking the exact receipt does not require DNS or Nginx
	// to be healthy. They must be checked anew before any later operation.
	if out, err := read(); !errors.Is(err, ErrActivationMissing) {
		writeTargetDomainReservation(w, out, err)
		return
	}
	if firstUnreadyHandoffDomain(ctx, net.DefaultResolver, cfg, in.Domains) != "" {
		provisionError(w, ErrProvisionPreflight)
		return
	}
	fresh, err := cfg.CheckHandoffDomains(ctx, key, in.Domains, in.Bytes)
	if err != nil {
		writeActivationError(w, err)
		return
	}
	if fresh.Blocker != "" || fresh.BlockingDomain != "" || fresh.Nginx != in.Nginx || fresh.NginxRevision != in.NginxRevision {
		provisionError(w, ErrProvisionPreflight)
		return
	}
	fresh.Node, fresh.Site, fresh.Request = node, site, request
	fresh.Source, fresh.Archive, fresh.Release, fresh.DomainsSHA, fresh.Bytes = in.Source, in.Archive, in.Release, in.DomainsSHA, in.Bytes
	fresh.State = "domain_preflight_verified"
	fresh.SiteExpiresAt = in.SiteExpiresAt
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if err := cfg.HandoffDomainReservation.ReserveHandoffDomains(ctx, key, fresh, in.TargetHandoffDomainAdmission, ip, allow); err != nil {
		writeActivationError(w, err)
		return
	}
	out, err := read()
	writeTargetDomainReservation(w, out, err)
}

func writeTargetDomainReservation(w http.ResponseWriter, out TargetHandoffDomainReservation, err error) {
	if err != nil {
		writeActivationError(w, err)
		return
	}
	if out.State != "domains_reserved" || !certPattern.MatchString(out.ProofSHA) {
		writeActivationError(w, ErrActivationConflict)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
