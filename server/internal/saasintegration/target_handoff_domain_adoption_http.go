package saasintegration

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"regexp"
	"slices"
	"time"
)

const TargetHandoffDomainAdoptionScope = "site.handoff.target.domains_adopt"

var targetDomainAdoptionPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/target-handoffs/([a-f0-9]{32})/domain-adoption(/verify)?$")

type TargetDomainAdoptionBackend interface {
	ReadDomainAdoption(context.Context, ActivationKey, DomainPreparationAuthorization) (TargetDomainAdoptionReceipt, error)
	RegisterDomainAdoption(context.Context, ActivationKey, SourceDomainRetirementAttestation, string, DomainPreparationAuthorization) (TargetDomainAdoptionReceipt, error)
	VerifyRegisteredDomainAdoption(context.Context, ActivationKey, DomainPreparationAuthorization) (TargetDomainAdoptionReceipt, error)
}

func targetDomainAdoptionAllowed(cfg Config, client access) bool {
	_, ok := cfg.SiteTargetHandoff.(TargetDomainAdoptionBackend)
	return ok && slices.Contains(client.Scopes, TargetHandoffDomainAdoptionScope) && targetDomainRuntimeAllowed(cfg, client)
}

func serveTargetDomainAdoption(cfg Config, node string, w http.ResponseWriter, r *http.Request, site, request, step string) {
	switch {
	case step == "" && r.Method != http.MethodGet && r.Method != http.MethodPut:
		methodFailure(w, "GET, PUT")
		return
	case step != "" && r.Method != http.MethodPost:
		methodFailure(w, "POST")
		return
	}
	initial, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	if !targetDomainAdoptionAllowed(cfg, initial) {
		writeReleaseError(w, errRevoked)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	if r.URL.RawQuery != "" || r.Header.Get("Content-Encoding") != "" ||
		r.Method != http.MethodPut && (r.ContentLength != 0 || len(r.TransferEncoding) != 0) {
		writeReleaseError(w, errInput)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	key := ActivationKey{Node: node, Principal: initial.Principal, Site: site, Request: request}
	auth := func(in TargetHandoffDomainInput, spec ProvisionSpec) bool {
		current, policy, err := machineAccessWithPolicy(cfg, node, r)
		return ctx.Err() == nil && err == nil && managedAdmissionEqual(initial, current) &&
			targetDomainAdoptionAllowed(cfg, current) && domainPreparationAllowed(policy, current, site, in, spec) &&
			(spec.MySQL == "" || cfg.EnableSiteMySQLTargetHandoff && slices.Contains(current.Scopes, MySQLHandoffPrepareScope)) &&
			(spec.MessageStorage != "mysql" || cfg.EnableMySQLMessages)
	}
	backend := cfg.SiteTargetHandoff.(TargetDomainAdoptionBackend)
	var out TargetDomainAdoptionReceipt
	var in SourceDomainRetirementAttestation
	switch r.Method {
	case http.MethodGet:
		out, err = backend.ReadDomainAdoption(ctx, key, auth)
	case http.MethodPut:
		raw, readErr := receiveBytes(w, r, "application/json", 8<<10)
		if readErr != nil || decodeJSON(raw, &in) != nil || !in.Valid(time.Now()) || in.Domain.Source.TargetNode != node ||
			in.Domain.Source.TargetRequest != request || in.Domain.Source.Site != site {
			writeReleaseError(w, errInput)
			return
		}
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		out, err = backend.RegisterDomainAdoption(ctx, key, in, ip, auth)
	case http.MethodPost:
		out, err = backend.VerifyRegisteredDomainAdoption(ctx, key, auth)
	}
	if err != nil {
		writeActivationError(w, targetDomainActivationError(err))
		return
	}
	if !out.Valid(key) || out.Verified != (step == "/verify") ||
		r.Method == http.MethodPut && (out.Installation != in.Domain || out.SourceRetired != in.RetiredAt) {
		writeActivationError(w, ErrActivationConflict)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
