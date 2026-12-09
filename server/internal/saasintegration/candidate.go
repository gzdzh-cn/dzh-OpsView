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

type CandidateInput struct {
	Action, Node, Principal, Site, Resource, Request string
	ResourceVersion                                  int
	Upload, Manifest                                 string
	DomainHandoff                                    TargetDomainReleaseBinding
}

type CandidateReceipt struct {
	Node            string `json:"node_id"`
	Site            string `json:"site_id"`
	Request         string `json:"request_id"`
	State           string `json:"state"`
	ResourceVersion int    `json:"resource_version"`
	Manifest        string `json:"manifest_sha256,omitempty"`
}

const candidateScope = "release.candidate"

var candidatePath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/candidates/([a-f0-9]{32})$")

func serveCandidate(cfg Config, node string, w http.ResponseWriter, r *http.Request, site, request string, group bool) {
	if r.Method != http.MethodGet && r.Method != http.MethodPut {
		methodFailure(w, "GET, PUT")
		return
	}
	client, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	if !slices.Contains(client.Scopes, candidateScope) {
		writeReleaseError(w, errRevoked)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	in := CandidateInput{Action: "status", Node: node, Principal: client.Principal, Site: site, Request: request}
	if r.Method == http.MethodPut {
		var body struct {
			Version  int    `json:"resource_version"`
			Upload   string `json:"upload_request_id"`
			Manifest string `json:"manifest_sha256"`
		}
		b, err := receiveBytes(w, r, "application/json", 1024)
		if err != nil || decodeJSON(b, &body) != nil || body.Version < 1 || !idPattern.MatchString(body.Upload) || !certPattern.MatchString(body.Manifest) {
			writeReleaseError(w, errInput)
			return
		}
		in.Action, in.ResourceVersion, in.Upload, in.Manifest = "verify", body.Version, body.Upload, body.Manifest
	} else if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.Header.Get("Content-Encoding") != "" {
		writeReleaseError(w, errInput)
		return
	}

	select {
	case cfg.candidateSlots <- struct{}{}:
		defer func() { <-cfg.candidateSlots }()
	default:
		writeReleaseError(w, errInboxBusy)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	resolve := func(ctx context.Context, a access) (string, error) {
		id, err := resolveManagedSite(ctx, cfg, node, a, site)
		if err != nil || id == "" || a.ManagedSites[site] != "" {
			return id, err
		}
		ready, err := cfg.Provision.OwnsPrepared(ctx, ProvisionKey{Node: node, Principal: a.Principal, Site: site})
		if err != nil || !ready {
			return "", err
		}
		return id, nil
	}
	if group {
		in.DomainHandoff, err = resolveTargetDomainRelease(ctx, cfg, node, r, client, site, request, candidateScope, in.Action == "verify")
		if err != nil {
			writeActivationError(w, targetDomainActivationError(err))
			return
		}
		target := in.DomainHandoff.Target
		if in.Action == "verify" && (in.ResourceVersion != target.Version || in.Upload != request || in.Manifest != target.Claim().Manifest) {
			writeActivationError(w, ErrActivationConflict)
			return
		}
		in.Resource = target.Resource
	} else {
		in.Resource, err = resolve(ctx, client)
		if err != nil {
			failure(w, http.StatusServiceUnavailable, "CANDIDATE_UNAVAILABLE")
			return
		}
		if in.Resource == "" {
			failure(w, http.StatusNotFound, "SITE_NOT_FOUND")
			return
		}
	}
	authorize := func(ctx context.Context) bool {
		if group {
			current, err := resolveTargetDomainRelease(ctx, cfg, node, r, client, site, request, candidateScope, false)
			return err == nil && current == in.DomainHandoff
		}
		latest, err := machineAccess(cfg, node, r)
		if err != nil || !managedAdmissionEqual(client, latest) || !slices.Contains(latest.Scopes, candidateScope) {
			return false
		}
		id, err := resolve(ctx, latest)
		return err == nil && id == in.Resource
	}
	fault := ""
	defer func() {
		if !group && fault != "" {
			cfg.inbox.recordPublishFault(releaseRecord{releaseReceipt: releaseReceipt{Node: node, Site: site, Request: request}, Principal: client.Principal}, "candidate", fault)
		}
	}()
	if in.Action == "verify" {
		// Copy only verified inbox bytes, with cancellation locked out until
		// the independent candidate reader has finished with the package.
		cfg.inbox.mu.Lock()
		defer cfg.inbox.mu.Unlock()
	}
	if !authorize(ctx) {
		writeReleaseError(w, errRevoked)
		return
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-done:
				return
			case <-ticker.C:
				if !authorize(ctx) {
					cancel()
					return
				}
			}
		}
	}()
	out, err := cfg.CheckCandidate(ctx, in)
	checkContext, stopCheck := context.WithTimeout(r.Context(), time.Second)
	defer stopCheck()
	if checkContext.Err() == nil && !authorize(checkContext) {
		writeReleaseError(w, errRevoked)
		return
	}
	if err != nil || ctx.Err() != nil {
		fault = "CANDIDATE_UNAVAILABLE"
		failure(w, http.StatusServiceUnavailable, "CANDIDATE_UNAVAILABLE")
		return
	}
	if group && out.State == "static_verified" {
		failure(w, http.StatusServiceUnavailable, "CANDIDATE_UNAVAILABLE")
		return
	}
	switch out.State {
	case "missing":
		failure(w, http.StatusNotFound, "CANDIDATE_NOT_FOUND")
		return
	case "static_verified", "runtime_verified", "pending_verification", "conflict", "drift", "blocked", "package_rejected", "candidate_failed", "cdn_unavailable", "disk_insufficient":
	default:
		failure(w, http.StatusServiceUnavailable, "CANDIDATE_UNAVAILABLE")
		return
	}
	switch out.State {
	case "candidate_failed":
		fault = "CANDIDATE_FAILED"
	case "disk_insufficient":
		fault = "RELEASE_STAGING_FULL"
	}
	out.Node, out.Site, out.Request = node, site, request
	if r.Method == http.MethodPut && cfg.AuditRelease != nil {
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		event := "candidate-" + out.State
		if group {
			event = "domain-handoff-" + event
		}
		cfg.AuditRelease(event, site, request, client.Principal, ip)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
