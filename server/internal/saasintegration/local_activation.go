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

// LocalTestIngress is an operator setting for a disposable loopback listener.
// It does not authorize real DNS hosts, customer deployments, or plain HTTP
// outside of the node. No caller-supplied addresses are accepted.
type LocalTestIngress struct {
	Nginx string `json:"nginx_id"`
	Port  int    `json:"port"`
}

type LocalChange struct {
	Action, Node, Principal, Site, Request, Expected, Upload, Manifest, Rollback string
}

type LocalActivation struct {
	State    string `json:"state"`
	Revision string `json:"revision"`
	Manifest string `json:"manifest_sha256"`
	Active   string `json:"active_revision"`
}

var localActivationPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/test-activations/([a-f0-9]{32})$")

func serveLocalActivation(cfg Config, node string, w http.ResponseWriter, r *http.Request, m []string) {
	if r.Method != http.MethodGet && r.Method != http.MethodPut {
		methodFailure(w, "GET, PUT")
		return
	}
	site, request := m[1], m[2]
	client, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	scope := "release.test_activate"
	if r.Method == http.MethodGet {
		scope = "release.read"
	}
	permitted := func(a access) bool {
		return client.Principal == a.Principal && slices.Contains(a.Scopes, scope) && slices.Contains(a.ReleaseSites, site)
	}
	if !permitted(client) {
		writeReleaseError(w, errRevoked)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	authorize := func() bool { a, e := machineAccess(cfg, node, r); return e == nil && permitted(a) }
	change := LocalChange{Node: node, Principal: client.Principal, Site: site, Request: request, Action: "status"}
	if r.Method == http.MethodPut {
		var body struct {
			Previous *string `json:"expected_revision"`
			Upload   string  `json:"upload_request_id,omitempty"`
			Manifest string  `json:"manifest_sha256,omitempty"`
			Rollback string  `json:"rollback_revision,omitempty"`
		}
		raw, err := receiveBytes(w, r, "application/json", 2048)
		if err != nil || decodeJSON(raw, &body) != nil || body.Previous == nil ||
			(*body.Previous != "" && !idPattern.MatchString(*body.Previous)) {
			writeReleaseError(w, errInput)
			return
		}
		change.Expected, change.Upload, change.Manifest, change.Rollback = *body.Previous, body.Upload, body.Manifest, body.Rollback
		switch {
		case idPattern.MatchString(body.Upload) && certPattern.MatchString(body.Manifest) && body.Rollback == "":
			change.Action = "activate"
		case body.Upload == "" && body.Manifest == "" && idPattern.MatchString(body.Rollback) && change.Expected != "" && body.Rollback != change.Expected:
			change.Action = "rollback"
		default:
			writeReleaseError(w, errInput)
			return
		}
	} else if r.ContentLength != 0 {
		writeReleaseError(w, errInput)
		return
	}

	select {
	case cfg.activationSlots <- struct{}{}:
		defer func() { <-cfg.activationSlots }()
	default:
		writeReleaseError(w, errInboxBusy)
		return
	}
	if change.Action == "activate" {
		// Prevent cancel/copy races while the executor opens the verified blob
		// set. This also serializes change requests across the local fixture.
		cfg.inbox.mu.Lock()
		defer cfg.inbox.mu.Unlock()
	}
	if !authorize() {
		writeReleaseError(w, errRevoked)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()
	watching := make(chan struct{})
	defer close(watching)
	go func() {
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-watching:
				return
			case <-tick.C:
				if !authorize() {
					cancel()
					return
				}
			}
		}
	}()
	result, err := cfg.ChangeLocalRelease(ctx, change)
	if !authorize() {
		writeReleaseError(w, errRevoked)
		return
	}
	if err != nil {
		failure(w, http.StatusServiceUnavailable, "ACTIVATION_RECONCILIATION_REQUIRED")
		return
	}
	switch result.State {
	case "active", "completed", "reconcile", "missing", "conflict", "candidate_failed", "package_rejected", "disk_insufficient", "drift", "blocked":
	default:
		failure(w, http.StatusServiceUnavailable, "ACTIVATION_RECONCILIATION_REQUIRED")
		return
	}
	if cfg.AuditRelease != nil && r.Method == http.MethodPut {
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		cfg.AuditRelease("test-"+change.Action+"-"+result.State, site, request, client.Principal, ip)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}
