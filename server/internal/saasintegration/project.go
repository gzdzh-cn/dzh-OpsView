package saasintegration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

// ProjectCall carries only server-authenticated identity fields to the local executor.
type ProjectCall struct {
	Node, Principal, Binding, Fingerprint, Site, Code, Action, Request string
}

func projectScope(action string) string {
	switch action {
	case "metrics-system", "metrics-sites", "metrics-projects", "metrics-capabilities":
		return "metrics.read"
	case "files":
		return SiteEditScope
	case "platform", "capabilities", "task", "inspect", "directories", "checksum":
		return "site.read"
	case "preflight", "repair-install", "install", "upgrade", "reserve":
		return "site.provision"
	case "status", "history":
		return "site.read"
	case "certificate":
		return RenewCertificateScope
	case "logs":
		return SiteDiagnosticsScope
	case "download":
		return SiteRecycleScope
	case "disable", "clear", "restart", "start", "stop":
		return SitePolicyWriteScope
	case "backup", "remove", "cancel-install":
		return SiteRecycleScope
	case "restore", "reserve-restore":
		return SiteRestoreScope
	case "sync", "preview", "ack", "prepare":
		return "release.write"
	case "commit", "rollback":
		return activationScope
	}
	return ""
}
func (p ProjectCall) permitted(a access) bool {
	scope := projectScope(p.Action)
	return scope != "" && a.Binding != "" && p.Binding == a.Binding && p.Principal == a.Principal && a.ProvisionAutoEnroll && a.ReleaseOwnedSites && slices.Contains(a.Scopes, scope) && idPattern.MatchString(p.Site) && idPattern.MatchString(p.Request)
}

// AllowsLocalBudget checks the current machine binding independently from
// the executor's per-project resource opt-in. Metrics access grants no control.
func AllowsLocalBudget(file, node, principal, host string) bool {
	policy, err := readAllowlist(file)
	if err != nil || policy.NodeID != node || principal == "" {
		return false
	}
	for _, client := range policy.Clients {
		if client.Principal == principal && client.Binding != "" && client.ProvisionAutoEnroll && client.ReleaseOwnedSites && slices.Contains(client.Scopes, "site.read") && provisionDomainAllowed(client, host) {
			return true
		}
	}
	return false
}

func (p ProjectCall) Authorized(file string) bool {
	policy, err := readAllowlist(file)
	return err == nil && policy.NodeID == p.Node && p.permitted(policy.Clients[p.Fingerprint])
}
func (p ProjectCall) AllowsDomain(file, host string) bool {
	policy, err := readAllowlist(file)
	if err != nil || policy.NodeID != p.Node {
		return false
	}
	client := policy.Clients[p.Fingerprint]
	return p.permitted(client) && provisionDomainAllowed(client, host)
}
func serveProject(cfg Config, node string, w http.ResponseWriter, r *http.Request, action string) {
	if !requireReleaseNode(node, w, r) {
		return
	}
	client, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	if action == "control" {
		action = r.Header.Get("OpsView-Operation")
		switch action {
		case "status", "history", "disable", "clear", "sync", "preview", "ack", "prepare", "commit", "rollback":
		default:
			writeReleaseError(w, errInput)
			return
		}
	}
	if strings.HasPrefix(action, "metrics-") {
		if action == "metrics-sites" || action == "metrics-projects" {
			var refs []struct{ Code, Site, Request string }
			if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&refs) != nil || len(refs) > 32 {
				writeReleaseError(w, errInput)
				return
			}
			for _, ref := range refs {
				if !idPattern.MatchString(ref.Site) || !idPattern.MatchString(ref.Request) {
					writeReleaseError(w, errInput)
					return
				}
				if cfg.IsSiteDetached != nil {
					detached, e := cfg.IsSiteDetached(r.Context(), node, ref.Site, "")
					if e != nil || detached {
						writeReleaseError(w, errRevoked)
						return
					}
				}
			}
			body, _ := json.Marshal(refs)
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
	}
	fp := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
	call := ProjectCall{Node: node, Principal: client.Principal, Binding: client.Binding, Fingerprint: hex.EncodeToString(fp[:]), Action: action, Site: r.Header.Get("X-Site-ID"), Code: r.Header.Get("SaaS-Site-Code"), Request: r.Header.Get("SaaS-Request-ID")}
	if r.Method != http.MethodPost || !call.permitted(client) || strings.ContainsAny(call.Code, "/\\.") {
		writeReleaseError(w, errRevoked)
		return
	}
	if cfg.IsSiteDetached != nil && !strings.HasPrefix(action, "metrics-") {
		detached, err := cfg.IsSiteDetached(r.Context(), node, call.Site, "")
		if err != nil || detached {
			writeReleaseError(w, errRevoked)
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	control := http.NewResponseController(w)
	_ = control.SetWriteDeadline(time.Now().Add(10 * time.Minute))
	_ = control.SetReadDeadline(time.Now().Add(2 * time.Minute))
	r.Body = http.MaxBytesReader(w, r.Body, 512<<20)
	cfg.Project(w, r.WithContext(ctx), call)
}

func (p ProjectCall) CanIssueCertificate(file, domain string) bool {
	policy, err := readAllowlist(file)
	if err != nil || policy.NodeID != p.Node {
		return false
	}
	client := policy.Clients[p.Fingerprint]
	scope := preparedCertificateScope
	if p.Action == "certificate" {
		scope = RenewCertificateScope
	}
	return p.permitted(client) && provisionDomainAllowed(client, domain) && slices.Contains(client.Scopes, scope)
}
