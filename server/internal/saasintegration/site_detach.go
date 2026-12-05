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

const SiteDetachScope = "site.detach"

var siteDetachPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/detach-requests/([a-f0-9]{32})(/preflight)?$")

type SiteDetachSpec struct {
	Version       int    `json:"resource_version"`
	PolicyVersion int    `json:"policy_version"`
	Installed     string `json:"installed_revision"`
}

func (s SiteDetachSpec) Valid() bool {
	return s.Version > 0 && s.PolicyVersion > 0 && (s.Installed == "" || idPattern.MatchString(s.Installed))
}

type SiteDetachPreview struct {
	Node     string `json:"node_id"`
	Site     string `json:"site_id"`
	Request  string `json:"request_id"`
	Domain   string `json:"domain"`
	Mode     string `json:"mode"`
	Token    string `json:"confirmation"`
	Expires  string `json:"expires_at"`
	Retained bool   `json:"resources_retained"`
	SiteDetachSpec
}

type SiteDetachReceipt struct {
	Node       string `json:"node_id"`
	Site       string `json:"site_id"`
	Request    string `json:"request_id"`
	State      string `json:"state"`
	DetachedAt string `json:"detached_at"`
	Retained   bool   `json:"resources_retained"`
	SiteDetachSpec
}

// Internal identity is used only to authorize the original receipt after
// ordinary machine resolution has stopped returning a detached site.
type SiteDetachBinding struct {
	Resource, Domain string
}

type SiteDetachBackend interface {
	Preview(context.Context, ActivationKey, SiteDetachBinding, SiteDetachSpec, func() bool) (SiteDetachPreview, error)
	Detach(context.Context, ActivationKey, SiteDetachBinding, SiteDetachSpec, string, string, func() bool) (SiteDetachReceipt, error)
	Receipt(context.Context, ActivationKey) (SiteDetachReceipt, SiteDetachBinding, error)
}

func AuthorizeSiteDetach(path string, key ActivationKey, binding SiteDetachBinding, grant ProvisionGrant) bool {
	return key.Valid() && authorizeManagedBinding(path, ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site},
		binding.Resource, binding.Domain, grant, SiteDetachScope)
}

func serveSiteDetach(cfg Config, node string, w http.ResponseWriter, r *http.Request, site, request string, preflight bool) {
	if preflight && r.Method != http.MethodPost {
		methodFailure(w, "POST")
		return
	}
	if !preflight && r.Method != http.MethodGet && r.Method != http.MethodPut {
		methodFailure(w, "GET, PUT")
		return
	}
	client, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	if !slices.Contains(client.Scopes, SiteDetachScope) {
		writeReleaseError(w, errRevoked)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	if r.URL.RawQuery != "" || r.Method == http.MethodGet && r.ContentLength != 0 {
		writeReleaseError(w, errInput)
		return
	}
	var body struct {
		SiteDetachSpec
		Token string `json:"confirmation,omitempty"`
	}
	if r.Method != http.MethodGet {
		raw, err := receiveBytes(w, r, "application/json", 1024)
		if err != nil || decodeJSON(raw, &body) != nil || !body.Valid() ||
			(preflight && body.Token != "") || (!preflight && !idPattern.MatchString(body.Token)) {
			writeReleaseError(w, errInput)
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	key := ActivationKey{Node: node, Principal: client.Principal, Site: site, Request: request}
	peer := r.TLS.PeerCertificates[0]
	fp := sha256.Sum256(peer.Raw)
	grant := ProvisionGrant{Fingerprint: hex.EncodeToString(fp[:]), Expires: peer.NotAfter.Unix()}
	recorded, binding, err := cfg.SiteDetach.Receipt(ctx, key)
	authorize := func() bool { return ctx.Err() == nil && AuthorizeSiteDetach(cfg.Allowlist, key, binding, grant) }
	var out any
	switch {
	case err == nil:
		if !authorize() {
			writeReleaseError(w, errRevoked)
			return
		}
		if preflight || r.Method == http.MethodPut && recorded.SiteDetachSpec != body.SiteDetachSpec {
			writeActivationError(w, ErrActivationConflict)
			return
		}
		out = recorded
	case !errors.Is(err, ErrActivationMissing) || r.Method == http.MethodGet:
		writeActivationError(w, err)
		return
	default:
		resource, err := resolveManagedSite(ctx, cfg, node, client, site)
		if err != nil {
			writeActivationError(w, err)
			return
		}
		if resource == "" {
			// A concurrent PUT can persist the original receipt after our
			// first lookup and before normal managed-site resolution.
			if !preflight {
				recorded, binding, err = cfg.SiteDetach.Receipt(ctx, key)
				if err == nil && authorize() && recorded.SiteDetachSpec == body.SiteDetachSpec {
					out = recorded
					break
				}
				if err == nil {
					err = ErrActivationConflict
					if !authorize() {
						err = ErrActivationDenied
					}
				}
				writeActivationError(w, err)
			} else {
				writeActivationError(w, ErrActivationMissing)
			}
			return
		}
		row, err := cfg.ReadManagedSite(ctx, resource)
		if err != nil || row == nil || len(row.Domains) != 1 {
			writeActivationError(w, ErrActivationConflict)
			return
		}
		binding = SiteDetachBinding{Resource: resource, Domain: row.Domains[0]}
		if !authorize() {
			writeReleaseError(w, errRevoked)
			return
		}
		select {
		case cfg.managedReadSlots <- struct{}{}:
			defer func() { <-cfg.managedReadSlots }()
		default:
			writeReleaseError(w, errInboxBusy)
			return
		}
		if preflight {
			out, err = cfg.SiteDetach.Preview(ctx, key, binding, body.SiteDetachSpec, authorize)
		} else {
			ip, _, _ := net.SplitHostPort(r.RemoteAddr)
			out, err = cfg.SiteDetach.Detach(ctx, key, binding, body.SiteDetachSpec, body.Token, ip, authorize)
		}
		if err != nil {
			writeActivationError(w, err)
			return
		}
	}
	if !authorize() {
		writeReleaseError(w, errRevoked)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
