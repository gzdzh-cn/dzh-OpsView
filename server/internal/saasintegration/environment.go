package saasintegration

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
)

const EnvironmentCapability = "node.environment.static"

type EnvironmentAuthorization struct {
	Enabled bool   `json:"environment_allowed"`
	MySQL   string `json:"environment_mysql,omitempty"`
}

type EnvironmentIdentity struct {
	Binding, Principal, Fingerprint string
}

type EnvironmentInput struct {
	WebServer   string `json:"web_server,omitempty"`
	LegacyMySQL string `json:"mysql_instance_id,omitempty"`
	Email       string `json:"email,omitempty"`
	AcceptTerms bool   `json:"accept_terms,omitempty"`
}

type EnvironmentCheck struct {
	Item   string `json:"item"`
	State  string `json:"state"`
	Code   string `json:"code,omitempty"`
	Detail string `json:"detail,omitempty"`
}

type EnvironmentOption struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Method  string `json:"install_method,omitempty"`
}

type EnvironmentReceipt struct {
	Request string `json:"request_id"`
	State   string `json:"state"`
	Phase   string `json:"phase"`
	Code    string `json:"code,omitempty"`
}

type EnvironmentStatus struct {
	ManagedProject bool                `json:"managed_project,omitempty"`
	Node           string              `json:"node_id"`
	Binding        string              `json:"binding"`
	Allowed        bool                `json:"allowed"`
	Ready          bool                `json:"ready"`
	Checks         []EnvironmentCheck  `json:"checks"`
	WebServer      string              `json:"web_server,omitempty"`
	WebOptions     []EnvironmentOption `json:"web_options,omitempty"`
	HasEmail       bool                `json:"has_email"`
	TermsAccepted  bool                `json:"terms_accepted"`
	Receipt        *EnvironmentReceipt `json:"receipt,omitempty"`
}

type EnvironmentBackend interface {
	EnvironmentStatus(context.Context, EnvironmentIdentity) (EnvironmentStatus, error)
	EnvironmentRequest(context.Context, EnvironmentIdentity, string, *EnvironmentInput) (EnvironmentReceipt, error)
}

var (
	ErrEnvironmentDenied   = errors.New("ENVIRONMENT_NOT_AUTHORIZED")
	ErrEnvironmentConflict = errors.New("ENVIRONMENT_CONFLICT")
	ErrEnvironmentMissing  = errors.New("ENVIRONMENT_REQUEST_MISSING")
	ErrEnvironmentBlocked  = errors.New("ENVIRONMENT_BLOCKED")
)

func (e *Enrollment) environmentIdentity(client access) (EnvironmentIdentity, bool) {
	if client.Binding == "" || e == nil {
		return EnvironmentIdentity{}, false
	}
	p, err := e.policy()
	if err != nil {
		return EnvironmentIdentity{}, false
	}
	c := p.Enrollment.Connections[client.Binding]
	if c.Revoked || c.Principal != client.Principal || c.Certificate == "" {
		return EnvironmentIdentity{}, false
	}
	return EnvironmentIdentity{c.ID, c.Principal, c.Fingerprint}, true
}

// WithEnvironmentAuthorization keeps the ACL stable across a privileged commit.
func (e *Enrollment) WithEnvironmentAuthorization(id EnvironmentIdentity, apply func() error) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	allowed, _, _, err := e.EnvironmentAccess(id)
	if err != nil {
		return err
	}
	if !allowed {
		return ErrEnvironmentDenied
	}
	return apply()
}

func (e *Enrollment) EnvironmentAccess(id EnvironmentIdentity) (bool, []string, string, error) {
	p, err := e.policy()
	if err != nil {
		return false, nil, "", err
	}
	c := p.Enrollment.Connections[id.Binding]
	if c.Revoked || c.ID != id.Binding || c.Principal == "" || c.Principal != id.Principal || c.Certificate == "" || c.Fingerprint != id.Fingerprint {
		return false, nil, "", ErrEnvironmentDenied
	}
	return c.Environment, c.Ingress, p.NodeID, nil
}

func serveEnvironment(cfg Config, node string, w http.ResponseWriter, r *http.Request) {
	client, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	id, ok := cfg.Enrollment.environmentIdentity(client)
	if !ok || !slices.Contains(client.Scopes, "node.read") {
		writeReleaseError(w, errRevoked)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	request := r.PathValue("request")
	var result any
	if request == "" {
		var status EnvironmentStatus
		status, err = cfg.Environment.EnvironmentStatus(r.Context(), id)
		status.Node, status.Binding = node, id.Binding
		permitted := deploymentPreflightAllowed(cfg, client)
		if status.ManagedProject {
			permitted = cfg.Project != nil && client.ProvisionAutoEnroll && client.ReleaseOwnedSites && (client.AutomaticDomains || len(client.ProvisionDomains)+len(client.ProvisionExact) > 0)
			for _, action := range []string{"install", "sync", "status", "commit", "disable", "backup", "restore"} {
				permitted = permitted && slices.Contains(client.Scopes, projectScope(action))
			}
		}
		if !permitted {
			code := "DEPLOYMENT_CAPABILITIES_REQUIRED"
			for _, check := range status.Checks {
				if check.Code == "INGRESS_ADDRESS_REQUIRED" {
					code = check.Code
				}
			}
			status.Ready = false
			status.Checks = append(status.Checks, EnvironmentCheck{Item: "deployment", State: "blocked", Code: code})
		}
		result = status
	} else {
		if !idPattern.MatchString(request) {
			writeReleaseError(w, errInput)
			return
		}
		var in *EnvironmentInput
		if r.Method == http.MethodPut {
			if !deploymentPreflightAllowed(cfg, client) {
				failure(w, http.StatusUnprocessableEntity, ErrEnvironmentBlocked.Error())
				return
			}
			var input EnvironmentInput
			raw, decodeErr := receiveBytes(w, r, "application/json", 1024)
			if decodeErr != nil || decodeJSON(raw, &input) != nil {
				writeReleaseError(w, errInput)
				return
			}
			in = &input
		}
		result, err = cfg.Environment.EnvironmentRequest(r.Context(), id, request, in)
	}
	if err != nil {
		switch {
		case errors.Is(err, ErrEnvironmentDenied):
			failure(w, http.StatusForbidden, ErrEnvironmentDenied.Error())
		case errors.Is(err, ErrEnvironmentConflict):
			failure(w, http.StatusConflict, ErrEnvironmentConflict.Error())
		case errors.Is(err, ErrEnvironmentMissing):
			failure(w, http.StatusNotFound, ErrEnvironmentMissing.Error())
		case errors.Is(err, ErrEnvironmentBlocked):
			failure(w, http.StatusUnprocessableEntity, ErrEnvironmentBlocked.Error())
		default:
			writeReleaseError(w, errNode)
		}
		return
	}
	if _, stillBound := cfg.Enrollment.environmentIdentity(client); !stillBound {
		writeReleaseError(w, errRevoked)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodPut {
		w.WriteHeader(http.StatusAccepted)
	}
	_ = json.NewEncoder(w).Encode(result)
}
