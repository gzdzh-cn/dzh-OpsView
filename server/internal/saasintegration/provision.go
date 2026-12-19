package saasintegration

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	deploymentPreflightPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/deployment-preflight$")
	provisionCheckPath      = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/provision-preflight$")
	provisionRequestPath    = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/provisions/([a-f0-9]{32})(?:/(resume|reconcile|abandon))?$")
	ErrProvisionConflict    = errors.New("PROVISION_CONFLICT")
	ErrProvisionAbandoned   = errors.New("PROVISION_ABANDONED")
	ErrProvisionPreflight   = errors.New("PROVISION_PREFLIGHT_STALE")
	ErrProvisionMissing     = errors.New("PROVISION_NOT_FOUND")
	ErrProvisionBusy        = errors.New("PROVISION_BUSY")
	ErrProvisionDenied      = errRevoked
)

type ProvisionKey struct{ Node, Principal, Site, Request string }

const MySQLMessagesCapability = "site.messages.mysql"
const ProvisionAbandonScope = "site.provision.abandon"
const MySQLHandoffPrepareScope = "site.handoff.mysql.prepare"

type MySQLHandoffPreparation struct {
	Charset   string `json:"character_set"`
	Collation string `json:"collation"`
	Privilege string `json:"privilege"`
}

func (r MySQLHandoffPreparation) Valid(messages bool) bool {
	return mysqlHandoffSetting.MatchString(r.Charset) && mysqlHandoffSetting.MatchString(r.Collation) &&
		(r.Privilege == "readwrite" || !messages && (r.Privilege == "readonly" || r.Privilege == "admin"))
}

type ProvisionSpec struct {
	PlatformPublic bool                     `json:"platform_public,omitempty"`
	Domain         string                   `json:"domain"`
	Name           string                   `json:"name"`
	Bytes          int64                    `json:"estimated_bytes"`
	MySQL          string                   `json:"mysql_instance_id,omitempty"`
	MessageStorage string                   `json:"message_storage,omitempty"`
	RestoreMySQL   *MySQLHandoffPreparation `json:"restore_mysql,omitempty"`
}

type ProvisionGrant struct {
	Fingerprint string
	Expires     int64
}

type ProvisionCheck struct {
	Node    string `json:"node_id"`
	Site    string `json:"site_id"`
	Domain  string `json:"domain"`
	Blocker string `json:"local_blocker,omitempty"`
	DNS     string `json:"dns,omitempty"`
	Token   string `json:"preflight_token,omitempty"`
	Expires string `json:"expires_at,omitempty"`
}

// A successful preparation deliberately does not claim a published version.
type ProvisionReceipt struct {
	Fault           *TaskFault `json:"fault,omitempty"`
	Node            string     `json:"node_id"`
	Site            string     `json:"site_id"`
	Request         string     `json:"request_id"`
	Task            string     `json:"task_id"`
	State           string     `json:"state"`
	Revision        int        `json:"resource_version,omitempty"`
	Reconcile       bool       `json:"reconciliation_required"`
	CanResume       bool       `json:"can_resume"`
	CanReconcile    bool       `json:"can_reconcile"`
	DomainAdmission string     `json:"admission_sha256,omitempty"`
}

type ProvisionAbandonReceipt struct {
	Node     string `json:"node_id"`
	Site     string `json:"site_id"`
	Request  string `json:"request_id"`
	State    string `json:"state"`
	SealedAt string `json:"sealed_at"`
}

type ProvisionBackend interface {
	Check(context.Context, ProvisionKey, ProvisionSpec, bool, func() bool) (ProvisionCheck, error)
	Submit(context.Context, ProvisionKey, ProvisionSpec, string, ProvisionGrant, string, func() bool) (ProvisionReceipt, error)
	Status(context.Context, ProvisionKey) (ProvisionReceipt, error)
	Resolve(context.Context, ProvisionKey) (string, error)
	OwnsPrepared(context.Context, ProvisionKey) (bool, error)
	ManualBindingAvailable(context.Context, string, string) (bool, error)
	List(context.Context, ProvisionKey, string, int) ([]string, error)
	Continue(context.Context, ProvisionKey, ProvisionGrant, string, bool, func(ProvisionSpec) bool) (ProvisionReceipt, error)
	Abandon(context.Context, ProvisionKey, bool, string, func() bool) (ProvisionAbandonReceipt, error)
}

func validProvisionSpec(in ProvisionSpec) bool {
	return validPreflightDomain(in.Domain) && len(in.Name) <= 240 && utf8.ValidString(in.Name) && in.Name != "" &&
		strings.TrimSpace(in.Name) == in.Name && strings.IndexFunc(in.Name, unicode.IsControl) < 0 &&
		in.Bytes > 0 && in.Bytes <= maxPackageBytes && (in.MySQL == "" || idPattern.MatchString(in.MySQL)) &&
		(in.MessageStorage == "" || in.MessageStorage == "mysql" && idPattern.MatchString(in.MySQL)) &&
		(!in.PlatformPublic || in.MySQL == "" && in.MessageStorage == "" && in.RestoreMySQL == nil) &&
		(in.RestoreMySQL == nil || idPattern.MatchString(in.MySQL) && in.RestoreMySQL.Valid(in.MessageStorage == "mysql"))
}

func provisionAllowed(p allowlist, client access, site string, in *ProvisionSpec) bool {
	if !slices.Contains(client.Scopes, "site.provision") || !client.ProvisionAutoEnroll && !slices.Contains(client.ProvisionSites, site) {
		return false
	}
	for _, a := range p.Clients {
		if a.ManagedSites[site] != "" || (a.Principal != client.Principal && slices.Contains(a.ProvisionSites, site)) {
			return false
		}
	}
	if in == nil {
		return true
	}
	return (in.MessageStorage != "mysql" || slices.Contains(client.Scopes, MySQLMessagesCapability)) &&
		(in.RestoreMySQL == nil || slices.Contains(client.Scopes, MySQLHandoffPrepareScope)) &&
		(in.MySQL == "" || slices.Contains(client.MySQL, in.MySQL)) && provisionDomainAllowed(client, in.Domain)
}

func provisionDomainAllowed(client access, domain string) bool {
	return (client.AutomaticDomains && validPreflightDomain(domain)) || slices.Contains(client.ProvisionExact, domain) || slices.ContainsFunc(client.ProvisionDomains, func(suffix string) bool {
		return strings.HasSuffix(domain, "."+suffix)
	})
}

// AuthorizeProvision is used by the existing queue before it reaches an executor.
// Requests reserved by a revoked or expired certificate cannot create resources.
func AuthorizeProvision(path string, key ProvisionKey, in ProvisionSpec, grant ProvisionGrant) bool {
	if time.Now().Unix() >= grant.Expires || !validProvisionSpec(in) {
		return false
	}
	p, err := readAllowlist(path)
	if err != nil || p.NodeID != key.Node {
		return false
	}
	client := p.Clients[grant.Fingerprint]
	return client.Principal == key.Principal && provisionAllowed(p, client, key.Site, &in)
}

// This capability is only advertised when a new site can complete the
// machine workflow, including private upload, certificate and activation.
func deploymentPreflightAllowed(cfg Config, client access) bool {
	return cfg.PreparedCertificates != nil && cfg.Activation != nil &&
		cfg.inbox != nil && cfg.candidateSlots != nil && cfg.provisionSlots != nil &&
		client.ReleaseOwnedSites && slices.Contains(client.Scopes, "site.provision") &&
		(client.ProvisionAutoEnroll || len(client.ProvisionSites) != 0) &&
		slices.Contains(client.Scopes, preparedCertificateScope) &&
		slices.Contains(client.Scopes, "release.read") &&
		slices.Contains(client.Scopes, "release.write") &&
		slices.Contains(client.Scopes, candidateScope) &&
		slices.Contains(client.Scopes, activationScope)
}
func serveProvision(cfg Config, node string, w http.ResponseWriter, r *http.Request, site, request, continuation string, deployment bool) {
	abandon := continuation == "abandon"
	resume := continuation != "" && !abandon
	if resume && r.Method != http.MethodPost {
		methodFailure(w, "POST")
		return
	}
	methodAllowed := r.Method == http.MethodPost && request == "" || request != "" && (r.Method == http.MethodPut || r.Method == http.MethodGet)
	if abandon && r.Method != http.MethodGet && r.Method != http.MethodPost {
		methodFailure(w, "GET, POST")
		return
	}
	if !methodAllowed && !resume && !abandon {
		if request == "" {
			methodFailure(w, "POST")
		} else {
			methodFailure(w, "GET, PUT")
		}
		return
	}
	client, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	cert := r.TLS.PeerCertificates[0]
	digest := sha256.Sum256(cert.Raw)
	grant := ProvisionGrant{Fingerprint: hex.EncodeToString(digest[:]), Expires: cert.NotAfter.Unix()}
	key := ProvisionKey{Node: node, Principal: client.Principal, Site: site, Request: request}
	var in *ProvisionSpec
	authorize := func() bool {
		p, err := readAllowlist(cfg.Allowlist)
		if err != nil || p.NodeID != node || time.Now().Unix() >= grant.Expires {
			return false
		}
		now := p.Clients[grant.Fingerprint]
		return now.Principal == key.Principal && provisionAllowed(p, now, site, in) &&
			(!abandon || slices.Contains(now.Scopes, ProvisionAbandonScope)) &&
			(in == nil || !in.PlatformPublic || now.ProvisionAutoEnroll && now.Binding != "" && cfg.Environment != nil) &&
			(in == nil || in.MessageStorage != "mysql" || cfg.EnableMySQLMessages) &&
			(in == nil || in.RestoreMySQL == nil || cfg.EnableSiteMySQLTargetHandoff) &&
			(!deployment || deploymentPreflightAllowed(cfg, now))
	}
	if !authorize() {
		writeReleaseError(w, errRevoked)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	var result any
	status := http.StatusOK
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if abandon {
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			writeReleaseError(w, errInput)
			return
		}
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		result, err = cfg.Provision.Abandon(ctx, key, r.Method == http.MethodPost, ip, authorize)
	} else if resume {
		if r.ContentLength != 0 {
			writeReleaseError(w, errInput)
			return
		}
		status = http.StatusAccepted
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		result, err = cfg.Provision.Continue(ctx, key, grant, ip, continuation == "reconcile", func(spec ProvisionSpec) bool { in = &spec; return authorize() })
	} else if r.Method == http.MethodGet {
		if r.ContentLength != 0 {
			writeReleaseError(w, errInput)
			return
		}
		result, err = cfg.Provision.Status(ctx, key)
	} else {
		var body struct {
			ProvisionSpec
			Token string `json:"preflight_token,omitempty"`
		}
		raw, readErr := receiveBytes(w, r, "application/json", 2048)
		if readErr != nil || decodeJSON(raw, &body) != nil || !validProvisionSpec(body.ProvisionSpec) ||
			(request == "" && body.Token != "") || (request != "" && !idPattern.MatchString(body.Token)) {
			writeReleaseError(w, errInput)
			return
		}
		in = &body.ProvisionSpec
		if !authorize() {
			writeReleaseError(w, errRevoked)
			return
		}
		if request == "" {
			select {
			case cfg.provisionSlots <- struct{}{}:
				defer func() { <-cfg.provisionSlots }()
			default:
				provisionError(w, ErrProvisionBusy)
				return
			}
			if in.PlatformPublic {
				if !deployment || !client.ProvisionAutoEnroll || client.Binding == "" || cfg.Environment == nil {
					writeReleaseError(w, errRevoked)
					return
				}
				id, ok := cfg.Enrollment.environmentIdentity(client)
				if !ok {
					writeReleaseError(w, errRevoked)
					return
				}
				environment, checkErr := cfg.Environment.EnvironmentStatus(ctx, id)
				blocker := ""
				switch {
				case checkErr != nil:
					blocker = "ENVIRONMENT_CHECK_FAILED"
				case !environment.HasEmail:
					blocker = "DEPLOYMENT_ACME_EMAIL_REQUIRED"
				case !environment.TermsAccepted:
					blocker = "DEPLOYMENT_ACME_TERMS_REQUIRED"
				case !environment.Ready:
					blocker = "ENVIRONMENT_NOT_READY"
				}
				if blocker != "" {
					result = ProvisionCheck{Node: node, Site: site, Domain: in.Domain, Blocker: blocker}
				}
			}
			if deployment && result == nil {
				if blocker := deploymentDNSBlocker(ctx, in.Domain, cfg.IngressAddresses); blocker != "" {
					result = ProvisionCheck{Node: node, Site: site, Domain: in.Domain, Blocker: blocker, DNS: "blocked"}
				}
			}
			if result == nil {
				var out ProvisionCheck
				out, err = cfg.Provision.Check(ctx, key, *in, deployment, authorize)
				if deployment {
					out.DNS = "confirmed"
				}
				result = out
			}
		} else {
			status = http.StatusAccepted
			ip, _, _ := net.SplitHostPort(r.RemoteAddr)
			result, err = cfg.Provision.Submit(ctx, key, *in, body.Token, grant, ip, authorize)
		}
	}
	if !authorize() {
		writeReleaseError(w, errRevoked)
		return
	}
	if err != nil {
		provisionError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(result)
}

func provisionError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrDomainTaken):
		failure(w, http.StatusConflict, ErrDomainTaken.Error())
	case errors.Is(err, ErrProvisionConflict):
		failure(w, http.StatusConflict, ErrProvisionConflict.Error())
	case errors.Is(err, ErrProvisionAbandoned):
		failure(w, http.StatusConflict, ErrProvisionAbandoned.Error())
	case errors.Is(err, ErrProvisionPreflight):
		failure(w, http.StatusPreconditionFailed, ErrProvisionPreflight.Error())
	case errors.Is(err, ErrProvisionMissing):
		failure(w, http.StatusNotFound, ErrProvisionMissing.Error())
	case errors.Is(err, ErrProvisionBusy):
		w.Header().Set("Retry-After", "1")
		failure(w, http.StatusServiceUnavailable, ErrProvisionBusy.Error())
	case errors.Is(err, errRevoked):
		writeReleaseError(w, errRevoked)
	default:
		failure(w, http.StatusServiceUnavailable, "PROVISION_UNAVAILABLE")
	}
}

// ProvisionDatabaseNames maps all 128 bits of a SaaS site ID into the local
// schema and a dedicated account that fits MySQL's username limit.
func ProvisionDatabaseNames(site string) (schema, account string) {
	if !idPattern.MatchString(site) {
		return "", ""
	}
	raw, _ := hex.DecodeString(site)
	return "saas_" + site, "saas_" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw))
}

// MigrationDatabaseNames reserves a per-site namespace for renamed schemas.
// A new dedicated account is derived from the original request so the source
// account can remain locked with its old grants even for a same-instance move.
func MigrationDatabaseNames(site, label, request string) (schema, account string) {
	if !idPattern.MatchString(site) || !idPattern.MatchString(request) || len(label) > 16 {
		return "", ""
	}
	for _, r := range label {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') {
			return "", ""
		}
	}
	schema, _ = ProvisionDatabaseNames(site)
	if label != "" {
		schema += "_" + label
	}
	hash := sha256.Sum256([]byte("opsview/mySQL/migration/v1:" + site + ":" + request))
	account = "saas_" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(hash[:16]))
	return schema, account
}
