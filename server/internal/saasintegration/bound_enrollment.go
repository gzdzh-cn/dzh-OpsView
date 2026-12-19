package saasintegration

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"
)

const BoundEnrollmentALPN = "opsview-saas-pair/2"
const boundProofLabel = "EXPORTER-OpsView-SaaS-pairing-v2"

type BoundConnectionInput struct {
	FollowListenPort bool     `json:"follow_listen_port,omitempty"`
	Listen           string   `json:"listen"`
	Endpoint         string   `json:"endpoint"`
	Sources          []string `json:"sources"`
	Ingress          []string `json:"ingress_addresses,omitempty"`
	AdoptPrincipal   string   `json:"adopt_principal,omitempty"`
}

type BoundCandidate struct {
	Request     string `json:"request"`
	Code        string `json:"code"`
	Fingerprint string `json:"fingerprint"`
}

type BoundConnectionView struct {
	Environment bool `json:"environment_allowed"`
	BoundConnectionInput
	ID          string           `json:"id"`
	State       string           `json:"state"`
	Fingerprint string           `json:"fingerprint,omitempty"`
	Principal   string           `json:"principal,omitempty"`
	Expires     int64            `json:"expires,omitempty"`
	Candidates  []BoundCandidate `json:"candidates,omitempty"`
	Listening   bool             `json:"listening"`
}

type boundClaim struct {
	BoundCandidate
	CSR            string `json:"csr"`
	OldCertificate string `json:"old_certificate,omitempty"`
}

type boundConnection struct {
	LegacyAdopted    bool    `json:"legacy_adopted,omitempty"`
	RebindGrant      *access `json:"rebind_grant,omitempty"`
	EnvironmentSet   bool    `json:"environment_set,omitempty"`
	EnvironmentMySQL string  `json:"environment_mysql,omitempty"`
	Environment      bool    `json:"environment_allowed,omitempty"`
	BoundConnectionInput
	ID             string                `json:"id"`
	TokenHash      string                `json:"token_hash,omitempty"`
	Expires        int64                 `json:"expires,omitempty"`
	Claims         map[string]boundClaim `json:"claims,omitempty"`
	Principal      string                `json:"principal,omitempty"`
	Fingerprint    string                `json:"fingerprint,omitempty"`
	Request        string                `json:"request,omitempty"`
	CSRHash        string                `json:"csr_hash,omitempty"`
	Certificate    string                `json:"certificate,omitempty"`
	OldCertificate string                `json:"old_certificate,omitempty"`
	Revoked        bool                  `json:"revoked,omitempty"`
}

type boundPairRequest struct {
	enrollmentRequest
	Proof string `json:"proof"`
}

type boundPairResponse struct {
	enrollmentResponse
	Confirmation string `json:"confirmation,omitempty"`
}

func (e *Enrollment) EnableBoundPairing() { e.boundPairing = true }

func (e *Enrollment) BoundConnections() ([]BoundConnectionView, error) {
	p, err := e.policy()
	if err != nil {
		return nil, err
	}
	rows := make([]BoundConnectionView, 0, len(p.Enrollment.Connections))
	now := time.Now().Unix()
	for _, c := range p.Enrollment.Connections {
		row := BoundConnectionView{BoundConnectionInput: c.BoundConnectionInput, ID: c.ID, Fingerprint: c.Fingerprint, Expires: c.Expires, Environment: c.Environment}
		switch {
		case c.Revoked:
			row.State = "revoked"
		case c.Certificate != "":
			row.State, row.Principal = "bound", c.Principal
		case now >= c.Expires:
			row.State = "expired"
		case len(c.Claims) > 0:
			row.State = "pending"
			for _, claim := range c.Claims {
				row.Candidates = append(row.Candidates, claim.BoundCandidate)
			}
			slices.SortFunc(row.Candidates, func(a, b BoundCandidate) int { return compareIDs(a.Request, b.Request) })
		default:
			row.State = "waiting"
		}
		rows = append(rows, row)
	}
	slices.SortFunc(rows, func(a, b BoundConnectionView) int { return compareIDs(a.Listen, b.Listen) })
	return rows, nil
}

func compareIDs(a, b string) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func (e *Enrollment) BoundServerIdentity(id, endpoint string) (string, string, error) {
	if !idPattern.MatchString(id) {
		return "", "", errors.New("连接编号无效")
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" {
		return "", "", errors.New("连接地址无效")
	}
	dir := filepath.Join(e.dir, "connection-"+id)
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", "", err
	}
	return ensureServerIdentity(dir, u.Hostname())
}

func (e *Enrollment) IssueBound(id string, in *BoundConnectionInput) (string, error) {
	return e.issueBound(id, in, nil, false)
}

func (e *Enrollment) ConfigureBound(id string, in BoundConnectionInput, environment EnvironmentAuthorization, replace bool) (string, error) {
	if environment.MySQL != "" {
		return "", ErrEnvironmentBlocked
	}
	return e.issueBound(id, &in, &environment.Enabled, replace)
}

func (e *Enrollment) issueBound(id string, in *BoundConnectionInput, environment *bool, replace bool) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.boundPairing || !idPattern.MatchString(id) {
		return "", errors.New("新版 SaaS 配对未启用")
	}
	p, err := e.policy()
	if err != nil {
		return "", err
	}
	state := p.Enrollment
	c, exists := state.Connections[id]
	if in != nil {
		if replace != exists || !exists && len(state.Connections) >= 32 {
			return "", errors.New("对接记录过多或已存在")
		}
		if err := ValidateEnrollmentSettings(EnrollmentSettings{Listen: in.Listen, Endpoint: in.Endpoint, Sources: in.Sources}); err != nil {
			return "", err
		}
		if in.Endpoint == "" || len(in.Sources) == 0 {
			return "", errors.New("请填写连接地址和来源")
		}
		_, port, _ := net.SplitHostPort(in.Listen)
		for _, listen := range []string{state.Listen, state.PreviousListen} {
			_, used, _ := net.SplitHostPort(listen)
			if port == used && (state.Enabled || in.AdoptPrincipal != "") {
				return "", errors.New("监听端口已由旧对接使用")
			}
		}
		if !replace && in.AdoptPrincipal != "" {
			found := false
			for _, grant := range p.Clients {
				if grant.Binding == "" && grant.Principal == in.AdoptPrincipal {
					found = true
					break
				}
			}
			if !state.Enabled || !found {
				return "", errors.New("请先确认旧对接已启用且原机器身份有效")
			}
		}
		for _, current := range state.Connections {
			if current.ID == id {
				continue
			}
			_, used, _ := net.SplitHostPort(current.Listen)
			if used == port || in.AdoptPrincipal != "" && current.AdoptPrincipal == in.AdoptPrincipal && !current.Revoked {
				return "", errors.New("监听端口或原机器身份已有对接记录")
			}
		}
		if !replace {
			c = boundConnection{ID: id, BoundConnectionInput: *in}
		} else {
			c.BoundConnectionInput = *in
			if c.Revoked {
				c.AdoptPrincipal = ""
				c.RebindGrant = nil
				c.LegacyAdopted = false
			}
			if !c.Revoked && c.Principal != "" && c.Fingerprint != "" && c.RebindGrant == nil {
				for _, grant := range p.Clients {
					if grant.Binding == id && grant.Principal == c.Principal {
						c.RebindGrant = &grant
						break
					}
				}
				if c.RebindGrant == nil {
					return "", errors.New("原机器授权不可用")
				}
				c.LegacyAdopted = c.LegacyAdopted || c.AdoptPrincipal != ""
				c.AdoptPrincipal = ""
				clearBoundAccess(&p, c)
			}
		}
	} else if !exists || c.Fingerprint != "" && !c.Revoked {
		return "", errors.New("请先撤销已绑定的连接")
	} else if c.Revoked {
		// A revoked identity cannot authorize another migration. The next
		// enrollment binds a new principal after a fresh confirmation.
		c.AdoptPrincipal = ""
	}
	cert, key, err := e.BoundServerIdentity(id, c.Endpoint)
	if err != nil {
		return "", err
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return "", err
	}
	leaf := pair.Leaf
	u, _ := url.Parse(c.Endpoint)
	if leaf == nil || leaf.VerifyHostname(u.Hostname()) != nil {
		return "", errors.New("连接地址与专用证书不匹配")
	}
	token := randomHex(32)
	c.TokenHash, c.Expires, c.Claims, c.Revoked = digest([]byte(token)), time.Now().Add(enrollmentTTL).Unix(), nil, false
	if environment != nil {
		c.Environment, c.EnvironmentSet = *environment, true
	} else {
		c.Environment, c.EnvironmentSet = false, false
	}
	c.EnvironmentMySQL = ""
	if c.RebindGrant == nil {
		c.Principal, c.Fingerprint, c.OldCertificate = "", "", ""
	}
	c.Request, c.CSRHash, c.Certificate = "", "", ""
	if state.Connections == nil {
		state.Connections = map[string]boundConnection{}
	}
	state.Connections[id] = c
	if err := e.save(p); err != nil {
		return "", err
	}
	b, _ := json.Marshal(EnrollmentCode{Node: p.NodeID, Endpoint: c.Endpoint, Pin: digest(leaf.RawSubjectPublicKeyInfo), Token: token, Expires: c.Expires, Binding: id, Adopt: c.AdoptPrincipal != "", Rebind: c.RebindGrant != nil})
	return "ovsaas1." + base64.RawURLEncoding.EncodeToString(b), nil
}

func (e *Enrollment) ConfirmBound(id, request, code string) error {
	return e.ConfirmBoundEnvironment(id, request, code, EnvironmentAuthorization{})
}

func (e *Enrollment) ConfirmBoundEnvironment(id, request, code string, environment EnvironmentAuthorization) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.boundPairing {
		return errors.New("新版 SaaS 配对未启用")
	}
	p, err := e.policy()
	if err != nil {
		return err
	}
	c, ok := p.Enrollment.Connections[id]
	if !ok || c.Revoked || c.Certificate != "" || time.Now().Unix() >= c.Expires {
		return errors.New("连接凭证已失效或已使用")
	}
	claim, ok := c.Claims[request]
	if !ok || claim.Code != code {
		return errors.New("配对校验码已变化")
	}
	if c.RebindGrant == nil {
		c.Principal = randomHex(16)
	}
	grant := newBoundGrant(c)
	if c.RebindGrant != nil {
		if claim.Fingerprint != c.Fingerprint {
			return errors.New("原机器公钥不匹配")
		}
		grant = *c.RebindGrant
	} else if c.AdoptPrincipal != "" {
		original := p.Clients[claim.OldCertificate]
		if original.Principal != c.AdoptPrincipal || original.Binding != "" || !p.Enrollment.Enabled {
			return errors.New("原机器身份已变化，请重新发起接入")
		}
		c.Principal, c.OldCertificate = original.Principal, claim.OldCertificate
		grant = original
		grant.Binding = id
	}
	if environment.MySQL != "" {
		return ErrEnvironmentBlocked
	}
	c.Fingerprint, c.Request, c.CSRHash = claim.Fingerprint, request, digest([]byte(claim.CSR))
	cert, fp, err := e.sign(claim.CSR, c.Principal, time.Now())
	if err != nil {
		return err
	}
	c.Certificate, c.Claims = cert, nil
	if !c.EnvironmentSet {
		c.Environment = environment.Enabled
	}
	c.RebindGrant = nil
	p.Clients[fp] = grant
	p.Enrollment.Identities[c.Principal] = true
	p.Enrollment.Connections[id] = c
	return e.save(p)
}

func newBoundGrant(c boundConnection) access {
	return access{Principal: c.Principal, Binding: c.ID, AutomaticDomains: true, ProvisionAutoEnroll: true, ReleaseOwnedSites: true,
		Scopes: []string{"metrics.read", "node.read", "site.read", "site.health", "site.provision", ProvisionAbandonScope, SiteEditScope,
			"release.read", "release.write", "release.cancel", candidateScope, activationScope, preparedCertificateScope,
			RenewCertificateScope, ImportCertificateScope, SitePolicyReadScope, SitePolicyWriteScope, SiteDiagnosticsScope,
			DomainPreflightScope, DomainSwitchScope, SiteAliasScope, SiteRecyclePreflightScope, SiteRecycleScope, SiteRestoreScope,
			SiteDetachScope, ReleaseRetireScope, ReleaseReclaimScope, SiteSourceHandoffScope, SiteSourceHandoffDomainsScope,
			SiteSourceRetirementScope, SiteSourceDomainRetirementScope, SiteTargetHandoffScope, TargetHandoffDomainReservationScope,
			TargetHandoffDomainPreparationScope, TargetHandoffDomainCertificateScope, TargetHandoffDomainIngressScope,
			TargetHandoffDomainPayloadScope, TargetHandoffDomainReleaseScope, TargetHandoffDomainRuntimeScope, TargetHandoffDomainAdoptionScope,
		}}
}

func (e *Enrollment) AuthorizeBoundEnvironment(id string, environment EnvironmentAuthorization) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	p, err := e.policy()
	if err != nil {
		return err
	}
	c := p.Enrollment.Connections[id]
	if !e.boundPairing || c.Revoked || c.Certificate == "" {
		return ErrEnvironmentDenied
	}
	if environment.MySQL != "" {
		return ErrEnvironmentBlocked
	}
	c.Environment = environment.Enabled
	p.Enrollment.Connections[id] = c
	return e.save(p)
}

// The website ingress addresses are node-wide. Update all rows together so a
// restart always reconstructs the same address set whichever row is read first.
func (e *Enrollment) UpdateBoundIngress(id string, ingress []string) (map[string][]string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p, err := e.policy()
	if err != nil {
		return nil, err
	}
	c, ok := p.Enrollment.Connections[id]
	if !e.boundPairing || !ok || c.Revoked {
		return nil, errors.New("此 SaaS 对接不能修改网站入口")
	}
	previous := map[string][]string{}
	for key, c := range p.Enrollment.Connections {
		previous[key] = c.Ingress
		c.Ingress = slices.Clone(ingress)
		p.Enrollment.Connections[key] = c
	}
	return previous, e.save(p)
}

func (e *Enrollment) RestoreBoundIngress(previous map[string][]string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	p, err := e.policy()
	if err != nil {
		return err
	}
	for key, list := range previous {
		c, ok := p.Enrollment.Connections[key]
		if ok {
			c.Ingress = list
			p.Enrollment.Connections[key] = c
		}
	}
	return e.save(p)
}

func (e *Enrollment) RevokeBound(id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	p, err := e.policy()
	if err != nil {
		return err
	}
	c, ok := p.Enrollment.Connections[id]
	if !ok {
		return errors.New("连接不存在")
	}
	clearBoundAccess(&p, c)
	c.Revoked, c.TokenHash, c.Certificate, c.Claims = true, "", "", nil
	p.Enrollment.Connections[id] = c
	return e.save(p)
}

func clearBoundAccess(p *allowlist, c boundConnection) {
	if c.Principal == "" {
		return
	}
	id := c.ID
	for fingerprint, grant := range p.Clients {
		if grant.Binding == id || c.OldCertificate != "" && grant.Principal == c.Principal {
			delete(p.Clients, fingerprint)
		}
	}
	for token, ticket := range p.Enrollment.Tickets {
		if ticket.Grant.Principal == c.Principal {
			delete(p.Enrollment.Tickets, token)
		}
	}
	delete(p.Enrollment.Identities, c.Principal)
	delete(p.Enrollment.Rotations, c.Principal)
	delete(p.Enrollment.BoundRotations, id)
}

func (e *Enrollment) DeleteBound(id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	p, err := e.policy()
	if err != nil {
		return err
	}
	c, ok := p.Enrollment.Connections[id]
	if !ok {
		return errors.New("连接不存在")
	}
	clearBoundAccess(&p, c)
	delete(p.Enrollment.Connections, id)
	return e.save(p)
}

func (e *Enrollment) boundConnectionAt(p allowlist, local net.Addr) (boundConnection, bool) {
	if local == nil {
		return boundConnection{}, false
	}
	_, port, err := net.SplitHostPort(local.String())
	if err != nil {
		return boundConnection{}, false
	}
	for _, c := range p.Enrollment.Connections {
		_, listen, _ := net.SplitHostPort(c.Listen)
		if listen == port {
			return c, true
		}
	}
	return boundConnection{}, false
}

func (e *Enrollment) boundTLS(base *tls.Config, id string, endpoint string) (*tls.Config, error) {
	cert, key, err := e.BoundServerIdentity(id, endpoint)
	if err != nil {
		return nil, err
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return nil, err
	}
	cfg := base.Clone()
	cfg.GetConfigForClient = nil
	cfg.Certificates = []tls.Certificate{pair}
	return cfg, nil
}

func (e *Enrollment) serveBoundExchange(c *tls.Conn) {
	select {
	case e.pairingSlots <- struct{}{}:
		defer func() { <-e.pairingSlots }()
	default:
		return
	}
	_ = c.SetDeadline(time.Now().Add(7 * time.Second))
	var req boundPairRequest
	decoder := json.NewDecoder(io.LimitReader(c, 8192))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&req) != nil {
		return
	}
	state := c.ConnectionState()
	reply := e.boundExchange(c.LocalAddr(), c.RemoteAddr(), req, state)
	_ = json.NewEncoder(c).Encode(reply)
}

func (e *Enrollment) boundExchange(local, remote net.Addr, req boundPairRequest, state tls.ConnectionState) boundPairResponse {
	denied := boundPairResponse{enrollmentResponse: enrollmentResponse{Error: "PAIRING_DENIED"}}
	if !e.boundPairing || !certPattern.MatchString(req.Token) || !idPattern.MatchString(req.Request) || len(req.CSR) > 4096 {
		return denied
	}
	csr, err := parseEnrollmentCSR(req.CSR)
	if err != nil {
		return denied
	}
	hash := sha256.Sum256([]byte(req.Request + req.Token + req.CSR))
	challenge, err := state.ExportKeyingMaterial(boundProofLabel, hash[:], 32)
	signature, sigErr := base64.RawURLEncoding.Strict().DecodeString(req.Proof)
	if err != nil || sigErr != nil || !ed25519.Verify(csr.PublicKey.(ed25519.PublicKey), challenge, signature) {
		return denied
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	p, err := e.policy()
	if err != nil {
		return denied
	}
	c, ok := e.boundConnectionAt(p, local)
	if !ok || c.Revoked || c.TokenHash != digest([]byte(req.Token)) || !allowedSource(remote, c.Sources) {
		return denied
	}
	now := time.Now().Unix()
	oldFingerprint := ""
	if c.AdoptPrincipal != "" {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
			return denied
		}
		oldFingerprint = digest(state.PeerCertificates[0].Raw)
		original := p.Clients[oldFingerprint]
		if original.Principal != c.AdoptPrincipal || original.Binding != "" || !p.Enrollment.Enabled {
			return denied
		}
	}
	if c.Certificate != "" {
		if c.AdoptPrincipal != "" && c.OldCertificate != oldFingerprint || c.Request != req.Request || c.CSRHash != digest([]byte(req.CSR)) || now > c.Expires+86400 {
			return denied
		}
		file := filepath.Join(e.dir, "connection-"+c.ID, "server.crt")
		trust, err := os.ReadFile(file)
		if err != nil {
			return denied
		}
		leaf, _ := pem.Decode([]byte(c.Certificate))
		if leaf == nil || p.Clients[digest(leaf.Bytes)].Binding != c.ID {
			return denied
		}
		return boundPairResponse{enrollmentResponse: enrollmentResponse{Certificate: c.Certificate, ServerTrust: string(trust), Principal: c.Principal}}
	}
	if now >= c.Expires {
		return boundPairResponse{enrollmentResponse: enrollmentResponse{Error: "PAIRING_EXPIRED"}}
	}
	fingerprint := digest(csr.RawSubjectPublicKeyInfo)
	if c.RebindGrant != nil && c.Fingerprint != fingerprint {
		return denied
	}
	if existing, ok := c.Claims[req.Request]; ok {
		if existing.Fingerprint != fingerprint || existing.CSR != req.CSR || existing.OldCertificate != oldFingerprint {
			return denied
		}
		return boundPairResponse{Confirmation: existing.Code}
	}
	if len(c.Claims) >= 8 {
		return denied
	}
	// Independent candidates let the administrator distinguish the intended SaaS even if a token is leaked.
	random, _ := strconv.ParseUint(randomHex(4), 16, 32)
	code := strconv.FormatUint(10000000+random%90000000, 10)
	if c.Claims == nil {
		c.Claims = map[string]boundClaim{}
	}
	for _, old := range c.Claims {
		if old.Code == code {
			return denied
		}
	}
	c.Claims[req.Request] = boundClaim{BoundCandidate: BoundCandidate{Request: req.Request, Code: code, Fingerprint: fingerprint}, CSR: req.CSR, OldCertificate: oldFingerprint}
	p.Enrollment.Connections[c.ID] = c
	if err := e.save(p); err != nil {
		return denied
	}
	return boundPairResponse{Confirmation: code}
}

func (e *Enrollment) boundAccess(local, remote net.Addr, leaf *x509.Certificate) bool {
	p, err := e.policy()
	if err != nil {
		return false
	}
	c, ok := e.boundConnectionAt(p, local)
	grant := p.Clients[digest(leaf.Raw)]
	if !ok {
		return grant.Binding == "" && (!e.boundPairing || e.legacyListener(p, local)) && e.allowed(remote, false)
	}
	return e.boundPairing && !c.Revoked && c.Certificate != "" && allowedSource(remote, c.Sources) &&
		c.Fingerprint == digest(leaf.RawSubjectPublicKeyInfo) && c.Principal == grant.Principal && c.ID == grant.Binding
}

func (e *Enrollment) tlsBoundConfig(base *tls.Config, hello *tls.ClientHelloInfo) (*tls.Config, bool, error) {
	if !e.boundPairing {
		return nil, false, nil
	}
	p, err := e.policy()
	if err != nil {
		return nil, true, err
	}
	c, ok := e.boundConnectionAt(p, hello.Conn.LocalAddr())
	if !ok {
		return nil, false, nil
	}
	if c.Revoked || !allowedSource(hello.Conn.RemoteAddr(), c.Sources) {
		return nil, true, errors.New("SaaS listener unavailable")
	}
	cfg, err := e.boundTLS(base, c.ID, c.Endpoint)
	if err != nil {
		return nil, true, err
	}
	if slices.Contains(hello.SupportedProtos, BoundEnrollmentALPN) {
		if len(hello.SupportedProtos) != 1 {
			return nil, true, errors.New("invalid enrollment protocol")
		}
		cfg.ClientAuth = tls.NoClientCert
		if c.AdoptPrincipal != "" {
			cfg.ClientAuth = tls.RequireAndVerifyClientCert
		}
		cfg.NextProtos = []string{BoundEnrollmentALPN}
	} else if slices.Contains(hello.SupportedProtos, EnrollmentALPN) {
		return nil, true, errors.New("legacy enrollment unavailable on this connection")
	}
	return cfg, true, nil
}

func (e *Enrollment) allowMachineRequest(r *http.Request) bool {
	local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	return ok && r.TLS != nil && len(r.TLS.PeerCertificates) != 0 &&
		e.boundAccess(local, textAddr(r.RemoteAddr), r.TLS.PeerCertificates[0])
}

var (
	ErrACMEEmailRequired = errors.New("请先在面板设置 → 常用设置填写证书申请邮箱")
	ErrACMETermsRequired = errors.New("请先在面板设置 → SaaS 配置 → 证书申请授权中授权")
)

func IsBoundPrincipal(path, principal string) bool {
	policy, err := readAllowlist(path)
	if err != nil {
		return false
	}
	for _, grant := range policy.Clients {
		if grant.Principal == principal && grant.Binding != "" && policy.Enrollment.Connections[grant.Binding].AdoptPrincipal == "" && !policy.Enrollment.Connections[grant.Binding].LegacyAdopted {
			return true
		}
	}
	return false
}

// RetiredSiteOwner checks that the recorded owner can no longer access the
// node and that no connection is configured to take over the site.
func RetiredSiteOwner(path string, owner ActivationKey, resource string) bool {
	policy, err := readAllowlist(path)
	if err != nil || policy.NodeID != owner.Node || !idPattern.MatchString(owner.Principal) ||
		!idPattern.MatchString(owner.Site) || !idPattern.MatchString(resource) || policy.Enrollment == nil {
		return false
	}
	conflicts := func(grant access) bool {
		if grant.Principal == owner.Principal || slices.Contains(grant.ProvisionSites, owner.Site) {
			return true
		}
		for site, id := range grant.ManagedSites {
			if site == owner.Site || id == resource {
				return true
			}
		}
		return false
	}
	for _, grant := range policy.Clients {
		if conflicts(grant) {
			return false
		}
	}
	if policy.Enrollment.Identities[owner.Principal] {
		return false
	}
	for _, connection := range policy.Enrollment.Connections {
		if !connection.Revoked && (connection.Principal == owner.Principal || connection.AdoptPrincipal == owner.Principal) {
			return false
		}
	}
	for _, ticket := range policy.Enrollment.Tickets {
		if ticket.Expires > time.Now().Unix() && conflicts(ticket.Grant) {
			return false
		}
	}
	return true
}
