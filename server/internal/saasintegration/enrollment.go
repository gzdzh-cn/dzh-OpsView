package saasintegration

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const EnrollmentALPN = "opsview-saas-pair/1"
const enrollmentTTL = 10 * time.Minute

type EnrollmentSettings struct {
	Enabled      bool     `json:"enabled"`
	Listen       string   `json:"listen"`
	Endpoint     string   `json:"endpoint"`
	Sources      []string `json:"sources"`
	Domains      []string `json:"domains"`
	ExactDomains []string `json:"exact_domains"`
	Publish      bool     `json:"publish"`
	ACMEContact  string   `json:"acme_contact,omitempty"`
	ACMETerms    bool     `json:"acme_terms_accepted"`
	Ingress      []string `json:"ingress_addresses,omitempty"`
	Version      uint64   `json:"version"`
}
type enrollmentState struct {
	EnrollmentSettings
	PreviousListen   string                      `json:"previous_listen,omitempty"`
	PreviousEndpoint string                      `json:"previous_endpoint,omitempty"`
	EndpointChange   string                      `json:"endpoint_change,omitempty"`
	EndpointAcks     map[string]bool             `json:"endpoint_acks,omitempty"`
	Tickets          map[string]enrollmentTicket `json:"tickets,omitempty"`
	// Managed identities only. Imported legacy grants are never silently changed.
	Identities     map[string]bool            `json:"identities,omitempty"`
	BoundRotations map[string]rotationReceipt `json:"bound_rotations,omitempty"`
	Rotations      map[string]rotationReceipt `json:"rotations,omitempty"`
	Connections    map[string]boundConnection `json:"connections,omitempty"`
}
type enrollmentTicket struct {
	Expires     int64  `json:"expires"`
	Grant       access `json:"grant"`
	Adopt       bool   `json:"adopt,omitempty"`
	Request     string `json:"request,omitempty"`
	CSRHash     string `json:"csr_hash,omitempty"`
	Certificate string `json:"certificate,omitempty"`
}
type rotationReceipt struct {
	Old         string `json:"old"`
	Request     string `json:"request,omitempty"`
	CSRHash     string `json:"csr_hash"`
	Certificate string `json:"certificate"`
}
type EnrollmentView struct {
	EnrollmentSettings
	PreviousListen     string                `json:"previous_listen,omitempty"`
	PreviousEndpoint   string                `json:"previous_endpoint,omitempty"`
	EndpointPending    []string              `json:"endpoint_pending,omitempty"`
	Listening          bool                  `json:"listening"`
	PreviousOnline     bool                  `json:"previous_listening"`
	LegacyRuntime      bool                  `json:"legacy_runtime"`
	Node               string                `json:"node"`
	Identities         []EnrollmentIdentity  `json:"identities"`
	BoundSuggestedPort int                   `json:"bound_suggested_port,omitempty"`
	BoundPairing       bool                  `json:"bound_pairing,omitempty"`
	Connections        []BoundConnectionView `json:"connections,omitempty"`
}
type EnrollmentIdentity struct {
	ID      string   `json:"id"`
	Managed bool     `json:"managed"`
	Scopes  []string `json:"scopes"`
}
type EnrollmentCode struct {
	Node     string `json:"node"`
	Endpoint string `json:"endpoint"`
	Pin      string `json:"pin"`
	Token    string `json:"token"`
	Expires  int64  `json:"expires"`
	Adopt    bool   `json:"adopt,omitempty"`
	Binding  string `json:"binding,omitempty"`
	Rebind   bool   `json:"rebind,omitempty"`
}
type enrollmentRequest struct {
	Token   string `json:"token,omitempty"`
	Request string `json:"request"`
	CSR     string `json:"csr"`
}
type enrollmentResponse struct {
	Certificate string `json:"certificate,omitempty"`
	ServerTrust string `json:"server_trust,omitempty"`
	Principal   string `json:"principal,omitempty"`
	Error       string `json:"error,omitempty"`
}

type Enrollment struct {
	mu                     sync.Mutex
	dir, allowlist, caPath string
	serverTrust            []byte
	serverPin              string
	authority              *x509.Certificate
	key                    ed25519.PrivateKey
	pairingSlots           chan struct{}
	boundPairing           bool
}

func NewEnrollment(dir, legacyPolicy string, defaults EnrollmentSettings) (*Enrollment, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return nil, errors.New("invalid SaaS enrollment directory")
	}
	e := &Enrollment{dir: dir, allowlist: filepath.Join(dir, "policy.json"), caPath: filepath.Join(dir, "client-ca.pem"), pairingSlots: make(chan struct{}, 8)}
	if _, err = os.Lstat(e.allowlist); errors.Is(err, os.ErrNotExist) {
		p := allowlist{NodeID: randomHex(16), Clients: map[string]access{}}
		if legacyPolicy != "" {
			p, err = readAllowlist(legacyPolicy)
			if err != nil {
				return nil, err
			}
		}
		defaults.Version = 1
		p.Enrollment = &enrollmentState{EnrollmentSettings: defaults}
		if err = e.save(p); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if _, err = e.policy(); err != nil {
		return nil, err
	}
	caFile := filepath.Join(dir, "authority.pem")
	if _, err = os.Lstat(caFile); errors.Is(err, os.ErrNotExist) {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		now := time.Now()
		template := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "OpsView SaaS client CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
		if err != nil {
			return nil, err
		}
		raw, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, err
		}
		if err = replacePrivate(caFile, append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})...)); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	caInfo, err := os.Lstat(caFile)
	if err != nil || !caInfo.Mode().IsRegular() || caInfo.Mode().Perm() != 0600 || caInfo.Size() > 8192 {
		return nil, errors.New("invalid SaaS enrollment authority file")
	}
	raw, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	ca, rest := pem.Decode(raw)
	sk, tail := pem.Decode(rest)
	if ca == nil || sk == nil || len(bytes.TrimSpace(tail)) != 0 {
		return nil, errors.New("invalid SaaS enrollment authority")
	}
	e.authority, err = x509.ParseCertificate(ca.Bytes)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKCS8PrivateKey(sk.Bytes)
	if err != nil {
		return nil, err
	}
	var ok bool
	e.key, ok = key.(ed25519.PrivateKey)
	if !ok || !e.authority.IsCA || !e.key.Public().(ed25519.PublicKey).Equal(e.authority.PublicKey) {
		return nil, errors.New("invalid SaaS enrollment signer")
	}
	if err = replacePrivate(e.caPath, pem.EncodeToMemory(ca)); err != nil {
		return nil, err
	}
	return e, nil
}

// CheckPanelRestore prevents replacing the node's live registry and pairing
// identity using a general panel archive, which does not contain SaaS state.
func CheckPanelRestore(data string) error {
	p, err := readAllowlist(filepath.Join(data, "saas-integration", "policy.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || p.Enrollment == nil {
		return errors.New("SaaS 对接状态无法核对，未切换面板数据")
	}
	if p.Enrollment.Version != 1 || p.Enrollment.Enabled || len(p.Clients) != 0 {
		return errors.New("已有 SaaS 对接配置，须使用同一时点的节点备份恢复；普通面板备份仅可验证")
	}
	return nil
}

func (e *Enrollment) PolicyPath() string   { return e.allowlist }
func (e *Enrollment) ClientCAPath() string { return e.caPath }
func (e *Enrollment) SetServerIdentity(certFile string) error {
	cert, err := os.ReadFile(certFile)
	if err != nil || len(cert) > 16<<10 {
		return errors.New("invalid SaaS server trust")
	}
	leaf, _ := pem.Decode(cert)
	if leaf == nil {
		return errors.New("invalid SaaS server certificate")
	}
	x, err := x509.ParseCertificate(leaf.Bytes)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.serverPin = digest(x.RawSubjectPublicKeyInfo)
	e.serverTrust = cert
	return nil
}
func (e *Enrollment) policy() (allowlist, error) {
	p, err := readAllowlist(e.allowlist)
	if err == nil && p.Enrollment == nil {
		err = errors.New("missing SaaS enrollment state")
	}
	if err == nil {
		if p.Enrollment.Tickets == nil {
			p.Enrollment.Tickets = map[string]enrollmentTicket{}
		}
		if p.Enrollment.Identities == nil {
			p.Enrollment.Identities = map[string]bool{}
		}
		if p.Enrollment.Rotations == nil {
			p.Enrollment.Rotations = map[string]rotationReceipt{}
		}
	}
	return p, err
}
func (e *Enrollment) save(p allowlist) error {
	if _, err := validateAllowlist(p); err != nil {
		return err
	}
	b, err := json.Marshal(p)
	if err != nil || len(b) > 1<<20 {
		return errors.New("SaaS enrollment storage limit reached")
	}
	return replacePrivate(e.allowlist, b)
}
func replacePrivate(path string, b []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".saas-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	return d.Sync()
}
func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
func serial() *big.Int {
	n, _ := new(big.Int).SetString(randomHex(16), 16)
	return n.Add(n, big.NewInt(1))
}
func digest(b []byte) string { f := sha256.Sum256(b); return hex.EncodeToString(f[:]) }

func (e *Enrollment) View() (EnrollmentView, error) {
	p, err := e.policy()
	if err != nil {
		return EnrollmentView{}, err
	}
	out := EnrollmentView{EnrollmentSettings: p.Enrollment.EnrollmentSettings, PreviousListen: p.Enrollment.PreviousListen, PreviousEndpoint: p.Enrollment.PreviousEndpoint, EndpointPending: pendingEndpointIdentities(p), Node: p.NodeID, Identities: []EnrollmentIdentity{}}
	seen := map[string]bool{}
	for _, a := range p.Clients {
		if a.Binding != "" || seen[a.Principal] {
			continue
		}
		seen[a.Principal] = true
		out.Identities = append(out.Identities, EnrollmentIdentity{a.Principal, p.Enrollment.Identities[a.Principal], a.Scopes})
	}
	slices.SortFunc(out.Identities, func(a, b EnrollmentIdentity) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}
func ValidateEnrollmentSettings(in EnrollmentSettings) error {
	bind, err := netip.ParseAddrPort(in.Listen)
	if err != nil || bind.Port() < 1024 || bind.Addr().Zone() != "" {
		return errors.New("请输入 IP:端口，端口范围 1024–65535")
	}
	remote, err := url.Parse(in.Endpoint)
	if in.Endpoint != "" && (err != nil || remote.Scheme != "https" || remote.Hostname() == "" || remote.Port() == "" || remote.User != nil || remote.Path != "" || remote.RawQuery != "" || remote.ForceQuery || remote.Fragment != "" || strings.ContainsAny(remote.Host, "%\\") || len(in.Endpoint) > 320) {
		return errors.New("请输入包含端口的 HTTPS 地址")
	}
	if in.Endpoint != "" {
		if number, err := net.LookupPort("tcp", remote.Port()); err != nil || number < 1024 || number > 65535 {
			return errors.New("可达端口无效")
		}
	}
	if len(in.Sources) > 32 || len(in.Domains)+len(in.ExactDomains) > 32 {
		return errors.New("来源或域名太多")
	}
	for _, v := range in.Sources {
		ip, err := netip.ParseAddr(v)
		if err == nil && ip.Zone() == "" && !ip.IsUnspecified() {
			continue
		}
		prefix, err := netip.ParsePrefix(v)
		if err != nil || prefix.Bits() == 0 || prefix.Addr().Zone() != "" {
			return errors.New("请填写受限的来源 IP 或 CIDR")
		}
	}
	for _, v := range append(slices.Clone(in.Domains), in.ExactDomains...) {
		if !validPreflightDomain(v) || v == "localhost.localdomain" {
			return errors.New("允许部署的域名无效")
		}
	}
	if in.Publish && len(in.Domains)+len(in.ExactDomains) == 0 {
		return errors.New("启用发布能力必须指定允许部署的域名")
	}
	if len(in.Ingress) > 8 || len(in.ACMEContact) > 254 {
		return errors.New("发布入口或证书联系信息超出限制")
	}
	return nil
}
func (e *Enrollment) Update(in EnrollmentSettings) (EnrollmentView, error) {
	return e.update(in, false)
}
func (e *Enrollment) UpdateEndpoint(in EnrollmentSettings) (EnrollmentView, error) {
	return e.update(in, true)
}
func (e *Enrollment) update(in EnrollmentSettings, endpointChange bool) (EnrollmentView, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p, err := e.policy()
	if err != nil {
		return EnrollmentView{}, err
	}
	if in.Version != p.Enrollment.Version {
		return EnrollmentView{}, errors.New("SaaS 设置已变化，请刷新")
	}
	if err = ValidateEnrollmentSettings(in); err != nil {
		return EnrollmentView{}, err
	}
	old := p.Enrollment.EnrollmentSettings
	if p.Enrollment.PreviousListen != "" && in.Enabled &&
		(!slices.Equal(in.Sources, old.Sources) || !slices.Equal(in.Domains, old.Domains) || !slices.Equal(in.ExactDomains, old.ExactDomains) || in.Publish != old.Publish || !in.SameRuntime(old)) {
		return EnrollmentView{}, errors.New("请先完成入口核对，再更改来源或发布授权")
	}
	if endpointChange {
		if !in.Enabled || !old.Enabled || old.Endpoint == "" || p.Enrollment.PreviousListen != "" {
			return EnrollmentView{}, errors.New("请先处理原 SaaS 入口")
		}
		p.Enrollment.PreviousListen = old.Listen
		p.Enrollment.PreviousEndpoint = old.Endpoint
		p.Enrollment.EndpointChange = randomHex(16)
		p.Enrollment.EndpointAcks = nil
		// Keep the old clients reachable while both listeners are serving.
		if !slices.Equal(in.Sources, old.Sources) || !slices.Equal(in.Domains, old.Domains) || !slices.Equal(in.ExactDomains, old.ExactDomains) || in.Publish != old.Publish || !in.SameRuntime(old) {
			return EnrollmentView{}, errors.New("请单独切换入口；来源和发布授权需另行保存")
		}
	}

	if !in.Enabled || in.Endpoint != old.Endpoint || !slices.Equal(in.Sources, old.Sources) || !slices.Equal(in.Domains, old.Domains) || !slices.Equal(in.ExactDomains, old.ExactDomains) || old.Publish != in.Publish {
		p.Enrollment.Tickets = map[string]enrollmentTicket{}
	}
	// A change to the default domain allowlist must not broaden existing grants.
	for f, a := range p.Clients {
		if a.Binding != "" || !p.Enrollment.Identities[a.Principal] || !a.ProvisionAutoEnroll {
			continue
		}
		if !in.Publish || !subset(a.ProvisionDomains, in.Domains) || !subset(a.ProvisionExact, in.ExactDomains) {
			return EnrollmentView{}, errors.New("请先撤销仍使用被移除发布授权的机器身份")
		}
		p.Clients[f] = a
	}
	in.Version++
	p.Enrollment.EnrollmentSettings = in
	if err = e.save(p); err != nil {
		return EnrollmentView{}, err
	}
	return e.View()
}

func (in EnrollmentSettings) SameRuntime(other EnrollmentSettings) bool {
	return in.ACMEContact == other.ACMEContact && in.ACMETerms == other.ACMETerms && slices.Equal(in.Ingress, other.Ingress)
}
func (e *Enrollment) RetirePrevious(version uint64) (EnrollmentView, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p, err := e.policy()
	if err != nil {
		return EnrollmentView{}, err
	}
	if p.Enrollment.Version != version || p.Enrollment.PreviousListen == "" {
		return EnrollmentView{}, errors.New("旧入口已变化，请刷新")
	}
	if p.Enrollment.EndpointChange == "" || len(pendingEndpointIdentities(p)) != 0 {
		return EnrollmentView{}, errors.New("原机器身份尚未确认新入口，旧监听已保留")
	}
	p.Enrollment.PreviousListen = ""
	p.Enrollment.PreviousEndpoint = ""
	p.Enrollment.EndpointChange = ""
	p.Enrollment.EndpointAcks = nil
	p.Enrollment.Version++
	if err = e.save(p); err != nil {
		return EnrollmentView{}, err
	}
	return e.View()
}

func pendingEndpointIdentities(p allowlist) []string {
	if p.Enrollment.PreviousListen == "" {
		return nil
	}
	seen := map[string]bool{}
	for _, grant := range p.Clients {
		if grant.Binding == "" && slices.Contains(grant.Scopes, "node.read") && !p.Enrollment.EndpointAcks[grant.Principal] {
			seen[grant.Principal] = true
		}
	}
	pending := make([]string, 0, len(seen))
	for id := range seen {
		pending = append(pending, id)
	}
	slices.Sort(pending)
	return pending
}
func subset(a, b []string) bool {
	for _, v := range a {
		if !slices.Contains(b, v) {
			return false
		}
	}
	return true
}

func (e *Enrollment) Generate(mode, principal string) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p, err := e.policy()
	if err != nil {
		return "", err
	}
	s := p.Enrollment
	if !s.Enabled || s.Endpoint == "" || len(s.Sources) == 0 || e.serverPin == "" {
		return "", errors.New("请先开启集成并配置可达地址及来源")
	}
	remote, _ := url.Parse(s.Endpoint)
	leaf, _ := pem.Decode(e.serverTrust)
	x, err := x509.ParseCertificate(leaf.Bytes)
	if err != nil || x.VerifyHostname(remote.Hostname()) != nil {
		return "", errors.New("专用服务端证书与可达地址不匹配")
	}
	a := access{Principal: randomHex(16), Scopes: []string{"node.read"}}
	if principal != "" {
		if mode != "adopt" || !idPattern.MatchString(principal) {
			return "", errors.New("原机器身份无效")
		}
		found := false
		for _, previous := range p.Clients {
			if previous.Binding == "" && previous.Principal == principal {
				a = previous
				found = true
				break
			}
		}
		if !found {
			return "", errors.New("原机器身份不存在")
		}
	} else {
		switch mode {
		case "read":
		case "publish":
			if !s.Publish || len(s.Domains)+len(s.ExactDomains) == 0 {
				return "", errors.New("此节点尚未配置发布能力")
			}
			a.Scopes = append(a.Scopes, "site.read", "site.health", "site.provision", ProvisionAbandonScope, SiteEditScope,
				"release.read", "release.write", "release.cancel", candidateScope, activationScope, preparedCertificateScope, RenewCertificateScope)
			a.ProvisionAutoEnroll = true
			a.ReleaseOwnedSites = true
			a.ProvisionDomains = slices.Clone(s.Domains)
			a.ProvisionExact = slices.Clone(s.ExactDomains)
		default:
			return "", errors.New("不支持的机器权限")
		}
	}
	now := time.Now()
	expires := now.Add(enrollmentTTL).Unix()
	for k, t := range s.Tickets {
		if t.Expires < now.Add(-24*time.Hour).Unix() {
			delete(s.Tickets, k)
		}
	}
	if len(s.Tickets) >= 128 {
		return "", errors.New("配对请求过多，请稍后重试")
	}
	token := randomHex(32)
	s.Tickets[digest([]byte(token))] = enrollmentTicket{Expires: expires, Grant: a, Adopt: principal != ""}
	if err = e.save(p); err != nil {
		return "", err
	}
	b, _ := json.Marshal(EnrollmentCode{Node: p.NodeID, Endpoint: s.Endpoint, Pin: e.serverPin, Token: token, Expires: expires, Adopt: principal != ""})
	return "ovsaas1." + base64.RawURLEncoding.EncodeToString(b), nil
}
func (e *Enrollment) Revoke(principal string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	p, err := e.policy()
	if err != nil {
		return err
	}
	for _, current := range p.Enrollment.Connections {
		if current.Principal == principal && !current.Revoked {
			return errors.New("请在 SaaS 对接列表撤销此身份")
		}
	}
	if !p.Enrollment.Identities[principal] {
		return errors.New("该身份须通过原运维配置撤销")
	}
	for f, a := range p.Clients {
		if a.Principal == principal {
			delete(p.Clients, f)
		}
	}
	for k, t := range p.Enrollment.Tickets {
		if t.Grant.Principal == principal {
			delete(p.Enrollment.Tickets, k)
		}
	}
	delete(p.Enrollment.Rotations, principal)
	delete(p.Enrollment.Identities, principal)
	return e.save(p)
}
func allowedSource(remote net.Addr, terms []string) bool {
	host, _, err := net.SplitHostPort(remote.String())
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	for _, v := range terms {
		if exact, err := netip.ParseAddr(v); err == nil && exact.Unmap() == ip {
			return true
		}
		if prefix, err := netip.ParsePrefix(v); err == nil && prefix.Contains(ip) {
			return true
		}
	}
	return false
}
func (e *Enrollment) allowed(remote net.Addr, bootstrap bool) bool {
	p, err := e.policy()
	if err != nil || !p.Enrollment.Enabled {
		return false
	}
	if len(p.Enrollment.Sources) == 0 {
		return !bootstrap
	}
	return allowedSource(remote, p.Enrollment.Sources)
}
func (e *Enrollment) legacyListener(p allowlist, local net.Addr) bool {
	if local == nil || !p.Enrollment.Enabled {
		return false
	}
	_, port, _ := net.SplitHostPort(local.String())
	_, current, _ := net.SplitHostPort(p.Enrollment.Listen)
	_, previous, _ := net.SplitHostPort(p.Enrollment.PreviousListen)
	return port != "" && (port == current || port == previous)
}

func (e *Enrollment) configure(server *http.Server) {
	base := server.TLSConfig
	base.SessionTicketsDisabled = true
	base.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if cfg, matched, err := e.tlsBoundConfig(base, hello); matched {
			return cfg, err
		}
		if e.boundPairing {
			p, err := e.policy()
			if err != nil || !e.legacyListener(p, hello.Conn.LocalAddr()) {
				return nil, errors.New("SaaS listener unavailable")
			}
		}
		if !e.allowed(hello.Conn.RemoteAddr(), false) {
			return nil, errors.New("SaaS listener unavailable")
		}
		if !slices.Contains(hello.SupportedProtos, EnrollmentALPN) {
			return nil, nil
		}
		if len(hello.SupportedProtos) != 1 || !e.allowed(hello.Conn.RemoteAddr(), true) {
			return nil, errors.New("SaaS enrollment denied")
		}
		alternate := base.Clone()
		alternate.GetConfigForClient = nil
		// Optional verified certificate is used solely to prove ownership in an adoption.
		alternate.ClientAuth = tls.VerifyClientCertIfGiven
		alternate.NextProtos = []string{EnrollmentALPN}
		return alternate, nil
	}
	server.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){EnrollmentALPN: func(_ *http.Server, c *tls.Conn, _ http.Handler) { e.serveExchange(c) }}
	server.TLSNextProto[BoundEnrollmentALPN] = func(_ *http.Server, c *tls.Conn, _ http.Handler) { e.serveBoundExchange(c) }
	machine := server.Handler
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !e.allowMachineRequest(r) {
			failure(w, 403, "PRINCIPAL_DENIED")
			return
		}
		if r.URL.EscapedPath() == prefix+"endpoint-check" {
			e.serveEndpointCheck(w, r)
			return
		}
		if r.URL.EscapedPath() == prefix+"credentials/rotate" {
			e.serveRotation(w, r)
			return
		}
		machine.ServeHTTP(w, r)
	})
}

type textAddr string

func (a textAddr) Network() string { return "tcp" }
func (a textAddr) String() string  { return string(a) }

func (e *Enrollment) serveExchange(c *tls.Conn) {
	defer c.Close()
	select {
	case e.pairingSlots <- struct{}{}:
		defer func() { <-e.pairingSlots }()
	default:
		return
	}
	_ = c.SetDeadline(time.Now().Add(7 * time.Second))
	var req enrollmentRequest
	d := json.NewDecoder(io.LimitReader(c, 8192))
	d.DisallowUnknownFields()
	if d.Decode(&req) != nil {
		return
	}
	var fingerprint string
	state := c.ConnectionState()
	if len(state.VerifiedChains) > 0 && len(state.PeerCertificates) > 0 {
		fingerprint = digest(state.PeerCertificates[0].Raw)
	}
	result := e.exchange(c.RemoteAddr(), req, fingerprint)
	_ = json.NewEncoder(c).Encode(result)
}
func (e *Enrollment) exchange(remote net.Addr, req enrollmentRequest, oldFingerprint string) enrollmentResponse {
	denied := enrollmentResponse{Error: "PAIRING_DENIED"}
	if !certPattern.MatchString(req.Token) || !idPattern.MatchString(req.Request) || len(req.CSR) > 4096 {
		return denied
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	p, err := e.policy()
	if err != nil {
		return enrollmentResponse{Error: "PAIRING_UNAVAILABLE"}
	}
	s := p.Enrollment
	if !s.Enabled || !allowedSource(remote, s.Sources) {
		return denied
	}
	key := digest([]byte(req.Token))
	t, ok := s.Tickets[key]
	now := time.Now()
	if !ok {
		return denied
	}
	if t.Adopt {
		legacy := p.Clients[oldFingerprint]
		if legacy.Binding != "" || legacy.Principal != t.Grant.Principal {
			return denied
		}
		if t.Request == "" {
			t.Grant = legacy
		}
	}
	hash := digest([]byte(req.CSR))
	if t.Request != "" {
		if t.Request != req.Request || t.CSRHash != hash || now.Unix() > t.Expires+86400 {
			return denied
		}
		leaf, _ := pem.Decode([]byte(t.Certificate))
		if leaf == nil || p.Clients[digest(leaf.Bytes)].Principal != t.Grant.Principal {
			return denied
		}
		return enrollmentResponse{t.Certificate, string(e.serverTrust), t.Grant.Principal, ""}
	}
	if now.Unix() >= t.Expires {
		return enrollmentResponse{Error: "PAIRING_EXPIRED"}
	}
	cert, fp, err := e.sign(req.CSR, t.Grant.Principal, now)
	if err != nil {
		return enrollmentResponse{Error: "PAIRING_CSR_INVALID"}
	}
	p.Clients[fp] = t.Grant
	s.Identities[t.Grant.Principal] = true
	t.Request = req.Request
	t.CSRHash = hash
	t.Certificate = cert
	s.Tickets[key] = t
	if err = e.save(p); err != nil {
		return enrollmentResponse{Error: "PAIRING_UNAVAILABLE"}
	}
	return enrollmentResponse{cert, string(e.serverTrust), t.Grant.Principal, ""}
}
func parseEnrollmentCSR(csr string) (*x509.CertificateRequest, error) {
	der, err := base64.RawURLEncoding.Strict().DecodeString(csr)
	if err != nil {
		return nil, err
	}
	x, err := x509.ParseCertificateRequest(der)
	if err != nil || x.CheckSignature() != nil || x.PublicKeyAlgorithm != x509.Ed25519 {
		return nil, errors.New("invalid SaaS client CSR")
	}
	return x, nil
}

func (e *Enrollment) sign(csr, principal string, now time.Time) (string, string, error) {
	x, err := parseEnrollmentCSR(csr)
	if err != nil {
		return "", "", err
	}
	expiry := now.AddDate(0, 0, 90)
	if expiry.After(e.authority.NotAfter) {
		return "", "", errors.New("SaaS client CA requires renewal")
	}
	template := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: principal}, NotBefore: now.Add(-time.Minute), NotAfter: expiry, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, e.authority, x.PublicKey, e.key)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), digest(der), nil
}
func (e *Enrollment) serveRotation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 || r.Header.Get("Origin") != "" || r.URL.RawQuery != "" {
		failure(w, 403, "PRINCIPAL_DENIED")
		return
	}
	var req enrollmentRequest
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	d.DisallowUnknownFields()
	if d.Decode(&req) != nil || d.Decode(new(any)) != io.EOF || req.Token != "" || !idPattern.MatchString(req.Request) {
		failure(w, 400, "PAIRING_INVALID")
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	p, err := e.policy()
	if err != nil {
		failure(w, 503, "PAIRING_UNAVAILABLE")
		return
	}
	s := p.Enrollment
	leaf := r.TLS.PeerCertificates[0]
	fp := digest(leaf.Raw)
	a, ok := p.Clients[fp]
	if !ok || !s.Identities[a.Principal] || time.Now().After(leaf.NotAfter) || leaf.CheckSignatureFrom(e.authority) != nil {
		failure(w, 403, "PRINCIPAL_DENIED")
		return
	}
	if a.Binding != "" {
		c := p.Enrollment.Connections[a.Binding]
		csr, err := parseEnrollmentCSR(req.CSR)
		if err != nil || c.Fingerprint != digest(csr.RawSubjectPublicKeyInfo) {
			failure(w, 403, "PRINCIPAL_DENIED")
			return
		}
	}
	rotations, rotationID, serverTrust := s.Rotations, a.Principal, e.serverTrust
	if a.Binding != "" {
		local, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
		c, matched := e.boundConnectionAt(p, local)
		if !matched || c.ID != a.Binding || c.Revoked || c.Fingerprint != digest(leaf.RawSubjectPublicKeyInfo) || !allowedSource(textAddr(r.RemoteAddr), c.Sources) {
			failure(w, 403, "PRINCIPAL_DENIED")
			return
		}
		serverTrust, err = os.ReadFile(filepath.Join(e.dir, "connection-"+c.ID, "server.crt"))
		if err != nil {
			failure(w, 503, "PAIRING_UNAVAILABLE")
			return
		}
		if s.BoundRotations == nil {
			s.BoundRotations = make(map[string]rotationReceipt)
		}
		rotations, rotationID = s.BoundRotations, c.ID
	}
	hash := digest([]byte(req.CSR))
	receipt, exists := rotations[rotationID]
	if exists && receipt.Old == fp {
		if receipt.CSRHash != hash || receipt.Request != req.Request {
			failure(w, 409, "PAIRING_CONFLICT")
			return
		}
	} else {
		cert, newFP, err := e.sign(req.CSR, a.Principal, time.Now())
		if err != nil {
			failure(w, 422, "PAIRING_CSR_INVALID")
			return
		}
		// Keep the old certificate usable until it expires, including for pending task receipts.
		// Only the most recent old certificate can replay rotation.
		receipt = rotationReceipt{Old: fp, Request: req.Request, CSRHash: hash, Certificate: cert}
		p.Clients[newFP] = a
		rotations[rotationID] = receipt
		if err = e.save(p); err != nil {
			failure(w, 503, "PAIRING_UNAVAILABLE")
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(enrollmentResponse{receipt.Certificate, string(serverTrust), a.Principal, ""})
}

func (e *Enrollment) EnsureServerIdentity(host string) (string, string, error) {
	return ensureServerIdentity(e.dir, host)
}

func ensureServerIdentity(dir, host string) (string, string, error) {
	certPath, keyPath := filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key")
	if _, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
		return certPath, keyPath, nil
	}
	if _, err := os.Lstat(certPath); !errors.Is(err, os.ErrNotExist) {
		return "", "", errors.New("invalid existing SaaS TLS identity")
	}
	if _, err := os.Lstat(keyPath); !errors.Is(err, os.ErrNotExist) {
		return "", "", errors.New("invalid existing SaaS TLS identity")
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: host}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(2, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if ip := net.ParseIP(host); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		return "", "", err
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", err
	}
	if err = replacePrivate(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})); err != nil {
		return "", "", err
	}
	if err = replacePrivate(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		return "", "", err
	}
	return certPath, keyPath, nil
}
func (e *Enrollment) VerifyEndpoint(endpoint string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	u, err := url.Parse(endpoint)
	if err != nil {
		return errors.New("可达地址无效")
	}
	leaf, _ := pem.Decode(e.serverTrust)
	if leaf == nil {
		return errors.New("专用服务端证书不可用")
	}
	c, err := x509.ParseCertificate(leaf.Bytes)
	if err != nil || c.VerifyHostname(u.Hostname()) != nil {
		return errors.New("可达地址与专用服务端证书不匹配")
	}
	return nil
}

func (e *Enrollment) serveEndpointCheck(w http.ResponseWriter, r *http.Request) {
	if (r.Method != http.MethodGet && r.Method != http.MethodPost) || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 || r.Header.Get("Origin") != "" || r.URL.RawQuery != "" {
		failure(w, 403, "PRINCIPAL_DENIED")
		return
	}
	var ack struct {
		Change string `json:"change"`
	}
	if r.Method == http.MethodPost {
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
		dec.DisallowUnknownFields()
		if dec.Decode(&ack) != nil || dec.Decode(new(any)) != io.EOF || !idPattern.MatchString(ack.Change) {
			failure(w, 400, "SAAS_ENDPOINT_ACK_INVALID")
			return
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	p, err := e.policy()
	if err != nil || !p.Enrollment.Enabled {
		failure(w, 503, "NODE_UNAVAILABLE")
		return
	}
	leaf := r.TLS.PeerCertificates[0]
	a := p.Clients[digest(leaf.Raw)]
	if a.Principal == "" || time.Now().After(leaf.NotAfter) || !slices.Contains(a.Scopes, "node.read") {
		failure(w, 403, "PRINCIPAL_DENIED")
		return
	}
	addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok {
		failure(w, 503, "NODE_UNAVAILABLE")
		return
	}
	_, thisPort, _ := net.SplitHostPort(addr.String())
	_, primaryPort, _ := net.SplitHostPort(p.Enrollment.Listen)
	if p.Enrollment.Endpoint == "" || thisPort != primaryPort {
		failure(w, 409, "SAAS_ENDPOINT_NOT_PRIMARY")
		return
	}
	if r.Method == http.MethodPost {
		if p.Enrollment.PreviousListen == "" || p.Enrollment.EndpointChange != ack.Change {
			failure(w, 409, "SAAS_ENDPOINT_CHANGE_STALE")
			return
		}
		if !p.Enrollment.EndpointAcks[a.Principal] {
			if p.Enrollment.EndpointAcks == nil {
				p.Enrollment.EndpointAcks = map[string]bool{}
			}
			p.Enrollment.EndpointAcks[a.Principal] = true
			if e.save(p) != nil {
				failure(w, 503, "NODE_UNAVAILABLE")
				return
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]string{"node": p.NodeID, "endpoint": p.Enrollment.Endpoint, "principal": a.Principal, "change": p.Enrollment.EndpointChange})
}
