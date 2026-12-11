package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"opsview/internal/saasintegration"
	"runtime"
	"slices"
	"strconv"
	"time"
)

func (m *saasSettings) loadBoundIngress() error {
	rows, err := m.enrollment.BoundConnections()
	if err != nil {
		return err
	}
	for _, row := range rows {
		if len(row.Ingress) != 0 {
			m.boundIngress, err = boundIngressAddresses(row.Ingress, row.Endpoint)
			return err
		}
	}
	return nil
}

func (m *saasSettings) restartSaaS(state saasintegration.EnrollmentSettings) error {
	if m.stop != nil {
		m.stop()
	}
	m.listener, m.stop, m.initial = nil, nil, ""
	clear(m.extra)
	clear(m.boundSockets)
	if state.Enabled {
		if err := m.start(state); err != nil {
			return err
		}
	}
	return m.restoreBoundListeners()
}

func boundIngressAddresses(raw []string, endpoint string) ([]netip.Addr, error) {
	var addresses []netip.Addr
	if len(raw) == 0 {
		u, err := url.Parse(endpoint)
		if err != nil || u.Hostname() == "" {
			return nil, errors.New("连接地址无效")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
			addresses = []netip.Addr{ip}
		} else {
			addresses, _ = net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
		}
		addresses = slices.DeleteFunc(addresses, func(ip netip.Addr) bool { return !saasintegration.ValidIngressAddress(ip) })
	} else {
		for _, v := range raw {
			ip, err := netip.ParseAddr(v)
			if err != nil {
				return nil, errors.New("请填写有效的网站入口 IP")
			}
			addresses = append(addresses, ip.Unmap())
		}
	}
	slices.SortFunc(addresses, netip.Addr.Compare)
	addresses = slices.Compact(addresses)
	if len(addresses) == 0 && len(raw) == 0 {
		return addresses, nil
	}
	return addresses, saasintegration.ValidateActivationAddresses(addresses)
}

func (m *saasSettings) boundRuntime(cfg saasintegration.Config) saasintegration.Config {
	cfg.Environment = m.environment
	if runtime.GOOS != "linux" || len(m.boundIngress) == 0 {
		return cfg
	}
	cfg.UsePanelACME, cfg.IngressAddresses = true, slices.Clone(m.boundIngress)
	cfg.EnableInbox, cfg.EnableProvision, cfg.EnableCandidate, cfg.EnableActivation = true, true, true, true
	cfg.EnableMySQLMessages = true
	cfg.EnablePreparedCertificates, cfg.EnableCertificateRenewal, cfg.EnableCertificateImport = true, true, true
	cfg.EnableAutomaticRenewal = true
	cfg.EnableSiteDiagnostics, cfg.EnableSitePolicy, cfg.EnableSiteEdit, cfg.EnableSiteDetach = true, true, true, true
	cfg.EnableDomainPreflight, cfg.EnableDomainSwitch, cfg.EnableSiteAlias = true, true, true
	cfg.EnableSiteRecyclePreflight, cfg.EnableSiteLifecycle = true, true
	cfg.EnableReleaseRetire, cfg.EnableReleaseReclaim = true, true
	cfg.EnableSiteSourceHandoff, cfg.EnableSiteSourceDomainSeal, cfg.EnableSiteSourceRetirement = true, true, true
	cfg.EnableSiteTargetHandoff = true
	cfg.EnableHandoffDomainPreflight, cfg.EnableHandoffDomainReservation, cfg.EnableHandoffDomainPreparation, cfg.EnableHandoffDomainCertificate = true, true, true, true
	return cfg
}

func (m *saasSettings) suggestBoundPort(view saasintegration.EnrollmentView) int {
	reserved := map[string]bool{m.panelPort: true}
	listens := []string{view.Listen, view.PreviousListen}
	if !view.Enabled {
		listens = nil
	}
	for _, row := range view.Connections {
		listens = append(listens, row.Listen)
	}
	for _, listen := range listens {
		_, port, _ := net.SplitHostPort(listen)
		reserved[port] = true
	}
	for port := 19447; port < 19575; port++ {
		raw := strconv.Itoa(port)
		if reserved[raw] {
			continue
		}
		socket, err := net.Listen("tcp", ":"+raw)
		if err == nil {
			_ = socket.Close()
			return port
		}
	}
	return 0
}

func (m *saasSettings) startBound(id string, in saasintegration.BoundConnectionInput) error {
	if m.listener != nil {
		socket, err := m.listener.ListenAlongside(in.Listen)
		if err == nil {
			m.boundSockets[id] = socket
		}
		return err
	}
	cert, key, err := m.enrollment.BoundServerIdentity(id, in.Endpoint)
	if err != nil {
		return err
	}
	cfg := m.boundRuntime(m.original)
	cfg.Address, cfg.CertFile, cfg.KeyFile = in.Listen, cert, key
	cfg.Allowlist, cfg.Enrollment = m.enrollment.PolicyPath(), m.enrollment
	if cfg.ClientCA == "" {
		cfg.ClientCA = m.enrollment.ClientCAPath()
	} else {
		cfg.AdditionalClientCA = m.enrollment.ClientCAPath()
	}
	listener, stop, err := startSaaSIntegration(m.app, cfg, m.data)
	if err != nil {
		return err
	}
	m.listener, m.stop, m.initial = listener, stop, in.Listen
	return nil
}

func (m *saasSettings) restoreBoundListeners() error {
	rows, err := m.enrollment.BoundConnections()
	if err != nil {
		return err
	}
	var failures []error
	for _, row := range rows {
		if err := m.startBound(row.ID, row.BoundConnectionInput); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func (m *saasSettings) BoundAction(action, id, request, confirmation string, in saasintegration.BoundConnectionInput, environment saasintegration.EnvironmentAuthorization) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.boundMode {
		return "", errors.New("新版 SaaS 对接未启用")
	}
	switch action {
	case "confirm":
		return "", m.enrollment.ConfirmBoundEnvironment(id, request, confirmation, environment)
	case "authorize-environment":
		return "", m.enrollment.AuthorizeBoundEnvironment(id, environment)
	case "revoke":
		return "", m.enrollment.RevokeBound(id)
	case "delete":
		rows, err := m.enrollment.BoundConnections()
		if err != nil {
			return "", err
		}
		for _, row := range rows {
			if row.ID != id {
				continue
			}
			if err := m.enrollment.DeleteBound(id); err != nil {
				return "", err
			}
			m.closeBoundSocket(id, row.Listen)
			return "", nil
		}
		return "", errors.New("连接不存在")
	case "regenerate":
		if in.Listen == "" {
			return m.retryLegacyBound(id)
		}
		return m.regenerateBound(id, in, environment)
	case "update-ingress":
		return "", m.updateBoundIngress(id, in.Ingress)
	case "add", "generate":
	default:
		return "", errors.New("不支持的对接操作")
	}
	if err := saasintegration.ValidateEnrollmentSettings(saasintegration.EnrollmentSettings{Listen: in.Listen, Endpoint: in.Endpoint, Sources: in.Sources}); err != nil {
		return "", err
	}
	if in.Endpoint == "" || len(in.Sources) == 0 {
		return "", errors.New("请填写可达地址和允许的来源")
	}
	_, port, _ := net.SplitHostPort(in.Listen)
	if port == m.panelPort {
		return "", errors.New("SaaS 端口不能使用面板端口")
	}
	state, err := m.enrollment.View()
	if err != nil {
		return "", err
	}
	if state.Enabled {
		for _, listen := range []string{state.Listen, state.PreviousListen} {
			_, used, _ := net.SplitHostPort(listen)
			if port == used {
				return "", errors.New("监听端口已由旧对接使用")
			}
		}
	}
	if in.AdoptPrincipal != "" && !state.Enabled {
		return "", errors.New("旧对接未开启")
	}
	addresses, err := boundIngressAddresses(in.Ingress, in.Endpoint)
	if err != nil {
		return "", err
	}
	old := m.boundIngress
	known := old
	if len(known) == 0 && state.Enabled {
		cfg, err := m.config(state.EnrollmentSettings)
		if err != nil {
			return "", err
		}
		known = slices.Clone(cfg.IngressAddresses)
		slices.SortFunc(known, netip.Addr.Compare)
	}
	if len(known) != 0 && len(in.Ingress) == 0 {
		addresses = known
	}
	if len(known) != 0 && !slices.Equal(known, addresses) {
		return "", errors.New("同一节点的企业站应使用已登记的网站入口 IP")
	}
	in.Ingress = nil
	for _, ip := range addresses {
		in.Ingress = append(in.Ingress, ip.String())
	}
	var key [16]byte
	if _, err := rand.Read(key[:]); err != nil {
		return "", err
	}
	id = hex.EncodeToString(key[:])
	reconfigure := m.listener != nil && !slices.Equal(old, addresses)
	m.boundIngress = addresses
	rollbackRuntime := func(err error) error {
		m.boundIngress = old
		if reconfigure {
			err = errors.Join(err, m.restartSaaS(state.EnrollmentSettings))
		}
		return err
	}
	if reconfigure {
		if err := m.restartSaaS(state.EnrollmentSettings); err != nil {
			return "", rollbackRuntime(err)
		}
	}
	in.FollowListenPort = action == "generate"
	initial := m.listener == nil
	if err := m.startBound(id, in); err != nil {
		return "", rollbackRuntime(errors.New("SaaS 监听启动失败，请检查端口"))
	}
	var credential string
	if action == "generate" {
		credential, err = m.enrollment.ConfigureBound(id, in, environment, false)
	} else {
		credential, err = m.enrollment.IssueBound(id, &in)
	}
	if err != nil {
		if initial {
			m.stop()
			m.listener, m.stop, m.initial = nil, nil, ""
		} else if socket := m.boundSockets[id]; socket != nil {
			_ = socket.Close()
			delete(m.boundSockets, id)
		}
		return "", rollbackRuntime(err)
	}
	return credential, nil
}

func (m *saasSettings) closeBoundSocket(id, address string) {
	if m.listener != nil && m.initial == address {
		m.listener.CloseInitialSocket()
		m.initial = ""
	}
	if socket := m.boundSockets[id]; socket != nil {
		_ = socket.Close()
		delete(m.boundSockets, id)
	}
}

func (m *saasSettings) retryLegacyBound(id string) (string, error) {
	rows, err := m.enrollment.BoundConnections()
	if err != nil {
		return "", err
	}
	for _, row := range rows {
		if row.ID != id {
			continue
		}
		if m.initial == row.Listen || m.boundSockets[id] != nil {
			return m.enrollment.IssueBound(id, nil)
		}
		initial := m.listener == nil
		if err := m.startBound(id, row.BoundConnectionInput); err != nil {
			return "", errors.New("SaaS 监听启动失败，请检查端口")
		}
		token, err := m.enrollment.IssueBound(id, nil)
		if err != nil {
			if initial {
				m.stop()
				m.listener, m.stop, m.initial = nil, nil, ""
			} else {
				m.closeBoundSocket(id, row.Listen)
			}
		}
		return token, err
	}
	return "", errors.New("连接不存在")
}

func (m *saasSettings) regenerateBound(id string, change saasintegration.BoundConnectionInput, environment saasintegration.EnvironmentAuthorization) (string, error) {
	rows, err := m.enrollment.BoundConnections()
	if err != nil {
		return "", err
	}
	for _, row := range rows {
		if row.ID != id {
			continue
		}
		host, oldPort, err := net.SplitHostPort(row.Listen)
		if err != nil {
			return "", err
		}
		_, port, err := net.SplitHostPort(change.Listen)
		if err != nil || port == m.panelPort {
			return "", errors.New("SaaS 监听端口无效")
		}
		in := row.BoundConnectionInput
		in.Listen, in.Sources = net.JoinHostPort(host, port), change.Sources
		endpoint, err := url.Parse(in.Endpoint)
		if err != nil {
			return "", err
		}
		if in.FollowListenPort && endpoint.Port() == oldPort {
			endpoint.Host = net.JoinHostPort(endpoint.Hostname(), port)
			in.Endpoint = endpoint.String()
		}
		if err := saasintegration.ValidateEnrollmentSettings(saasintegration.EnrollmentSettings{Listen: in.Listen, Endpoint: in.Endpoint, Sources: in.Sources}); err != nil {
			return "", err
		}
		if in.Listen == row.Listen && (m.initial == row.Listen || m.boundSockets[id] != nil) {
			return m.enrollment.ConfigureBound(id, in, environment, true)
		}
		if m.listener == nil {
			if err := m.startBound(id, in); err != nil {
				return "", errors.New("SaaS 监听启动失败，请检查端口")
			}
			token, err := m.enrollment.ConfigureBound(id, in, environment, true)
			if err != nil {
				m.stop()
				m.listener, m.stop, m.initial = nil, nil, ""
			}
			return token, err
		}
		socket, err := m.listener.ListenAlongside(in.Listen)
		if err != nil {
			return "", errors.New("SaaS 监听启动失败，请检查端口")
		}
		token, err := m.enrollment.ConfigureBound(id, in, environment, true)
		if err != nil {
			_ = socket.Close()
			return "", err
		}
		m.closeBoundSocket(id, row.Listen)
		m.boundSockets[id] = socket
		return token, nil
	}
	return "", errors.New("连接不存在")
}

func (m *saasSettings) updateBoundIngress(id string, raw []string) error {
	if len(raw) == 0 {
		return errors.New("请填写公网网站入口 IP")
	}
	addresses, err := boundIngressAddresses(raw, "")
	if err != nil {
		return err
	}
	if slices.Equal(m.boundIngress, addresses) {
		return nil
	}
	state, err := m.enrollment.View()
	if err != nil {
		return err
	}
	canonical := make([]string, 0, len(addresses))
	for _, ip := range addresses {
		canonical = append(canonical, ip.String())
	}
	previous, err := m.enrollment.UpdateBoundIngress(id, canonical)
	if err != nil {
		return err
	}
	old := m.boundIngress
	m.boundIngress = addresses
	if err = m.restartSaaS(state.EnrollmentSettings); err == nil {
		return nil
	}
	m.boundIngress = old
	return errors.Join(errors.New("网站入口未能更新"), err,
		m.enrollment.RestoreBoundIngress(previous), m.restartSaaS(state.EnrollmentSettings))
}
