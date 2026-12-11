package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/netip"
	"net/url"
	"opsview/internal/dao"
	"opsview/internal/logic"
	"opsview/internal/saasintegration"
	"os"
	"path/filepath"
	"runtime"
	"sync"
)

type saasSettings struct {
	mu              sync.Mutex
	app             *logic.App
	enrollment      *saasintegration.Enrollment
	original        saasintegration.Config
	data            string
	panelPort       string
	legacy          bool
	listener        *saasintegration.Listener
	initial         string
	extra           map[string]net.Listener
	stop            func()
	boundMode       bool
	boundIngress    []netip.Addr
	boundSockets    map[string]net.Listener
	environment     *logic.SaaSEnvironment
	environmentStop func()
}

func openSaaSSettings(app *logic.App, legacy, data, panelAddress string, boundPairing bool) (*saasSettings, error) {
	defaults := saasintegration.EnrollmentSettings{Listen: "127.0.0.1:19447"}
	var cfg saasintegration.Config
	var err error
	if legacy != "" {
		cfg, err = saasintegration.Load(legacy)
		if err != nil {
			return nil, err
		}
		defaults.Enabled = true
		defaults.Listen = cfg.Address
		defaults.Publish = supportsSaaSPairingPublication(cfg)
	}
	dir := filepath.Join(data, "saas-integration")
	e, err := saasintegration.NewEnrollment(dir, cfg.Allowlist, defaults)
	if err != nil {
		return nil, err
	}
	_, panelPort, _ := net.SplitHostPort(panelAddress)
	out := &saasSettings{app: app, enrollment: e, original: cfg, data: data, panelPort: panelPort, legacy: legacy != "", extra: map[string]net.Listener{}}
	if override, ok := os.LookupEnv("OPSVIEW_SAAS_BOUND_PAIRING"); ok {
		boundPairing = override == "1"
	}
	out.boundMode = boundPairing
	out.boundSockets = map[string]net.Listener{}
	if out.boundMode {
		e.EnableBoundPairing()
		if err := out.loadBoundIngress(); err != nil {
			return nil, err
		}
	}
	if out.boundMode {
		out.environment = &logic.SaaSEnvironment{App: app, Enrollment: e, Data: data}
	}
	state, err := e.View()
	if err != nil {
		return nil, err
	}
	if state.Enabled {
		if err = out.start(state.EnrollmentSettings); err != nil {
			if state.PreviousListen == "" {
				return out, err
			}
			original := state.EnrollmentSettings
			original.Listen, original.Endpoint = state.PreviousListen, state.PreviousEndpoint
			if fallbackErr := out.start(original); fallbackErr != nil {
				return out, errors.Join(err, fallbackErr)
			}
			log.Print("SaaS 候选入口启动失败，已保留旧监听")
		}
	}
	if out.boundMode {
		app.SetSaaSEnvironment(out.environment)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); out.environment.Run(ctx) }()
		out.environmentStop = func() { cancel(); <-done }
		if err := out.restoreBoundListeners(); err != nil {
			log.Printf("SaaS 对接恢复监听失败: %v", err)
		}
	}
	return out, nil
}
func (m *saasSettings) View() (saasintegration.EnrollmentView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.view()
}
func (m *saasSettings) view() (saasintegration.EnrollmentView, error) {
	view, err := m.enrollment.View()
	view.LegacyRuntime = m.legacy
	view.BoundPairing = m.boundMode
	if err == nil && m.boundMode {
		view.Connections, err = m.enrollment.BoundConnections()
		view.BoundSuggestedPort = m.suggestBoundPort(view)
		for pos := range view.Connections {
			row := &view.Connections[pos]
			row.Listening = (m.listener != nil && m.initial == row.Listen) || m.boundSockets[row.ID] != nil
		}
	}
	if err == nil && m.listener != nil {
		view.Listening = m.initial == view.Listen || m.extra[view.Listen] != nil
		view.PreviousOnline = view.PreviousListen != "" && (m.initial == view.PreviousListen || m.extra[view.PreviousListen] != nil)
	}
	return view, err
}
func (m *saasSettings) start(state saasintegration.EnrollmentSettings) error {
	cfg, err := m.config(state)
	if err != nil {
		return err
	}
	if m.boundMode {
		cfg = m.boundRuntime(cfg)
	}
	cfg.Address = state.Listen
	cfg.Allowlist = m.enrollment.PolicyPath()
	cfg.Enrollment = m.enrollment
	cfg.AdditionalClientCA = m.enrollment.ClientCAPath()
	if cfg.ClientCA == "" {
		cfg.ClientCA = cfg.AdditionalClientCA
		cfg.AdditionalClientCA = ""
	}
	if cfg.CertFile == "" {
		remote, err := url.Parse(state.Endpoint)
		if err != nil || remote.Hostname() == "" {
			return errors.New("开启集成前请填写可达地址")
		}
		cfg.CertFile, cfg.KeyFile, err = m.enrollment.EnsureServerIdentity(remote.Hostname())
		if err != nil {
			return err
		}
	}
	if err := m.enrollment.SetServerIdentity(cfg.CertFile); err != nil {
		return err
	}
	l, stop, err := startSaaSIntegration(m.app, cfg, m.data)
	if err != nil {
		return err
	}
	m.listener, m.stop, m.initial = l, stop, state.Listen
	view, err := m.enrollment.View()
	if err == nil && view.PreviousListen != "" && view.PreviousListen != state.Listen {
		spare, e := l.ListenAlongside(view.PreviousListen)
		if e == nil {
			m.extra[view.PreviousListen] = spare
		}
	}
	return nil
}
func (m *saasSettings) config(state saasintegration.EnrollmentSettings) (saasintegration.Config, error) {
	cfg := m.original
	if m.legacy {
		if state.Publish && !supportsSaaSPairingPublication(cfg) {
			return cfg, errors.New("该运维档案未启用完整受管发布，请先完成节点部署配置")
		}
		return cfg, nil
	}
	if !state.Publish {
		return cfg, nil
	}
	contact := state.ACMEContact
	if shared, err := dao.ReadCertificateEmail(m.data); err == nil {
		contact = shared
	}
	if runtime.GOOS != "linux" || !saasintegration.ValidACMEContact(contact) || !state.ACMETerms {
		return cfg, errors.New("发布需要 Linux 节点、有效证书联系邮箱及同意订户协议")
	}
	for _, raw := range state.Ingress {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return cfg, errors.New("请填写实际的企业站入口 IP")
		}
		cfg.IngressAddresses = append(cfg.IngressAddresses, addr)
	}
	if saasintegration.ValidateActivationAddresses(cfg.IngressAddresses) != nil {
		return cfg, errors.New("请填写有效的企业站入口 IP，供 Nginx、域名和证书预检")
	}
	cfg.ACMEContact, cfg.ACMETermsAccepted = contact, true
	cfg.EnableInbox, cfg.EnableCandidate, cfg.EnableProvision = true, true, true
	cfg.EnableActivation, cfg.EnablePreparedCertificates = true, true
	cfg.EnableSitePolicy, cfg.EnableSiteEdit = true, true
	cfg.EnableCertificateRenewal, cfg.EnableAutomaticRenewal = true, true
	return cfg, nil
}

func supportsSaaSPairingPublication(cfg saasintegration.Config) bool {
	return cfg.EnableProvision && cfg.EnableInbox && cfg.EnableCandidate && cfg.EnablePreparedCertificates &&
		cfg.EnableActivation && cfg.EnableSitePolicy && cfg.EnableSiteEdit
}
func (m *saasSettings) Update(state saasintegration.EnrollmentSettings) (saasintegration.EnrollmentView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	old, err := m.view()
	if err != nil {
		return old, err
	}
	if old.Version != state.Version {
		return old, errors.New("SaaS 设置已变化，请刷新")
	}
	// Keep the historical contact for upgrades, while new enrollment uses
	// the same setting as every other certificate request.
	state.ACMEContact = old.ACMEContact
	if !m.legacy && state.Publish && !old.Publish {
		if _, err := dao.ReadCertificateEmail(m.data); err != nil {
			return old, err
		}
	}
	if err = saasintegration.ValidateEnrollmentSettings(state); err != nil {
		return old, err
	}
	_, port, _ := net.SplitHostPort(state.Listen)
	if port == m.panelPort {
		return old, errors.New("SaaS 端口不能使用面板端口")
	}
	if _, err = m.config(state); err != nil {
		return old, err
	}
	if m.boundMode && state.Enabled {
		for _, row := range old.Connections {
			_, used, _ := net.SplitHostPort(row.Listen)
			if used == port {
				return old, errors.New("监听端口已被新版 SaaS 对接使用")
			}
		}
		if !old.Enabled && len(old.Connections) != 0 {
			return old, errors.New("新版对接已有监听，请保留当前旧入口状态")
		}
	}
	if !m.legacy && state.Enabled && m.listener != nil && (!state.SameRuntime(old.EnrollmentSettings) || state.Publish != old.Publish) {
		return old, errors.New("请先关闭 SaaS 对接，再单独保存并启用新的发布运行设置")
	}
	if state.Enabled && (state.Endpoint == "" || len(state.Sources) == 0) {
		return old, errors.New("请填写可达地址和允许连接的来源")
	}
	if state.Enabled && m.listener != nil && (old.Listen != state.Listen || old.Endpoint != "" && old.Endpoint != state.Endpoint) {
		if err = m.enrollment.VerifyEndpoint(state.Endpoint); err != nil {
			return old, err
		}
		// Two listeners must be distinguishable to the service even when an
		// operator uses a TCP relay in front.
		_, oldPort, _ := net.SplitHostPort(old.Listen)
		if oldPort == port {
			return old, errors.New("切换入口须为新监听选择不同的端口")
		}
		next, err := m.listener.ListenAlongside(state.Listen)
		if err != nil {
			return old, errors.New("新端口无法监听，旧入口已保留")
		}
		_, err = m.enrollment.UpdateEndpoint(state)
		if err != nil {
			_ = next.Close()
			return old, err
		}
		m.extra[state.Listen] = next
		return m.view()
	}
	if state.Enabled && m.listener == nil {
		if err = m.start(state); err != nil {
			return old, errors.New("SaaS 监听启动失败，请检查端口、证书及执行器配置")
		}
		if err = m.enrollment.VerifyEndpoint(state.Endpoint); err != nil {
			m.stop()
			m.stop = nil
			m.listener = nil
			m.extra = map[string]net.Listener{}
			return old, err
		}
		_, err := m.enrollment.Update(state)
		if err != nil {
			m.stop()
			m.stop = nil
			m.listener = nil
			m.extra = map[string]net.Listener{}
			return old, err
		}
		return m.view()
	}
	if state.Enabled {
		if err = m.enrollment.VerifyEndpoint(state.Endpoint); err != nil {
			return old, err
		}
		if m.initial != state.Listen && m.extra[state.Listen] == nil {
			next, listenErr := m.listener.ListenAlongside(state.Listen)
			if listenErr != nil {
				return old, errors.New("候选端口仍无法监听，旧入口已保留")
			}
			m.extra[state.Listen] = next
		}
	}
	saved, err := m.enrollment.Update(state)
	if err == nil && !state.Enabled && m.stop != nil {
		if len(old.Connections) == 0 {
			m.stop()
			m.stop, m.listener, m.initial = nil, nil, ""
		} else {
			if old.Listen == m.initial || old.PreviousListen == m.initial {
				m.listener.CloseInitialSocket()
				m.initial = ""
			}
			for _, socket := range m.extra {
				_ = socket.Close()
			}
		}
		clear(m.extra)
	}
	if err != nil {
		return saved, err
	}
	return m.view()
}
func (m *saasSettings) Generate(mode, principal string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	view, err := m.view()
	if err != nil {
		return "", err
	}
	if !view.Listening {
		return "", errors.New("SaaS 监听未启动")
	}
	return m.enrollment.Generate(mode, principal)
}
func (m *saasSettings) Revoke(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.enrollment.Revoke(id)
}
func (m *saasSettings) Retire(version uint64) (saasintegration.EnrollmentView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	old, err := m.enrollment.View()
	if err != nil {
		return old, err
	}
	if m.listener == nil {
		return old, errors.New("SaaS 集成未运行")
	}
	if m.initial != old.Listen && m.extra[old.Listen] == nil {
		return old, errors.New("新端口未监听，旧入口已保留")
	}
	_, err = m.enrollment.RetirePrevious(version)
	if err != nil {
		return old, err
	}
	if previous := m.extra[old.PreviousListen]; previous != nil {
		_ = previous.Close()
		delete(m.extra, old.PreviousListen)
	} else if m.initial == old.PreviousListen {
		m.listener.CloseInitialSocket()
		m.initial = ""
	}
	return m.view()
}
func (m *saasSettings) Close() {
	if m.environmentStop != nil {
		m.environmentStop()
	}
	if m.stop != nil {
		m.stop()
	}
}
