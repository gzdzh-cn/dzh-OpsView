package executor

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net"
	"opsview/internal/hostfirewall"
	"opsview/internal/model"
	"opsview/internal/runtimeconfig"
	"opsview/internal/security"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type pendingPanel struct {
	Old                  runtimeconfig.Config `json:"old"`
	Next                 runtimeconfig.Config `json:"next"`
	TokenHash            string               `json:"tokenHash"`
	Deadline             int64                `json:"deadline"`
	RestartAt            int64                `json:"restartAt"`
	Restarted            bool                 `json:"restarted"`
	Service              string               `json:"service,omitempty"`
	DeleteCertificateID  string               `json:"deleteCertificateId,omitempty"`
	DeleteCertificateSHA string               `json:"deleteCertificateSha,omitempty"`
	DeleteRequestID      string               `json:"deleteRequestId,omitempty"`
	DeleteRevision       string               `json:"deleteRevision,omitempty"`
	DeleteConfirmed      bool                 `json:"deleteConfirmed,omitempty"`
	UndoHost             []hostfirewall.Rule  `json:"undoHost,omitempty"`
	UndoUFW              []string             `json:"undoUFW,omitempty"`
}

var panelUnitName = regexp.MustCompile(`^opsview(?:-[a-z0-9-]+)?-panel[.]service$`)

func (e *Engine) resolvePanelInstance(ctx context.Context) {
	if e.PanelService != "" || e.Root == "/var/lib/opsview/managed" {
		return
	}
	base := filepath.Dir(e.Root)
	service := filepath.Base(base) + "-panel.service"
	if filepath.Base(e.Root) != "managed" || !panelUnitName.MatchString(service) {
		return
	}
	config, data := filepath.Join(base, "panel.json"), filepath.Join(base, "panel")
	if err := regularManagedLimit(config, base, 1<<20); err != nil {
		return
	}
	if err := e.checkPanelService(ctx, service, config, data); err != nil {
		return
	}
	e.PanelService, e.PanelConfigPath = service, config
	e.PanelCertificatePath = filepath.Join(data, "panel.pem")
}

func (e *Engine) panelService() string {
	if e.PanelService != "" {
		return e.PanelService
	}
	return "opsview-panel.service"
}

func (e *Engine) checkPanelService(ctx context.Context, service, config, data string) error {
	if !panelUnitName.MatchString(service) {
		return errors.New("面板服务单元名称无效")
	}
	start, err := output(ctx, "systemctl", "show", service, "--property=ExecStart", "--value")
	if err != nil {
		return err
	}
	for flag, want := range map[string]string{"--config": config, "--data": data, "--socket": e.socketPath} {
		if want != "" && !slices.ContainsFunc(strings.Split(start, " ; "), func(line string) bool {
			return strings.HasPrefix(line, "argv[]=") && strings.Contains(line+" ", " "+flag+" "+want+" ")
		}) {
			return errors.New("面板服务启动配置与当前执行器不匹配")
		}
	}
	if strings.Contains(start, " --listen") || strings.Contains(start, " --dev") {
		return errors.New("自定义 systemd 启动命令与运行配置管理不兼容")
	}
	return nil
}

func (e *Engine) pendingPath() string { return filepath.Join(e.Root, "panel-pending.json") }
func (e *Engine) loadPending() (pendingPanel, error) {
	var p pendingPanel
	b, err := os.ReadFile(e.pendingPath())
	if err == nil {
		err = json.Unmarshal(b, &p)
	}
	return p, err
}
func (e *Engine) savePending(p pendingPanel) error {
	b, _ := json.Marshal(p)
	return security.WriteAtomic(e.pendingPath(), b, 0600)
}
func (e *Engine) panelRuntime(ctx context.Context, op model.Operation, log func(string)) (model.Config, error) {
	if op.Name == "system.panel-confirm" || op.Name == "system.panel-delete-certificate" {
		e.dnsOrderMu.Lock()
		defer e.dnsOrderMu.Unlock()
		e.siteMu.Lock()
		defer e.siteMu.Unlock()
	}
	e.firewallMu.Lock()
	defer e.firewallMu.Unlock()
	e.runtimeMu.Lock()
	defer e.runtimeMu.Unlock()
	unlock, lockErr := runtimeconfig.Lock(e.panelConfigPath())
	if lockErr != nil {
		return nil, lockErr
	}
	defer unlock()
	switch op.Name {
	case "system.panel-status":
		cfg, err := runtimeconfig.Load(e.panelConfigPath())
		return model.Config{"config": cfg, "certificate": e.panelCertificateInfo(), "url": cfg.URL(cfg.PublicHost), "pending": func() bool { _, er := e.loadPending(); return er == nil }()}, err
	case "system.panel-confirm":
		p, err := e.loadPending()
		if err != nil {
			return nil, errors.New("没有待确认的设置")
		}
		if time.Now().Unix() > p.Deadline || subtle.ConstantTimeCompare([]byte(p.TokenHash), []byte(security.Hash(op.Params.String("token")))) != 1 {
			return nil, errors.New("确认凭证无效或已超时")
		}
		result := model.Config{"confirmed": true, "deletedCertificateId": p.DeleteCertificateID}
		if p.DeleteCertificateID != "" {
			if !p.Restarted {
				return nil, errors.New("请等待面板切换到新协议")
			}
			if err := e.confirmPanelCertificateDeletion(ctx, p, log); err != nil {
				return nil, err
			}
			if err := e.finishPanelCertificateDeletion(ctx, p, log); err != nil {
				return nil, err
			}
			if p.DeleteRequestID != "" {
				var receipt model.Config
				receiptID := certificateDeletionResultID(p.DeleteRequestID, "", p.DeleteRevision)
				if err := e.readCertificateRecord(certificateDeletionResults, receiptID, &receipt); err == nil {
					result["certificateDeletion"] = map[string]any(receipt)
				}
			}
		}
		return result, os.Remove(e.pendingPath())
	case "system.panel-apply", "system.panel-delete-certificate":
		if err := e.ensureFirewallIdle(); err != nil {
			return nil, err
		}

		if _, err := e.loadPending(); err == nil {
			return nil, errors.New("已有访问设置等待确认，请先确认或等待回退")
		}
		if !op.Params.Bool("confirmedImpact") {
			return nil, errors.New("需要确认协议、端口及访问限制的影响")
		}
		old, err := runtimeconfig.Load(e.panelConfigPath())
		if err != nil {
			return nil, err
		}
		next := old
		raw, _ := json.Marshal(op.Params["config"])
		if err = json.Unmarshal(raw, &next); err != nil {
			return nil, err
		}
		if err = next.Validate(); err != nil {
			return nil, err
		}
		if next.Port != old.Port || next.ListenHost != old.ListenHost {
			l, er := net.Listen("tcp", next.Address())
			if er != nil {
				return nil, errors.New("新端口已占用或监听地址不可用")
			}
			l.Close()
		}
		service := e.panelService()
		if e.PanelService == "" && op.Name == "system.panel-apply" {
			start, err := output(ctx, "systemctl", "show", service, "--property=ExecStart", "--value")
			if err != nil || !strings.Contains(start, "--config /etc/opsview/panel.json") || strings.Contains(start, "--listen") {
				return nil, errors.New("自定义 systemd 启动命令与运行配置管理不兼容")
			}
		} else if err := e.checkPanelService(ctx, service, e.panelConfigPath(), filepath.Dir(e.panelCertificatePath())); err != nil {
			return nil, err
		}
		token := security.ID() + security.ID()
		p := pendingPanel{Old: old, Next: next, TokenHash: security.Hash(token), Deadline: time.Now().Add(120 * time.Second).Unix(), RestartAt: time.Now().Add(3 * time.Second).Unix(), Service: service}
		if op.Name == "system.panel-delete-certificate" {
			id := op.Resource.ID
			plan, impact, err := e.planCertificateDeletion(id, false)
			if err != nil || !impact.Bool("panel") || impact.String("revision") != op.Params.String("revision") || impact.String("blocker") != "" {
				return nil, errors.New("面板证书或入口已变更，请重新预检")
			}
			p.Next = old
			p.Next.Protocol = "http"
			next = p.Next
			p.DeleteCertificateID, p.DeleteCertificateSHA = plan.PanelID, plan.Fingerprint
			p.DeleteRequestID, p.DeleteRevision = id, plan.Revision
		}
		if next.Port != old.Port {
			if fw := e.hostFirewall().Detect(ctx); fw.Backend == "firewalld" && fw.Enabled && fw.Compatible {
				p.UndoHost, err = e.prepareFirewalldAccess(ctx, []int{next.Port}, op.Params.String("source"))
				if err != nil {
					return nil, err
				}
				if err = e.savePending(p); err != nil {
					return nil, err
				}
				if err = e.applyHostAccess(ctx, p.UndoHost, false); err != nil {
					_ = e.applyHostAccess(ctx, p.UndoHost, true)
					_ = os.Remove(e.pendingPath())
					return nil, err
				}
			} else if runtimeconfig.CompatibleUFW() {
				source := op.Params.String("source")
				if net.ParseIP(source) == nil {
					if _, _, er := net.ParseCIDR(source); er != nil {
						return nil, errors.New("请填写新端口放行来源 IP/CIDR")
					}
				}
				added, er := output(ctx, "ufw", "show", "added")
				if er != nil {
					return nil, er
				}
				rule := []string{"allow", "from", source, "to", "any", "port", strconv.Itoa(next.Port), "proto", "tcp", "comment", "opsview-panel"}
				if !runtimeconfig.ExistingUFWRule(added, source, next.Port) {
					if er = run(ctx, log, "", nil, nil, "ufw", rule...); er != nil {
						return nil, er
					}
					p.UndoUFW = append([]string{"--force", "delete"}, rule...)
				}
			} else {
				log("未检测到兼容且启用的 UFW，请手动核对宿主机防火墙及云安全组")
			}
		}
		if err = e.savePending(p); err != nil {
			if len(p.UndoHost) > 0 {
				_ = e.applyHostAccess(ctx, p.UndoHost, true)
			}
			if len(p.UndoUFW) > 0 {
				_ = run(ctx, log, "", nil, nil, "ufw", p.UndoUFW...)
			}
			return nil, err
		}
		if err = runtimeconfig.Save(e.panelConfigPath(), next); err != nil {
			_ = os.Remove(e.pendingPath())
			if len(p.UndoHost) > 0 {
				_ = e.applyHostAccess(ctx, p.UndoHost, true)
			}
			if len(p.UndoUFW) > 0 {
				_ = run(ctx, log, "", nil, nil, "ufw", p.UndoUFW...)
			}
			return nil, err
		}
		host := next.PublicHost
		if next.AllowedHost != "" {
			host = next.AllowedHost
		}
		if host == "" {
			host = runtimeconfig.LocalHost()
		}
		log("运行配置已暂存，120 秒内通过新地址确认；旧防火墙规则保留")
		return model.Config{"url": next.URL(host), "confirmToken": token, "deadline": p.Deadline}, nil
	}
	return nil, errors.New("未知面板配置操作")
}
func (e *Engine) watchPanelRuntime(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			e.checkPanelRuntime(ctx)
		}
	}
}
func (e *Engine) checkPanelRuntime(ctx context.Context) {
	if _, err := os.Stat(e.pendingPath()); err != nil {
		return
	}
	e.dnsOrderMu.Lock()
	defer e.dnsOrderMu.Unlock()
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	e.firewallMu.Lock()
	defer e.firewallMu.Unlock()
	e.runtimeMu.Lock()
	defer e.runtimeMu.Unlock()
	unlock, lockErr := runtimeconfig.Lock(e.panelConfigPath())
	if lockErr != nil {
		return
	}
	defer unlock()
	p, err := e.loadPending()
	if err != nil {
		return
	}
	service := p.Service
	if service == "" {
		service = e.panelService()
	}
	if !panelUnitName.MatchString(service) {
		return
	}
	if p.DeleteConfirmed {
		if e.finishPanelCertificateDeletion(ctx, p, func(string) {}) == nil {
			_ = os.Remove(e.pendingPath())
		}
		return
	}
	if time.Now().Unix() > p.Deadline {
		if plan, err := e.pendingPanelCertificateDeletion(p); err == nil {
			if e.rollbackCertificateDeletion(ctx, plan, func(string) {}) != nil {
				return
			}
		} else if !os.IsNotExist(err) {
			return
		}
		if err = runtimeconfig.Save(e.panelConfigPath(), p.Old); err != nil {
			return
		}
		if err = systemctl(ctx, func(string) {}, "restart", service); err != nil {
			return
		}
		if len(p.UndoHost) > 0 {
			_ = e.applyHostAccess(ctx, p.UndoHost, true)
		}
		if len(p.UndoUFW) > 0 {
			_ = run(ctx, func(string) {}, "", nil, nil, "ufw", p.UndoUFW...)
		}
		_ = os.Remove(e.pendingPath())
		return
	}
	if !p.Restarted && time.Now().Unix() >= p.RestartAt {
		if err := systemctl(ctx, func(string) {}, "restart", service); err != nil {
			return
		}
		p.Restarted = true
		_ = e.savePending(p)
	}
}

func (e *Engine) pendingPanelCertificateDeletion(p pendingPanel) (certificateDeletion, error) {
	var plan certificateDeletion
	if p.DeleteRequestID == "" {
		return plan, os.ErrNotExist
	}
	if err := e.readCertificateRecord(certificateDeletionRecords, p.DeleteRequestID, &plan); err != nil {
		return plan, err
	}
	if plan.ID != p.DeleteRequestID || plan.PanelID != p.DeleteCertificateID || plan.Fingerprint != p.DeleteCertificateSHA || plan.Revision != p.DeleteRevision {
		return plan, errors.New("面板与网站的证书删除记录不一致")
	}
	return plan, nil
}

func (e *Engine) confirmPanelCertificateDeletion(ctx context.Context, p pendingPanel, log func(string)) error {
	if p.DeleteConfirmed {
		return nil
	}
	if p.DeleteRequestID == "" {
		p.DeleteConfirmed = true
		return e.savePending(p)
	}
	if plan, err := e.pendingPanelCertificateDeletion(p); err == nil {
		if err := e.rollbackCertificateDeletion(ctx, plan, log); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	plan, impact, err := e.planCertificateDeletion(p.DeleteRequestID, true)
	if err != nil || impact.String("blocker") != "" || plan.PanelID != p.DeleteCertificateID || plan.Revision != p.DeleteRevision {
		return errors.New("证书部署或订单状态已变更，面板将在确认期限结束后恢复 HTTPS")
	}
	if len(plan.SharedIDs) == 0 && len(plan.Sites) == 0 {
		p.DeleteConfirmed = true
		return e.savePending(p)
	}
	if err := e.prepareCertificateDeletion(ctx, &plan); err != nil {
		return err
	}
	if err := e.switchCertificateDeletion(ctx, plan, log); err != nil {
		return e.abortCertificateDeletion(plan, err, log)
	}
	p.DeleteConfirmed = true
	if err := e.savePending(p); err != nil {
		return e.abortCertificateDeletion(plan, err, log)
	}
	return nil
}

func (e *Engine) finishPanelCertificateDeletion(ctx context.Context, p pendingPanel, log func(string)) error {
	if err := e.removePanelCertificate(ctx, p); err != nil {
		return err
	}
	if plan, err := e.pendingPanelCertificateDeletion(p); err == nil {
		_, err = e.finishCertificateDeletion(plan, log)
		return err
	} else if !os.IsNotExist(err) {
		return err
	}
	return nil
}

// The confirmed HTTP entry is active before any key material is removed.
func (e *Engine) removePanelCertificate(ctx context.Context, p pendingPanel) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cfg, err := runtimeconfig.Load(e.panelConfigPath())
	if err != nil || cfg.Scheme() != "http" || cfg.Port != p.Next.Port || cfg.Entry != p.Next.Entry {
		return errors.New("面板 HTTP 入口未确认，保留原证书")
	}
	var record libraryCertificate
	if err := e.readCertificateRecord("library", p.DeleteCertificateID, &record); err == nil {
		if record.Owner != "panel" || record.Fingerprint != p.DeleteCertificateSHA {
			return errors.New("面板证书指纹已变更")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	data, err := os.ReadFile(e.panelCertificatePath())
	if err == nil {
		current, err := e.panelCertificateRecord(data)
		if err != nil || current.Fingerprint != p.DeleteCertificateSHA {
			return errors.New("实际面板证书已变更")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	for _, path := range []string{
		e.panelCertificatePath(), filepath.Join(e.Root, "panel-acme", "renewal.enc"),
		filepath.Join(e.Root, "panel-acme", "cert", "fullchain.pem"), filepath.Join(e.Root, "panel-acme", "cert", "key.pem"),
		e.certificatePath(manualDNSOrders, p.DeleteCertificateID),
		e.certificatePath("library", p.DeleteCertificateID),
	} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return os.RemoveAll(filepath.Join(e.Root, "certificates", "versions", p.DeleteCertificateID))
}
