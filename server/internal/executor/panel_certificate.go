package executor

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/http01"
	standardlog "log"
	"net"
	"opsview/internal/dao"
	"opsview/internal/model"
	"opsview/internal/runtimeconfig"
	"opsview/internal/security"
	"os"
	"path/filepath"
	"time"
)

func (e *Engine) panelRenewalMetadata() (model.Config, error) {
	path := filepath.Join(e.Root, "panel-acme", "renewal.enc")
	encoded, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	data, err := e.Vault.Decrypt(string(encoded))
	if err != nil {
		return nil, err
	}
	var metadata model.Config
	err = json.Unmarshal(data, &metadata)
	return metadata, err
}

func (e *Engine) panelCertificate(ctx context.Context, p model.Config, log func(string)) (model.Config, error) {
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	if pending, err := e.loadPending(); err == nil && pending.DeleteCertificateID != "" {
		return nil, errors.New("面板证书删除待确认")
	}
	if p.Bool("renew") {
		saved, err := e.panelRenewalMetadata()
		if err != nil {
			return nil, errors.New("没有有效自动续期记录，请先通过面板申请证书")
		}
		for _, key := range []string{"host", "acceptTerms"} {
			if _, ok := p[key]; !ok {
				p[key] = saved[key]
			}
		}
	}
	if p.String("email") == "" {
		email, err := dao.ReadCertificateEmail(filepath.Dir(e.panelCertificatePath()))
		if err != nil {
			return nil, err
		}
		p["email"] = email
	}
	host := p.String("host")
	if !runtimeconfig.ValidHost(host) {
		return nil, errors.New("证书主机须为域名或公网 IPv4")
	}
	if !p.Bool("acceptTerms") {
		return nil, errors.New("申请前须明确同意 ACME 服务条款")
	}
	base := filepath.Join(e.Root, "panel-acme")
	if err := os.MkdirAll(base+"/cert", 0700); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(base+"/acme/.well-known/acme-challenge", 0755); err != nil {
		return nil, err
	}
	var provider challenge.Provider
	var cleanup func()
	for _, instance := range e.states() {
		if instance.Kind == "instance" && model.IsWebServer(instance.Config.String("software")) &&
			instance.Config.Int("port") == 80 && (instance.Status == "ready" || instance.Status == "running") {
			var err error
			provider, cleanup, err = e.managedHTTPProvider(ctx, []string{host}, log)
			if err != nil {
				return nil, err
			}
			break
		}
	}
	if cleanup != nil {
		defer cleanup()
	}
	if provider == nil {
		listener, err := net.Listen("tcp", ":80")
		if err != nil {
			return nil, errors.New("80 端口已被非受管服务占用，不能自动申请证书")
		}
		listener.Close()
		provider = http01.NewProviderServer("", "80")
	}
	r := model.Resource{Config: model.Config{"domains": host, "email": p.String("email"), "acceptACMETerms": true}}
	log("通过 HTTP-01 验证申请证书，必须从公网访问 TCP 80")
	stage, err := os.MkdirTemp(base, "issue-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(stage)
	if err = os.Mkdir(filepath.Join(stage, "cert"), 0700); err != nil {
		return nil, err
	}
	if err := e.issueCertificateProvider(ctx, r, stage, provider); err != nil {
		return nil, err
	}
	crt, err := os.ReadFile(stage + "/cert/fullchain.pem")
	if err != nil {
		return nil, err
	}
	key, err := os.ReadFile(stage + "/cert/key.pem")
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(crt, key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	if err = leaf.VerifyHostname(host); err != nil {
		return nil, err
	}
	if time.Now().Before(leaf.NotBefore) || time.Now().After(leaf.NotAfter) {
		return nil, errors.New("签发证书不在有效期内")
	}
	panelPath := e.panelCertificatePath()
	old, err := os.ReadFile(panelPath)
	if err != nil {
		return nil, err
	}
	if err := e.archivePanelCertificate(old); err != nil {
		return nil, fmt.Errorf("无法归档面板原证书：%w", err)
	}
	combined := append(append(crt, '\n'), key...)
	if err = writeOwnedAtomic(panelPath, combined, 0600); err != nil {
		return nil, err
	}
	metadata := model.Config{"host": host, "email": p.String("email"), "acceptTerms": true, "expires": leaf.NotAfter.UTC().Format(time.RFC3339), "notBefore": leaf.NotBefore.UTC().Format(time.RFC3339)}
	b, _ := json.Marshal(metadata)
	if err = security.WriteAtomic(base+"/renewal.enc", []byte(e.Vault.Encrypt(b)), 0600); err != nil {
		_ = writeOwnedAtomic(panelPath, old, 0600)
		return nil, err
	}
	if err := e.refreshPanelCertificateInventory(); err != nil {
		log("面板证书已更新，证书库等待下次同步")
	}
	return model.Config{"expires": leaf.NotAfter.UTC().Format(time.RFC3339), "host": host}, nil
}
func (e *Engine) watchCertificates(ctx context.Context) {
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			cfg, err := runtimeconfig.Load(e.panelConfigPath())
			if err != nil || cfg.Scheme() != "https" {
				continue
			}
			b, err := os.ReadFile(filepath.Join(e.Root, "panel-acme", "renewal.enc"))
			if err != nil {
				continue
			}
			b, err = e.Vault.Decrypt(string(b))
			if err != nil {
				continue
			}
			var p model.Config
			if json.Unmarshal(b, &p) != nil {
				continue
			}
			expires, err := time.Parse(time.RFC3339, p.String("expires"))
			if err != nil {
				continue
			}
			start, _ := time.Parse(time.RFC3339, p.String("notBefore"))
			threshold := expires.Sub(start) / 3
			if threshold > 30*24*time.Hour {
				threshold = 30 * 24 * time.Hour
			}
			if time.Until(expires) < threshold {
				_, _ = e.panelCertificate(ctx, model.Config{"renew": true}, func(string) {})
			}
		}
	}
}

func (e *Engine) panelCertificatePath() string {
	if e.PanelCertificatePath != "" {
		return e.PanelCertificatePath
	}
	return "/var/lib/opsview/panel/panel.pem"
}
func (e *Engine) panelCertificateInfo() model.Config {
	b, err := os.ReadFile(e.panelCertificatePath())
	if err != nil {
		return model.Config{"unavailable": "尚无可读取的证书"}
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return model.Config{"unavailable": "证书格式无效"}
	}
	crt, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return model.Config{"unavailable": "证书解析失败"}
	}
	_, renewalErr := os.Stat(filepath.Join(e.Root, "panel-acme", "renewal.enc"))
	return model.Config{"expires": crt.NotAfter.UTC().Format(time.RFC3339), "notBefore": crt.NotBefore.UTC().Format(time.RFC3339), "issuer": crt.Issuer.CommonName, "domains": crt.DNSNames, "selfSigned": crt.CheckSignatureFrom(crt) == nil, "autoRenew": renewalErr == nil}
}
func (e *Engine) uploadPanelCertificate(p model.Config) (model.Config, error) {
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	if pending, err := e.loadPending(); err == nil && pending.DeleteCertificateID != "" {
		return nil, errors.New("面板证书删除待确认")
	}
	cert, key := []byte(p.String("certificate")), []byte(p.String("privateKey"))
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, errors.New("证书和私钥不匹配")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	if time.Now().Before(leaf.NotBefore) || time.Now().After(leaf.NotAfter) {
		return nil, errors.New("证书不在有效期内")
	}
	cfg, err := runtimeconfig.Load(e.panelConfigPath())
	if err != nil {
		return nil, err
	}
	host := cfg.AllowedHost
	if host == "" {
		host = cfg.PublicHost
	}
	if host != "" {
		if err = leaf.VerifyHostname(host); err != nil {
			return nil, errors.New("证书未覆盖面板访问主机名")
		}
	}
	path := e.panelCertificatePath()
	old, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if err := e.archivePanelCertificate(old); err != nil {
		return nil, fmt.Errorf("无法归档面板原证书：%w", err)
	}
	if err = writeOwnedAtomic(path, append(append(cert, '\n'), key...), 0600); err != nil {
		return nil, err
	}
	renewal := filepath.Join(e.Root, "panel-acme", "renewal.enc")
	if err = os.Remove(renewal); err != nil && !os.IsNotExist(err) {
		_ = writeOwnedAtomic(path, old, 0600)
		return nil, errors.New("无法停止旧 ACME 续期，已恢复原证书")
	}
	if err := e.refreshPanelCertificateInventory(); err != nil {
		standardlog.Print("面板证书已更新，证书库等待下次同步")
	}
	return model.Config{"expires": leaf.NotAfter.UTC().Format(time.RFC3339), "autoRenew": false}, nil
}
