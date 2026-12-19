package executor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"opsview/internal/logic"
	"opsview/internal/model"
	"opsview/internal/security"
	"os/exec"
	"strings"
	"time"
)

// Distribution units have fixed names. Managed instances use opsview-instance-<id>.
func externalWebService(ctx context.Context) string {
	for _, name := range []string{"nginx", "caddy"} {
		state, err := output(ctx, "systemctl", "show", "-p", "ActiveState,UnitFileState", "--value", name+".service")
		if err != nil {
			continue
		}
		for _, line := range strings.Fields(state) {
			switch line {
			case "active", "activating", "reloading", "enabled", "enabled-runtime":
				return name
			}
		}
	}
	return ""
}

func (e *Engine) system(ctx context.Context, op model.Operation, log func(string)) (model.Config, error) {
	if op.Name == "system.site-runtime-users" {
		return e.siteRuntimeUsers()
	}
	if op.Name == "system.site-runtime-preview" {
		return e.siteRuntimePreview(ctx, op.Resource)
	}
	if strings.HasPrefix(op.Name, "system.ssh-") {
		return e.sshOperation(ctx, op, log)
	}
	if strings.HasPrefix(op.Name, "system.firewall-admin-") {
		return e.firewallAdmin(ctx, op, log)
	}
	if strings.HasPrefix(op.Name, "system.firewall-") {
		return e.firewallSystem(ctx, op, log)
	}
	if strings.HasPrefix(op.Name, "system.panel-region-") {
		return e.panelRegions(ctx, op, log)
	}
	if op.Name == "system.panel-client-certificate" {
		return e.issueClientCertificate(ctx)
	}
	if op.Name == "system.panel-certificate-upload" {
		return e.uploadPanelCertificate(op.Params)
	}
	if op.Name == "system.panel-certificate" {
		return e.panelCertificate(ctx, op.Params, log)
	}
	if strings.HasPrefix(op.Name, "system.panel-") {
		return e.panelRuntime(ctx, op, log)
	}
	switch op.Name {
	case "system.inspect":
		ports, _ := output(ctx, "ss", "-tulnp")
		firewall, fwerr := output(ctx, "ufw", "status", "verbose")
		if fwerr != nil {
			firewall = "UFW 不可用或尚未安装"
		}
		dockerRules, _ := output(ctx, "iptables", "-S", "DOCKER-USER")
		services, _ := output(ctx, "systemctl", "list-units", "--type=service", "--all", "--no-pager", "--plain")
		existing := []model.Config{}
		for _, s := range []string{"nginx", "caddy", "mysql", "postgresql", "docker", "node"} {
			path, err := exec.LookPath(s)
			if err == nil {
				existing = append(existing, model.Config{"name": s, "path": path, "managed": false})
			}
		}
		return model.Config{"externalWebService": externalWebService(ctx), "portItems": parseListeningPorts(ports), "serviceItems": parseSystemServices(services), "osRelease": readText("/etc/os-release"), "ports": ports, "firewall": firewall, "dockerRules": dockerRules, "services": services, "existing": existing, "externalRestrictions": "云厂商安全组需要在云控制台单独检查"}, nil
	case "system.logs":
		unit := op.Params.String("unit")
		if !logic.Name.MatchString(strings.TrimSuffix(unit, ".service")) {
			return nil, errors.New("服务名无效")
		}
		text, err := output(ctx, "journalctl", "-u", unit, "-n", "200", "--no-pager")
		return model.Config{"content": text}, err
	case "system.service":
		unit := op.Params.String("unit")
		if !strings.HasPrefix(unit, "opsview-") {
			return nil, errors.New("只允许控制 OpsView 管理的服务")
		}
		action := op.Params.String("action")
		if strings.HasPrefix(unit, "opsview-app-") {
			return nil, errors.New("应用进程功能已下线，旧服务保留")
		}
		if action != "start" && action != "stop" && action != "restart" {
			return nil, errors.New("服务操作无效")
		}
		return model.Config{}, systemctl(ctx, log, action, unit)
	case "system.reconcile":
		out := []model.Resource{}
		for _, r := range e.states() {
			r.Config = security.Redact(r.Config)
			out = append(out, r)
		}
		return model.Config{"resources": out}, nil
	case "system.start-docker":
		e.mu.Lock()
		defer e.mu.Unlock()
		dockerAPI.invalidate()
		state := dockerAPI.status(ctx)
		if state.String("status") == "ready" {
			return model.Config{}, nil
		}
		if state.String("status") != "stopped" {
			return nil, errors.New(state.String("reason"))
		}
		if err := systemctl(ctx, log, "start", "docker.service"); err != nil {
			return nil, fmt.Errorf("启动 Docker 服务失败：%w", err)
		}
		return verifyDockerStartup(ctx)
	case "system.install-docker":
		e.mu.Lock()
		defer e.mu.Unlock()
		if err := checkOS(); err != nil {
			return nil, err
		}
		dockerAPI.invalidate()
		state := dockerAPI.status(ctx)
		if state.String("status") != "not_installed" {
			return nil, fmt.Errorf("仅可在未安装 Docker 时执行安装：%s", state.String("reason"))
		}
		release := parseRelease(readText("/etc/os-release"))
		osID := release["ID"]
		codename := release["VERSION_CODENAME"]
		if osID != "ubuntu" && osID != "debian" || !logic.Name.MatchString(codename) {
			return nil, errors.New("系统发行标识无效")
		}
		log("下载 Docker 官方签名密钥并准备软件源")
		keyURL := "https://download.docker.com/linux/" + osID + "/gpg"
		req, err := http.NewRequestWithContext(ctx, "GET", keyURL, nil)
		if err != nil {
			return nil, err
		}
		res, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return nil, fmt.Errorf("Docker 签名密钥下载失败：%d", res.StatusCode)
		}
		var key bytes.Buffer
		if err = security.Copy(&key, res.Body, 64<<10); err != nil {
			return nil, fmt.Errorf("读取 Docker 签名密钥失败：%w", err)
		}
		if !bytes.HasPrefix(bytes.TrimSpace(key.Bytes()), []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----")) {
			return nil, errors.New("Docker 软件源返回的签名密钥格式无效")
		}
		// The executor's umask would make a directly created file unreadable
		// by _apt. Replace the managed source even after a failed earlier setup.
		keyPath := "/usr/share/keyrings/opsview-docker.asc"
		if err = security.WriteAtomic(keyPath, key.Bytes(), 0644); err != nil {
			return nil, fmt.Errorf("保存 Docker 签名密钥失败：%w", err)
		}
		source := fmt.Sprintf("Types: deb\nURIs: https://download.docker.com/linux/%s\nSuites: %s\nComponents: stable\nArchitectures: amd64\nSigned-By: %s\n", osID, codename, keyPath)
		if err = security.WriteAtomic("/etc/apt/sources.list.d/opsview-docker.sources", []byte(source), 0644); err != nil {
			return nil, err
		}
		if err = run(ctx, log, "", nil, nil, "apt-get", "update", "--error-on=any"); err != nil {
			return nil, fmt.Errorf("更新 Docker 软件包索引失败：%w", err)
		}
		if err = run(ctx, log, "", []string{"DEBIAN_FRONTEND=noninteractive"}, nil, "apt-get", "install", "-y", "docker-ce", "docker-ce-cli", "containerd.io", "docker-buildx-plugin", "docker-compose-plugin"); err != nil {
			return nil, fmt.Errorf("安装 Docker Engine 与 Compose 失败：%w", err)
		}
		if err = run(ctx, log, "", nil, nil, "systemctl", "enable", "--now", "docker.service"); err != nil {
			return nil, fmt.Errorf("安装后启动 Docker 服务失败：%w", err)
		}
		return verifyDockerStartup(ctx)
	}
	return nil, errors.New("系统操作无效")
}
func verifyDockerStartup(ctx context.Context) (model.Config, error) {
	probe, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	for {
		dockerAPI.invalidate()
		state := dockerAPI.status(probe)
		if state.String("status") == "ready" {
			if !state.Bool("composeAvailable") {
				return nil, errors.New("Docker API 已就绪，但无法读取 Compose 版本")
			}
			return state, nil
		}
		select {
		case <-probe.Done():
			return nil, fmt.Errorf("Docker Socket/API 核验失败：%s", state.String("reason"))
		case <-time.After(time.Second):
		}
	}
}

func parseRelease(s string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(s, "\n") {
		p := strings.SplitN(line, "=", 2)
		if len(p) == 2 {
			out[p[0]] = strings.Trim(p[1], "\"'")
		}
	}
	return out
}
func healthCheck(ctx context.Context, address string) error {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.User != nil {
		return errors.New("健康检查仅支持 http://127.0.0.1:<port>/path")
	}
	req, err := http.NewRequestWithContext(ctx, "GET", address, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 400 {
		return fmt.Errorf("应用健康检查返回 HTTP %d", res.StatusCode)
	}
	return nil
}
