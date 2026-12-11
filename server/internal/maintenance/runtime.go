package maintenance

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"opsview/internal/dao"
	"opsview/internal/runtimeconfig"
	"opsview/internal/security"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// Runtime is the small deployment-script interface. Credentials enter only via stdin.
func Runtime(args []string) error {
	if len(args) == 0 {
		return errors.New("runtime-config: init | port | health-url | summary | check-overrides")
	}
	c, e := runtimeconfig.Load(runtimeconfig.Path)
	if e != nil {
		return e
	}
	switch args[0] {
	case "init":
		if os.Geteuid() != 0 {
			return errors.New("需要 root")
		}
		_, statErr := os.Stat(runtimeconfig.Path)
		c, e = initOptions(c, args[1:], os.IsNotExist(statErr))
		if e != nil {
			return e
		}
		if c.PublicHost == "" {
			host, err := runtimeconfig.DetectPublicHost(nil)
			if err != nil {
				fmt.Fprintln(os.Stderr, "公网 IP 获取失败，将使用本机地址；可用 ov info --public-host 修正。")
			} else {
				c.PublicHost = host
			}
		}
		return runtimeconfig.Save(runtimeconfig.Path, c)
	case "port":
		fmt.Println(c.Port)
	case "health-url":
		fmt.Println(c.LocalHealthURL())
	case "check-repair-overrides":
		return checkRepairOverrides()
	case "check-repair-data":
		return checkRepairData()
	case "check-overrides":
		return CheckOverrides()
	case "summary":
		var creds credentials
		if e = json.NewDecoder(io.LimitReader(os.Stdin, 4096)).Decode(&creds); e != nil {
			return e
		}
		host := c.PublicHost
		if host == "" {
			host = runtimeconfig.LocalHost()
			fmt.Println("公网 IP 获取失败，登录地址使用本机地址。")
		}
		fmt.Printf("\nOpsView 安装完成\n\n登录地址：%s\n本机地址：%s\n用户名：%s\n密码：%s\n\n密码仅显示一次，请立即保存。\n终端管理命令：ov\n请在防火墙和云安全组放行 TCP %d。\n出口 IP 检测不代表公网入站已经验证。\n", c.URL(host), c.URL(runtimeconfig.LocalHost()), creds.Username, creds.Password, c.Port)
		if c.Scheme() == "https" {
			fmt.Println("首次使用自签名 HTTPS 证书，请核对服务器地址。")
		}
	default:
		return errors.New("未知 runtime-config 操作")
	}
	return nil
}

// Only the install script selects the defaults for a fresh panel.
// Updates and repeated initialization preserve the existing settings.
func initOptions(c runtimeconfig.Config, args []string, fresh bool) (runtimeconfig.Config, error) {
	newInstall := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--new-install":
			newInstall = true
		case "--public-host":
			i++
			if i >= len(args) || !runtimeconfig.ValidHost(args[i]) {
				return c, errors.New("--public-host 须为域名或 IPv4")
			}
			c.PublicHost = args[i]
		default:
			return c, errors.New("用法：runtime-config init [--new-install] [--public-host 主机]")
		}
	}
	if newInstall && fresh {
		c.SaaSBoundPairing = true
		if c.Entry == "" {
			c.Entry = security.ID()
		}
		if c.PublicHost == "" || net.ParseIP(c.PublicHost) != nil {
			c.Protocol = "http"
		}
	}
	return c, c.Validate()
}

func checkRepairData() error {
	for _, path := range []string{runtimeconfig.Path, "/var/lib/opsview/panel/opsview.db", "/var/lib/opsview/panel/master.key", "/var/lib/opsview/managed/executor.key"} {
		st, err := os.Lstat(path)
		if err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
			return fmt.Errorf("缺少可用的标准版面板数据：%s", path)
		}
	}
	b, err := os.ReadFile("/var/lib/opsview/managed/executor.key")
	if err != nil {
		return err
	}
	if _, err = security.VaultFromKey(b); err != nil {
		return errors.New("执行器密钥损坏")
	}
	b, err = os.ReadFile("/var/lib/opsview/panel/master.key")
	if err != nil {
		return err
	}
	vault, err := security.VaultFromKey(b)
	if err != nil {
		return errors.New("面板密钥损坏")
	}
	// SQLite can create WAL sidecar files even on a read-only connection.
	// Check a private copy of the stopped panel's database as root.
	snapshot, err := os.MkdirTemp("", "opsview-repair-check-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(snapshot)
	const database = "opsview.db"
	for _, name := range []string{database, database + "-wal"} {
		src, err := os.Open(filepath.Join("/var/lib/opsview/panel", name))
		if name != database && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		dst, err := os.OpenFile(filepath.Join(snapshot, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			src.Close()
			return err
		}
		_, err = io.Copy(dst, src)
		src.Close()
		if err = errors.Join(err, dst.Close()); err != nil {
			return err
		}
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(snapshot, database)+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}
	defer db.Close()
	var result string
	if err = db.QueryRow("PRAGMA quick_check(1)").Scan(&result); err != nil || result != "ok" {
		return errors.New("面板数据库完整性检查失败")
	}
	var admin map[string]any
	if err := (&dao.Store{DB: db, Vault: vault}).Setting("admin", &admin); err != nil || admin["username"] == nil {
		return errors.New("无法使用现有密钥读取管理员记录")
	}
	return nil
}

func checkRepairOverrides() error {
	for _, unit := range []string{panelUnit, executorUnit} {
		b, err := exec.Command("systemctl", "show", unit, "--property=LoadState,FragmentPath,DropInPaths,ExecStart").Output()
		if err != nil && !strings.Contains(string(b), "LoadState=not-found") {
			return fmt.Errorf("无法确认服务单元归属：%s", unit)
		}
		properties := map[string]string{}
		for _, line := range strings.Split(string(b), "\n") {
			key, value, found := strings.Cut(line, "=")
			if found {
				properties[key] = value
			}
		}
		if path := properties["FragmentPath"]; path != "" && path != "/etc/systemd/system/"+unit {
			return fmt.Errorf("现有服务使用非标准单元路径：%s", path)
		}
		if execStart := properties["ExecStart"]; execStart != "" {
			expected := "/opt/opsview/bin/opsview-executor "
			if unit == panelUnit {
				expected = "/opt/opsview/bin/opsview serve --config /etc/opsview/panel.json"
			}
			if !strings.Contains(execStart, expected) {
				return fmt.Errorf("现有启动命令不属于标准安装：%s", unit)
			}
		}
		paths := strings.Fields(properties["DropInPaths"])
		local, err := filepath.Glob("/etc/systemd/system/" + unit + ".d/*.conf")
		if err != nil {
			return err
		}
		for _, path := range append(paths, local...) {
			content, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if regexp.MustCompile(`(?m)^\s*ExecStart\s*=`).Match(content) {
				return fmt.Errorf("systemd 启动覆盖与标准安装冲突：%s", path)
			}
		}
	}
	return nil
}
