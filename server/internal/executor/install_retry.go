package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"opsview/internal/model"
)

func (e *Engine) archiveIncompleteInstallation(ctx context.Context, r model.Resource, base string, log func(string)) error {
	previous, err := e.load(r.ID)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	owned := err == nil && previous.Kind == "instance" &&
		previous.Config.String("software") == r.Config.String("software") &&
		previous.Config.String("version") == r.Config.String("version") &&
		previous.Config.String("mode") == "native" &&
		!previous.Installed() &&
		(previous.Config.Bool("installationIncomplete") || previous.Status == "installing")
	dir, dirErr := os.Lstat(base)
	unit := serviceName(r)
	unitPath := filepath.Join("/etc/systemd/system", unit)
	unitInfo, unitErr := os.Lstat(unitPath)
	if dirErr != nil && !errors.Is(dirErr, os.ErrNotExist) {
		return dirErr
	}
	if unitErr != nil && !errors.Is(unitErr, os.ErrNotExist) {
		return unitErr
	}
	if !owned && (err == nil || dirErr == nil || unitErr == nil) {
		return errors.New("存在无法确认归属的安装现场，请检查后重试")
	}
	if !owned {
		return nil
	}
	for _, other := range e.states() {
		for _, key := range []string{"instanceId", "phpInstanceId", "sessionRedisInstanceId", "targetId", "storageId"} {
			if other.ID != r.ID && other.Config.String(key) == r.ID {
				return errors.New("仍有关联资源，无法归档安装现场")
			}
		}
	}
	if dirErr == nil && (!dir.IsDir() || dir.Mode()&os.ModeSymlink != 0) {
		return errors.New("实例目录归属不明确，请检查后重试")
	}
	if unitErr == nil {
		if !unitInfo.Mode().IsRegular() || unitInfo.Size() > 64<<10 {
			return errors.New("无法安全归档实例的 systemd 单元")
		}
		content, err := os.ReadFile(unitPath)
		if err != nil || !strings.Contains(string(content), "\nDescription=OpsView instance "+r.ID+"\n") {
			return errors.New("现有 systemd 单元与原安装记录不匹配")
		}
	}
	if runtime.GOOS == "linux" && r.Config.String("software") != "nodejs" {
		state, err := output(ctx, "systemctl", "show", "--property=LoadState,ActiveState,FragmentPath", unit)
		missing := strings.Contains(state, "LoadState=not-found\n")
		if err != nil && !missing {
			return err
		}
		if !missing {
			if unitErr != nil || !strings.Contains(state, "FragmentPath="+unitPath+"\n") && !strings.HasSuffix(state, "FragmentPath="+unitPath) {
				return errors.New("实际 systemd 单元路径与原安装记录不符")
			}
			if err = systemctl(ctx, log, "stop", unit); err != nil {
				return err
			}
			if err = systemctl(ctx, log, "disable", unit); err != nil {
				return err
			}
			if active, err := output(ctx, "systemctl", "show", "--property=ActiveState", "--value", unit); err != nil || (strings.TrimSpace(active) != "inactive" && strings.TrimSpace(active) != "failed") {
				return errors.New("无法确认原服务已经停止")
			}
		}
	}
	if dirErr == nil || unitErr == nil {
		archive, err := os.MkdirTemp(e.Root, "failed-install-"+r.ID+"-")
		if err != nil {
			return err
		}
		if unitErr == nil {
			content, err := os.ReadFile(unitPath)
			if err != nil {
				return err
			}
			if err = os.WriteFile(filepath.Join(archive, unit), content, 0600); err != nil {
				return err
			}
			if err = os.Remove(unitPath); err != nil {
				return err
			}
			if err = run(ctx, log, "", nil, nil, "systemctl", "daemon-reload"); err != nil {
				return err
			}
		}
		if dirErr == nil {
			if err = os.Rename(base, filepath.Join(archive, "instance")); err != nil {
				return err
			}
		}
		log("原安装现场已归档：" + filepath.Base(archive))
	}
	return e.forget(r.ID)
}
