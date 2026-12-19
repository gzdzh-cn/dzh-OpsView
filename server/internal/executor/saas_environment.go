package executor

import (
	"context"
	"fmt"
	"net"
	"opsview/internal/model"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

var inspectSitePackage func(*Engine, context.Context, model.Resource) model.Config

var listenerPID = regexp.MustCompile(`pid=([1-9][0-9]*)`)

func (e *Engine) saasEnvironmentProbe(ctx context.Context, ref model.Resource) (model.Config, error) {
	if runtime.GOOS != "linux" {
		return model.Config{"runtime": false}, nil
	}
	if !e.siteMu.TryLock() {
		return model.Config{"busy": true}, nil
	}
	defer e.siteMu.Unlock()
	if inspectSitePackage != nil {
		if result := inspectSitePackage(e, ctx, ref); result != nil {
			return result, nil
		}
	}
	data := model.Config{"runtime": saasDeploymentRuntimeAvailable(ctx)}
	var unit string
	if ref.ID != "" {
		if inst, err := e.load(ref.ID); err == nil && sameSaaSNativeWebRuntime(ref, inst) {
			unit = serviceName(inst)
		}
	}
	for _, port := range []int{80, 443} {
		state, err := saasEnvironmentPort(ctx, port, unit)
		if err != nil {
			return nil, err
		}
		data[strconv.Itoa(port)] = state
	}
	return data, nil
}

func saasEnvironmentPort(ctx context.Context, port int, owner string) (string, error) {
	out, err := output(ctx, "ss", "-H", "-ltnp", "sport = :"+strconv.Itoa(port))
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(out) == "" {
		// ss only reports listening sockets. Also detect bound sockets that
		// would prevent the upcoming service from opening its port.
		socket, err := net.Listen("tcp", ":"+strconv.Itoa(port))
		if err != nil {
			return "occupied", nil
		}
		_ = socket.Close()
		return "free", nil
	}
	if owner != "" {
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			pids := listenerPID.FindAllStringSubmatch(line, -1)
			if len(pids) == 0 {
				return "occupied", nil
			}
			for _, pid := range pids {
				group, err := os.ReadFile(fmt.Sprintf("/proc/%s/cgroup", pid[1]))
				if err != nil || !strings.Contains(string(group), "/"+owner+"\n") {
					return "occupied", nil
				}
			}
		}
		return "managed", nil
	}
	return "occupied", nil
}
