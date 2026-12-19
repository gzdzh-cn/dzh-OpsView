package executor

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// In a Kiri amd64 guest /proc/PID/exe identifies the translator. Match the
// actual executable mapping by device, inode, path and service cgroup as well.
func translatedProgram(proc, program, unit string) bool {
	if runtime.GOARCH != "amd64" || os.Getenv("OPSVIEW_KIRI_ROSETTA") != "1" {
		return false
	}
	exe, err := os.Readlink(filepath.Join(proc, "exe"))
	if err != nil || exe != "/run/rosetta/rosetta" {
		return false
	}
	group, err := os.ReadFile(filepath.Join(proc, "cgroup"))
	if err != nil || strings.TrimSpace(string(group)) != "0::/system.slice/"+unit+".service" {
		return false
	}
	st, err := os.Stat(program)
	if err != nil || !st.Mode().IsRegular() {
		return false
	}
	sys := st.Sys().(*syscall.Stat_t)
	device := fmt.Sprintf("%02x:%02x", unix.Major(uint64(sys.Dev)), unix.Minor(uint64(sys.Dev)))
	data, err := os.ReadFile(filepath.Join(proc, "maps"))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 6 && f[1] == "r-xp" && f[3] == device && f[4] == strconv.FormatUint(sys.Ino, 10) && f[5] == program {
			return true
		}
	}
	return false
}
