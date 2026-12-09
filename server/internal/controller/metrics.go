package controller

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/mem"
	gnet "github.com/shirou/gopsutil/v4/net"
)

func (c *Controller) overview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	cpuUsage, _ := cpu.PercentWithContext(ctx, 0, false)
	memory, _ := mem.VirtualMemoryWithContext(ctx)
	storage, _ := disk.UsageWithContext(ctx, "/")
	info, _ := host.InfoWithContext(ctx)
	network, _ := gnet.IOCountersWithContext(ctx, false)
	interfaces, netErr := gnet.IOCountersWithContext(ctx, true)
	devices, diskErr := disk.IOCountersWithContext(ctx)
	sampledAt := time.Now().UTC()
	resources, _ := c.App.Store.Resources("")
	counts := map[string]int{}
	for _, v := range resources {
		counts[v.Kind]++
	}
	tasks, _ := c.App.Store.VisibleTasks()
	failed := 0
	running := 0
	for _, t := range tasks {
		if t.State == "failed" || t.State == "interrupted" {
			failed++
		}
		if t.State == "queued" || t.State == "running" {
			running++
		}
	}
	usage := 0.0
	if len(cpuUsage) > 0 {
		usage = cpuUsage[0]
	}
	networkDevices := map[string]gnet.IOCountersStat{}
	activeLinks := map[string]bool{}
	if netErr == nil {
		links, err := net.Interfaces()
		netErr = err
		if err == nil {
			names := map[string]bool{}
			for _, link := range links {
				names[link.Name] = link.Flags&net.FlagLoopback == 0
				activeLinks[link.Name] = link.Flags&net.FlagUp != 0
			}
			for _, sample := range interfaces {
				if names[sample.Name] {
					networkDevices[sample.Name] = sample
				}
			}
		}
	}
	diskDevices := map[string]disk.IOCountersStat{}
	if diskErr == nil {
		for name, sample := range devices {
			if overviewDisk(name) {
				diskDevices[name] = sample
			}
		}
	}
	networkTotals := make([]string, 0, len(networkDevices))
	for name := range networkDevices {
		networkTotals = append(networkTotals, name)
	}
	if runtime.GOOS == "linux" {
		networkTotals = overviewLinuxNetworkTotals("/sys/class/net", networkTotals, activeLinks)
	}
	send(w, 200, map[string]any{"cpu": usage, "cpuCores": runtime.NumCPU(), "memory": memory, "disk": storage, "host": info, "network": network, "networkDevices": networkDevices, "networkSampleFailed": netErr != nil, "networkTotals": networkTotals, "diskDevices": diskDevices, "diskSampleFailed": diskErr != nil, "counts": counts, "runningTasks": running, "failedTasks": failed, "timestamp": sampledAt.Format(time.RFC3339Nano), "development": c.App.Development})
}

// Prefer the underlying hardware counters when software interfaces can count
// the same traffic again. A container may expose only an active virtual leaf.
func overviewLinuxNetworkTotals(root string, devices []string, activeLinks map[string]bool) []string {
	hardware, leaves := []string{}, []string{}
	for _, name := range devices {
		base := filepath.Join(root, name)
		if _, err := os.Stat(filepath.Join(base, "device")); err == nil {
			hardware = append(hardware, name)
			continue
		}
		if !activeLinks[name] {
			continue
		}
		entries, err := os.ReadDir(base)
		if err == nil && !slices.ContainsFunc(entries, func(entry os.DirEntry) bool {
			return strings.HasPrefix(entry.Name(), "lower_") || entry.Name() == "bridge"
		}) {
			leaves = append(leaves, name)
		}
	}
	if len(hardware) > 0 {
		return hardware
	}
	return leaves
}

func overviewDisk(name string) bool {
	if runtime.GOOS != "linux" {
		return true
	}
	base := filepath.Join("/sys/class/block", name)
	if _, err := os.Stat(filepath.Join(base, "partition")); !os.IsNotExist(err) {
		return false
	}
	target, err := filepath.EvalSymlinks(base)
	if err != nil || strings.HasPrefix(target, "/sys/devices/virtual/") {
		return false
	}
	slaves, err := os.ReadDir(filepath.Join(base, "slaves"))
	return err == nil && len(slaves) == 0
}
