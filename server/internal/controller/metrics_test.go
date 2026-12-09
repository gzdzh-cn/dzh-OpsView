package controller

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestOverviewLinuxNetworkTotalsAvoidStackedInterfaces(t *testing.T) {
	root := t.TempDir()
	for _, path := range []string{"ens3/device", "ens4/device", "bond0/lower_ens3", "bond0/lower_ens4", "docker0/bridge", "veth0", "eth0", "tunl0"} {
		if err := os.MkdirAll(filepath.Join(root, path), 0755); err != nil {
			t.Fatal(err)
		}
	}
	names := []string{"ens3", "ens4", "bond0", "docker0", "veth0"}
	active := map[string]bool{"ens3": true, "bond0": true, "docker0": true, "veth0": true, "eth0": true}
	if got := overviewLinuxNetworkTotals(root, names, active); !slices.Equal(got, []string{"ens3", "ens4"}) {
		t.Fatalf("expected hardware counters without duplicate layers, got %v", got)
	}
	active["removed"] = true
	if got := overviewLinuxNetworkTotals(root, []string{"eth0", "docker0", "tunl0", "removed"}, active); !slices.Equal(got, []string{"eth0"}) {
		t.Fatalf("expected the available leaf for a virtual-only host, got %v", got)
	}
}
