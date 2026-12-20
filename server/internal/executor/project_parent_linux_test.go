package executor

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

func TestProjectParentTraversal(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("Linux root fixture required")
	}
	if _, err := exec.LookPath("setfacl"); err != nil {
		t.Skip("acl tools required")
	}
	base, err := os.MkdirTemp("", "project-parent-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(base)
	if err := os.Chmod(base, 0711); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(base, "tenant")
	if err := os.Mkdir(parent, 0750); err != nil {
		t.Fatal(err)
	}
	probe := filepath.Join(parent, "probe")
	if err := os.WriteFile(probe, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(probe, 0755); err != nil {
		t.Fatal(err)
	}
	run := func(uid uint32, name string, args ...string) error {
		c := exec.Command(name, args...)
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		return c.Run()
	}
	if run(995, probe) == nil {
		t.Fatal("old 0750 tenant should block the probe")
	}
	for _, uid := range []int{995, 996, 995} {
		if err := prepareProjectParent(t.Context(), parent, uid); err != nil {
			t.Fatal(err)
		}
	}
	for _, uid := range []uint32{995, 996, 33} {
		if err := run(uid, probe); err != nil {
			t.Fatal(uid, err)
		}
		if run(uid, "ls", parent) == nil || run(uid, "test", "-w", parent) == nil {
			t.Fatal("tenant listing or write allowed", uid)
		}
	}
	if run(997, probe) == nil {
		t.Fatal("unrelated account allowed")
	}
	if err := os.Chmod(parent, 0777); err != nil {
		t.Fatal(err)
	}
	if prepareProjectParent(t.Context(), parent, 995) == nil {
		t.Fatal("unsafe parent allowed")
	}
}

// Run in an isolated Linux root fixture with the original site executable.
func TestProjectResumeStagedProgram(t *testing.T) {
	fixture := os.Getenv("OPSVIEW_TEST_CMS_SITE")
	if fixture == "" || os.Geteuid() != 0 {
		t.Skip("requires an isolated Linux root fixture and a site executable")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(fixture)
	must(err)
	base, err := os.MkdirTemp("", "project-resume-")
	must(err)
	defer os.RemoveAll(base)
	must(os.Chmod(base, 0711))
	parent := filepath.Join(base, "tenant")
	must(os.Mkdir(parent, 0750))
	site := filepath.Join(parent, "site")
	must(os.Mkdir(site, 0700))
	s := saasService{UID: 995, GID: 995}
	must(os.Chown(site, 0, s.GID))
	must(os.Chmod(site, os.ModeSticky|os.ModeSetgid|0770))
	root, err := os.OpenRoot(site)
	must(err)
	defer root.Close()
	if err := s.installSiteExecutable(t.Context(), root, raw); !errors.Is(err, errProjectStartupProbe) || !errors.Is(err, os.ErrPermission) {
		t.Fatalf("expected permission failure at initial probe, got %v", err)
	}
	must(prepareProjectParent(t.Context(), parent, s.UID))
	must(s.installSiteExecutable(t.Context(), root, raw))
	_, err = root.Stat("site-state/bin/current/cms-site")
	must(err)
}
