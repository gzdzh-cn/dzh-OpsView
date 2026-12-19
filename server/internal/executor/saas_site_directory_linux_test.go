//go:build linux

package executor

import (
	"opsview/siteservice"
	"os"
	"testing"
)

func TestInstallSiteExecutable(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("requires executor ownership")
	}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	s := saasService{UID: os.Getuid(), GID: os.Getgid()}
	first := []byte("#!/bin/sh\nexit 0\n")
	next := []byte("#!/bin/sh\n# new version\nexit 0\n")
	install := func(body []byte) {
		t.Helper()
		if err := s.installSiteExecutable(t.Context(), root, body); err != nil {
			t.Fatal(err)
		}
	}
	install(first)
	original, err := root.Lstat(siteservice.Executable)
	if err != nil {
		t.Fatal(err)
	}
	install(first)
	current, err := root.Lstat(siteservice.Executable)
	if err != nil || !os.SameFile(original, current) {
		t.Fatal("content update replaced binary")
	}
	if err := s.installSiteExecutable(t.Context(), root, []byte("#!/bin/sh\nexit 1\n")); err == nil {
		t.Fatal("failed self check accepted")
	}
	install(next)
	for name, want := range map[string][]byte{siteservice.Executable: next, "site-state/bin/previous/cms-site": first} {
		got, err := root.ReadFile(name)
		if err != nil || string(got) != string(want) {
			t.Fatalf("wrong %s: %v", name, err)
		}
	}
	if err := root.Symlink("current", "site-state/bin/staging"); err != nil {
		t.Fatal(err)
	}
	if err := s.installSiteExecutable(t.Context(), root, first); err != errSaaSConflict {
		t.Fatalf("unexpected staging link result: %v", err)
	}
}
