package executor

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInterruptedProjectTree(t *testing.T) {
	stage, target := t.TempDir(), t.TempDir()
	for _, dir := range []string{stage, target} {
		if err := os.WriteFile(filepath.Join(dir, "index.htm"), []byte("first"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := verifyInstalledTree(stage, target); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(target, "index.htm")
	if err := os.WriteFile(file, []byte("other"), 0600); err != nil {
		t.Fatal(err)
	}
	if verifyInstalledTree(stage, target) == nil {
		t.Fatal("accepted conflicting bytes of the same size")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(stage, "index.htm"), file); err != nil {
		t.Fatal(err)
	}
	if verifyInstalledTree(stage, target) == nil {
		t.Fatal("accepted a link into the staging tree")
	}
}

// Reused pages must be backed up as independent files, but a link reaching
// outside the release set must keep the archive from being returned.
func TestProjectReleaseLinkAccounting(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "page")
	if err := os.WriteFile(file, []byte("cached page"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(file, filepath.Join(dir, "copy")); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	links := releaseLinks{}
	if links.include("uploads/page", st) == nil {
		t.Fatal("accepted linked upload")
	}
	if links.include("releases/one/page", st) != nil || len(links) == 0 {
		t.Fatal("unaccounted external link")
	}
	if links.include("releases/two/page", st) != nil || len(links) != 0 {
		t.Fatal("failed to account for reused page")
	}
}

func TestRecoverProjectPreviousAfterExchange(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires a root-owned Linux installation")
	}
	binary, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	digest := saasHash(binary)
	for _, withPrevious := range []bool{false, true} {
		bin := t.TempDir()
		if err := os.Chmod(bin, 0750); err != nil {
			t.Fatal(err)
		}
		if withPrevious {
			if err := os.Mkdir(filepath.Join(bin, "previous"), 0750); err != nil {
				t.Fatal(err)
			}
		}
		staging := filepath.Join(bin, "staging")
		if err := os.Mkdir(staging, 0750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(staging, "server"), binary, 0750); err != nil {
			t.Fatal(err)
		}
		if recoverProjectPrevious(bin, "server", saasHash(nil)) == nil {
			t.Fatal("promoted a mismatched binary")
		}
		if err := recoverProjectPrevious(bin, "server", digest); err != nil {
			t.Fatal(err)
		}
		if !validProjectBinary(filepath.Join(bin, "previous/server"), digest) {
			t.Fatal("missing rollback binary")
		}
	}
}
