package executor

import (
	"fmt"
	"os"
	"testing"
)

func TestSaaSManagedVersionBudget(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := root.Mkdir("versions", 0700); err != nil {
		t.Fatal(err)
	}
	addVersion := func(version int) {
		t.Helper()
		if err := root.Mkdir(fmt.Sprintf("versions/%064x", version), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for version := 0; version < saasManagedVersionLimit-1; version++ {
		addVersion(version)
	}
	const nextVersion = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	if err := saasLayoutBudget(root, nextVersion, saasManagedVersionLimit); err != nil {
		t.Fatalf("managed publication before the limit: %v", err)
	}
	if err := saasLayoutBudget(root, nextVersion, 8); err == nil {
		t.Fatal("legacy publication exceeded its version budget")
	}
	addVersion(saasManagedVersionLimit - 1)
	if err := saasLayoutBudget(root, nextVersion, saasManagedVersionLimit); err == nil {
		t.Fatal("managed publication exceeded its version budget")
	}
	if err := saasLayoutBudget(root, fmt.Sprintf("%064x", 0), saasManagedVersionLimit); err != nil {
		t.Fatalf("retry of an existing version at the limit: %v", err)
	}
}
