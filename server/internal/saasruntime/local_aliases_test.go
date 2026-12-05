package saasruntime

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLocalAliasesKeepCanonicalPolicyAndSameOriginForms(t *testing.T) {
	store, _ := messageStoreFixture(t)
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	const primary, alias = "site.example.test", "alias.example.test"
	r := &LocalRelease{root: root, store: store, messages: store, scheme: "https", manifest: strings.Repeat("d", 64),
		definition: Definition{Schema: 1, Site: fixtureSite, Release: fixtureRevision, Forms: map[string]FormDefinition{fixtureForm.Key(): fixtureForm}}}
	policy := LocalPolicy{Version: 1, Policy: AccessPolicy{Site: fixtureSite, Enabled: true, FormsEnabled: true,
		ContentEnabled: true, Expires: time.Now().Add(time.Hour), Authorities: []string{primary}}}
	grant := LocalAliases{Schema: 1, Site: fixtureSite, Primary: primary, Domains: []string{alias}}
	write := func(name string, data any) string {
		t.Helper()
		b, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p+".new", b, 0640); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(p+".new", p); err != nil {
			t.Fatal(err)
		}
		return hash(b)
	}
	primaryHash := write("policy.json", policy)
	call := func(method, host, path, origin string, want int) string {
		t.Helper()
		req := httptest.NewRequest(method, "https://"+host+path, strings.NewReader("{}"))
		req.Header.Set("X-OpsView-Visitor-IP", "192.0.2.11")
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		out := httptest.NewRecorder()
		r.ServeHTTP(out, req)
		if out.Code != want {
			t.Fatalf("%s %s: got %d want %d: %s", host, path, out.Code, want, out.Body.String())
		}
		return out.Body.String()
	}
	const permit, diagnostics = "/__opsview/permit", "/__opsview/diagnostics"
	const challenge = "/__site/forms/0/17/challenge"
	call("GET", primary, permit, "", 204)
	call("GET", alias, permit, "", 404)
	aliasHash := write(LocalAliasFile, grant)
	call("GET", alias, permit, "", 204)
	call("POST", alias, challenge, "https://"+alias, 200)
	call("POST", alias, challenge, "https://"+primary, 403)
	call("POST", primary, challenge, "https://"+alias, 403)
	call("GET", "different.example.test", "/", "", 421)
	var diag LocalDiagnostic
	err = json.Unmarshal([]byte(call("GET", primary, diagnostics, "", 200)), &diag)
	if err != nil || diag.PolicyDigest != primaryHash || diag.AliasDigest != aliasHash || diag.PolicyVersion != 1 || diag.Manifest != r.manifest {
		t.Fatalf("alias grant changed canonical policy or release: %+v %v", diag, err)
	}

	policy.Version++
	policy.Policy.Enabled = false
	write("policy.json", policy)
	for _, host := range []string{primary, alias} {
		call("GET", host, permit, "", 403)
		call("POST", host, challenge, "https://"+host, 403)
	}
	policy.Version++
	policy.Policy.Enabled = true
	write("policy.json", policy)
	invalid := grant
	invalid.Site = strings.Repeat("e", 32)
	write(LocalAliasFile, invalid)
	call("GET", alias, permit, "", 404)
	call("GET", primary, permit, "", 204)
	write(LocalAliasFile, grant)
	call("GET", alias, permit, "", 204)
	if err := os.Remove(filepath.Join(dir, LocalAliasFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("policy.json", filepath.Join(dir, LocalAliasFile)); err != nil {
		t.Fatal(err)
	}
	call("GET", alias, permit, "", 404)
	call("GET", primary, permit, "", 204)
}
