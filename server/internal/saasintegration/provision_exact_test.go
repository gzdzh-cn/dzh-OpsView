package saasintegration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProvisionExactDomainDoesNotGrantOtherHostsOrSites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clients.json")
	const host = "one.sites.example.test"
	key := ProvisionKey{Node: strings.Repeat("a", 32), Principal: strings.Repeat("b", 32), Site: strings.Repeat("c", 32)}
	grant := ProvisionGrant{Fingerprint: strings.Repeat("d", 64), Expires: time.Now().Add(time.Minute).Unix()}
	policy := `{"node_id":"` + key.Node + `","clients":{"` + grant.Fingerprint + `":{"principal":"` + key.Principal +
		`","scopes":["site.provision"],"provision_sites":["` + key.Site + `"],"provision_exact_domains":["` + host + `"]}}}`
	if err := os.WriteFile(path, []byte(policy), 0600); err != nil {
		t.Fatal(err)
	}
	verify := func(site, domain string, want bool) {
		t.Helper()
		k := key
		k.Site = site
		if got := AuthorizeProvision(path, k, ProvisionSpec{Name: "Test", Domain: domain, Bytes: 1024}, grant); got != want {
			t.Fatalf("provision %s at %s: got %v, want %v", site, domain, got, want)
		}
	}
	verify(key.Site, host, true)
	verify(key.Site, "two.sites.example.test", false)
	verify(key.Site, "child."+host, false)
	verify(strings.Repeat("e", 32), host, false)
	legacy := strings.Replace(policy, "provision_exact_domains", "provision_domain_suffixes", 1)
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	verify(key.Site, host, false)
	verify(key.Site, "child."+host, true)
}
