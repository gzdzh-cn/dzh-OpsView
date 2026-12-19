package saasintegration

import (
	"strings"
	"testing"
)

func TestProjectMetricsScope(t *testing.T) {
	id := strings.Repeat("a", 32)
	client := access{Binding: id, Principal: "platform", ProvisionAutoEnroll: true, ReleaseOwnedSites: true, Scopes: []string{"metrics.read"}}
	call := ProjectCall{Site: id, Request: id, Principal: client.Principal, Binding: id}
	for _, op := range []string{"metrics-capabilities", "metrics-system", "metrics-projects", "metrics-sites"} {
		call.Action = op
		if !call.permitted(client) {
			t.Fatalf("scope rejected: %s", op)
		}
		different := client
		different.Binding = strings.Repeat("b", 32)
		if call.permitted(different) {
			t.Fatalf("wrong binding accepted: %s", op)
		}
		legacy := client
		legacy.Scopes = []string{"site.read", "node.read", "release.write"}
		if call.permitted(legacy) {
			t.Fatalf("legacy scope accepted: %s", op)
		}
	}
	for _, op := range []string{"install", "sync", "restart", "files", "logs", "status", "metrics-write"} {
		call.Action = op
		if call.permitted(client) {
			t.Fatalf("unexpected access: %s", op)
		}
	}
}
