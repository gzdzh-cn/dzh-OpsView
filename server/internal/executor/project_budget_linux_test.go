package executor

import (
	"testing"
	"time"
)

func TestProjectBudgetIsolationAndExpiry(t *testing.T) {
	now := time.Now()
	n := nodeSample{Cores: 4, Memory: 8 << 30, Available: 5 << 30}
	b := nodeBudget{leases: map[string]nodeLease{}}
	take := func(site string) budgetReply { return b.issue(budgetRequest{Site: site, Action: "acquire"}, n, now) }
	first := take("a")
	if first.State != "managed" || len(first.Token) != 48 || first.Generation == "" || take("a").State != "busy" || take("b").State != "managed" || take("c").State != "busy" {
		t.Fatal("invalid node admission")
	}
	if b.issue(budgetRequest{Site: "b", Action: "release", Token: first.Token}, n, now).State != "denied" {
		t.Fatal("cross-site release")
	}
	now = now.Add(36 * time.Second)
	if take("a").Token == first.Token || b.issue(budgetRequest{Site: "a", Action: "renew", Token: first.Token}, n, now).State != "denied" {
		t.Fatal("stale lease renewal")
	}
	n.MemoryUsage = 93
	if take("b").State != "busy" || b.issue(budgetRequest{Site: "a", Action: "budget"}, n, now).State != "reclaim" {
		t.Fatal("critical pressure")
	}
	if (renderSample{State: "active", Budget: "local", Cache: "private data"}).valid() {
		t.Fatal("untrusted metrics")
	}
}
