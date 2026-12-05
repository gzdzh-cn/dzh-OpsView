package dao

import (
	"slices"
	"testing"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/security"
)

func TestSaaSSiteOperationsKeepReceiptsWithinOwner(t *testing.T) {
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.DB.Close()
	site := model.Resource{Kind: "site", Name: "site.example.invalid", Status: "ready"}
	other := model.Resource{Kind: "site", Name: "other.example.invalid", Status: "ready"}
	for _, resource := range []*model.Resource{&site, &other} {
		if err := store.Create(resource); err != nil {
			t.Fatal(err)
		}
	}
	key := saasintegration.SiteDiagnosticKey{Node: security.ID(), Principal: security.ID(), Site: security.ID(), Resource: site.ID}
	add := func(owner saasintegration.SiteDiagnosticKey, target string) string {
		t.Helper()
		request, task := security.ID(), security.ID()
		if _, err := store.DB.Exec(`INSERT INTO tasks(id,resource_id,operation,state,error,payload,created_at,updated_at)
 VALUES(?,?,?,'succeeded','private error','private data','2026-12-02T09:00:00Z','2026-12-02T10:00:00Z')`, task, target, saasActivationOperation); err != nil {
			t.Fatal(err)
		}
		if _, err := store.DB.Exec(`INSERT INTO saas_activations(node_id,principal,site_id,request_id,resource_id,payload_sha256,task_id,base_version,manifest_sha256)
 VALUES(?,?,?,?,?,?,?,1,'')`, owner.Node, owner.Principal, owner.Site, request, owner.Resource, "", task); err != nil {
			t.Fatal(err)
		}
		return request
	}
	var retained []string
	for range saasintegration.SiteOperationLimit + 1 {
		retained = append(retained, add(key, site.ID))
	}
	var foreign []string
	for _, owner := range []saasintegration.SiteDiagnosticKey{
		{Node: security.ID(), Principal: key.Principal, Site: key.Site, Resource: site.ID},
		{Node: key.Node, Principal: security.ID(), Site: key.Site, Resource: site.ID},
		{Node: key.Node, Principal: key.Principal, Site: security.ID(), Resource: site.ID},
		{Node: key.Node, Principal: key.Principal, Site: key.Site, Resource: other.ID},
	} {
		foreign = append(foreign, add(owner, owner.Resource))
	}
	foreign = append(foreign, add(key, other.ID))
	got, err := store.SaaSSiteOperations(t.Context(), key)
	if err != nil || len(got) != saasintegration.SiteOperationLimit {
		t.Fatalf("unexpected operation page size %d: %v", len(got), err)
	}
	for i, row := range got {
		if row.Request != retained[len(retained)-1-i] || slices.Contains(foreign, row.Request) ||
			row.Action != "publication" || row.State != "succeeded" {
			t.Fatalf("unexpected operation at position %d: %+v", i, row)
		}
	}
}
