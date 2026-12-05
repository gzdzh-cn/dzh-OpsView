package dao

import (
	"context"
	"testing"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
	"opsview/internal/security"
)

func TestDomainAdoptionMigrationPreservesLegacyAliasProvenance(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	site := model.Resource{Kind: "site", Name: "registered legacy alias", Config: model.Config{}}
	if err := s.Create(&site); err != nil {
		t.Fatal(err)
	}
	// Restore the actual pre-adoption table definition, then create an
	// ordinary alias with its original task provenance before upgrading.
	if _, err = s.DB.Exec("DROP TABLE saas_site_alias_bindings; DROP TABLE saas_target_handoff_domain_adoptions"); err != nil {
		t.Fatal(err)
	}
	if err = s.migrateV30(); err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec("PRAGMA user_version=38"); err != nil {
		t.Fatal(err)
	}
	key := api.ActivationKey{Node: security.ID(), Principal: security.ID(), Site: security.ID(), Request: security.ID()}
	now, task := Now(), security.ID()
	if _, err := s.DB.Exec(`INSERT INTO tasks(id,resource_id,operation,state,payload,created_at,updated_at)
 VALUES(?,?,?,'succeeded','{}',?,?)`, task, site.ID, saasSiteAliasOperation, now, now); err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec(`INSERT INTO saas_site_alias_requests
 (node_id,principal,request_id,site_id,resource_id,task_id,canonical_domain,base_version,active_revision,manifest_sha256,
 previous_domain,binding_version,domain,redirect_http,state,result_version,created_at,updated_at)
 VALUES(?,?,?,?,?,?,'canonical.example',2,'live','manifest','',0,'legacy.example',1,'applied',3,?,?)`,
		key.Node, key.Principal, key.Request, key.Site, site.ID, task, now, now); err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec(`INSERT INTO saas_site_alias_bindings
 (domain,resource_id,node_id,principal,site_id,request_id,version,redirect_http,certificate_sha256,certificate_not_after,ingress_sha256)
 VALUES('legacy.example',?,?,?,?,?,3,1,'leaf','expiry','ingress')`, site.ID, key.Node, key.Principal, key.Site, key.Request); err != nil {
		t.Fatal(err)
	}
	if err := s.DB.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB.Close()
	plan, err := s.SaaSSiteAliasRegistry(context.Background(), key, site.ID)
	if err != nil || plan.Generation != 3 || len(plan.Bindings) != 1 || plan.Bindings[0].Domain != "legacy.example" ||
		plan.Bindings[0].Version != 3 || !plan.Bindings[0].RedirectHTTP || plan.Bindings[0].CertificateHash != "leaf" {
		t.Fatalf("legacy alias changed during schema migration: %+v %v", plan, err)
	}
	var retained string
	if err := s.DB.QueryRow(`SELECT request_id FROM saas_site_alias_bindings
 WHERE domain='legacy.example' AND adoption_request_id IS NULL AND certificate_task_id IS NULL`).Scan(&retained); err != nil || retained != key.Request {
		t.Fatal("lost original alias request provenance", err, retained)
	}
	if _, err := s.DB.Exec("UPDATE saas_site_alias_bindings SET request_id=NULL WHERE domain='legacy.example'"); err == nil {
		t.Fatal("schema allowed an alias with no provenance")
	}
	if _, err := s.DB.Exec("UPDATE saas_site_alias_bindings SET adoption_request_id=?,certificate_task_id=? WHERE domain='legacy.example'", key.Request, security.ID()); err == nil {
		t.Fatal("schema allowed two provenance routes on one alias")
	}
}
