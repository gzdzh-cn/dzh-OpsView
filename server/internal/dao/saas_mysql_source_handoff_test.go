package dao

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
	"opsview/internal/security"
)

func TestMySQLSourceHandoffKeepsVerifiedBindingAndDistinctProof(t *testing.T) {
	ctx := t.Context()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.DB.Close() })
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	stmt := func(q string, args ...any) {
		t.Helper()
		_, err := s.DB.Exec(q, args...)
		must(err)
	}
	key := api.ActivationKey{Node: security.ID(), Principal: security.ID(), Site: security.ID(), Request: security.ID()}
	instance, installed, recycle, target, targetRequest := security.ID(), security.ID(), security.ID(), security.ID(), security.ID()
	name, user := api.ProvisionDatabaseNames(key.Site)
	db := model.Resource{Kind: "database", Name: name, Status: "ready", Config: model.Config{
		"instanceId": instance, "username": user, "managedAccount": true, "source": "127.0.0.1",
		"saasMySQLMessages": true, "password": security.ID() + security.ID(),
	}}
	must(s.Create(&db))
	digest := strings.Repeat("a", 64)
	site := model.Resource{Kind: "site", Name: "source.example.invalid", Status: "ready", Config: model.Config{
		"instanceId": security.ID(), "databaseId": db.ID, "saasMySQLMessages": true,
		"domains": "source.example.invalid", "tls": true, "configHash": digest, "saasManagedRevision": installed,
		"saasPolicyMode": "disabled", "saasPolicyVersion": 2, "saasPolicyDigest": digest,
	}}
	must(s.Create(&site))
	provision, provisionTask, activeTask, recycleTask := security.ID(), security.ID(), security.ID(), security.ID()
	for task, operation := range map[string]string{provisionTask: "site.saas-prepare", activeTask: saasActivationOperation, recycleTask: saasSiteRecycleOperation} {
		stmt(`INSERT INTO tasks VALUES(?,?,?,'succeeded','',?,?,?)`, task, site.ID, operation, s.encode(model.Operation{}), Now(), Now())
	}
	stmt(`INSERT INTO saas_provisions VALUES(?,?,?,?,?,?,?,?,1,1,1)`, key.Node, key.Principal, key.Site, provision, "", site.Name, site.ID, provisionTask)
	stmt(`INSERT INTO site_provisions VALUES(?,?,?,?)`, site.ID, db.ID, Now(), s.encode(model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": provision, "saasMySQL": instance,
	}))
	stmt(`INSERT INTO saas_activations VALUES(?,?,?,?,?,?,?,?,?,?,1)`, key.Node, key.Principal, key.Site, installed, site.ID, digest, activeTask, site.Revision, site.Revision, digest)
	base := api.SiteRecycleBaseline{Stopped: api.SitePolicySpec{ResourceVersion: site.Revision, PolicyVersion: 2, Installed: installed, Mode: "disabled"}, Manifest: digest}
	original, err := json.Marshal(api.SiteLifecycleSpec{SiteRecycleBaseline: base})
	must(err)
	stmt(`INSERT INTO saas_site_lifecycle_requests
 (node_id,principal,site_id,request_id,resource_id,task_id,operation,spec,started,archive_sha,archive_bytes,archive_created,ingress_sha)
 VALUES(?,?,?,?,?,?,?,?,1,?,120,?,?)`, key.Node, key.Principal, key.Site, recycle, site.ID, recycleTask, saasSiteRecycleOperation, string(original), digest, Now(), digest)
	stmt(`INSERT INTO saas_site_lifecycle_holds VALUES(?,?,?,?)`, site.ID, db.ID, recycleTask, recycleTask)
	spec := api.SiteLifecycleSpec{SiteRecycleBaseline: base, Recycle: recycle, Archive: digest, TargetNode: target, TargetRequest: targetRequest}
	const scope = api.SiteSourceHandoffScope
	if _, _, err := s.SiteLifecycleBaseline(ctx, key, site.ID, scope, spec); !errors.Is(err, api.ErrActivationConflict) {
		t.Fatalf("legacy source spec unexpectedly accepted a dedicated database: %v", err)
	}
	spec.SourceMySQL = api.MySQLHandoffSourceBinding{Database: db.ID, Instance: instance, Version: db.Revision, TargetInstance: security.ID(), Messages: true}
	bad := spec
	bad.SourceMySQL.Database = security.ID()
	if _, _, err := s.SiteLifecycleBaseline(ctx, key, site.ID, scope, bad); !errors.Is(err, api.ErrActivationConflict) {
		t.Fatalf("a different database was accepted: %v", err)
	}
	_, baseline, err := s.SiteLifecycleBaseline(ctx, key, site.ID, scope, spec)
	must(err)
	authorized := func() bool { return true }
	confirmation, err := s.IssueSiteLifecycleConfirmation(ctx, key, site.ID, scope, spec, baseline, authorized)
	must(err)
	bad = spec
	bad.SourceMySQL.TargetInstance = security.ID()
	grant := api.ProvisionGrant{Fingerprint: digest, Expires: time.Now().Add(time.Hour).Unix()}
	if _, err := s.SubmitSiteLifecycle(ctx, key, site.ID, scope, bad, confirmation.Confirmation, grant, "fixture", authorized); !errors.Is(err, api.ErrActivationConflict) {
		t.Fatalf("confirmation replayed for a different target instance: %v", err)
	}
	queued, err := s.SubmitSiteLifecycle(ctx, key, site.ID, scope, spec, confirmation.Confirmation, grant, "fixture", authorized)
	must(err)
	task, op, err := s.Claim()
	must(err)
	if task.ID != queued.Task || api.SourceMySQLBinding(op.Params) != spec.SourceMySQL || op.Params.String("saasSourceDatabaseName") != db.Name {
		t.Fatal("worker did not receive the exact database binding")
	}
	if err := fenceSaaSSiteLifecycle(ctx, s.DB, db.ID); !errors.Is(err, api.ErrActivationBusy) {
		t.Fatalf("database was not held during source handoff: %v", err)
	}
	if err := s.CompleteSiteLifecycle(ctx, key, task, op, scope, model.Config{"state": "sealed"}, authorized); !errors.Is(err, api.ErrActivationConflict) {
		t.Fatalf("completion accepted a receipt with no MySQL proof: %v", err)
	}
	claim := api.MySQLHandoffClaim{Format: api.MySQLHandoffFormat,
		HandoffClaim: api.HandoffClaim{SourceNode: key.Node, Site: key.Site, SourceRequest: key.Request, TargetNode: target, TargetRequest: targetRequest,
			Recycle: recycle, Archive: digest, Entrance: digest, SourceVersion: site.Revision, Release: installed, Manifest: digest,
			Payload: saasruntime.PortableSQLiteState{Format: 1, Site: key.Site, Bytes: 8, SHA256: digest}, SealedAt: Now()},
		Database: api.MySQLHandoffDatabase{Resource: db.ID, Instance: instance, Version: db.Revision, TargetServer: spec.SourceMySQL.TargetInstance,
			ServerUUID: "12345678-1234-1234-1234-123456789abc", Identity: digest, Content: digest, DumpSHA256: digest, DumpBytes: 14,
			Charset: "utf8mb4", Collation: "utf8mb4_unicode_ci", Privilege: "readwrite", Messages: true},
	}
	_, signer, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	proof, err := claim.Sign(signer)
	must(err)
	wire, err := json.Marshal(proof)
	must(err)
	must(s.CompleteSiteLifecycle(ctx, key, task, op, scope, model.Config{"state": "sealed", "mysql_attestation": string(wire)}, authorized))
	recorded, _, _, err := s.ReadSiteLifecycle(ctx, key, site.ID, scope)
	must(err)
	if recorded.State != "recorded" || recorded.SQLite != nil || recorded.MySQLAttestation == nil || *recorded.MySQLAttestation != proof {
		t.Fatalf("recorded proof was lost, changed or downgraded: %+v", recorded)
	}
	again, err := s.SubmitSiteLifecycle(ctx, key, site.ID, scope, spec, confirmation.Confirmation, grant, "fixture", authorized)
	must(err)
	if again.Task != queued.Task || again.State != "reconcile" || again.MySQLAttestation != nil {
		t.Fatalf("replay did not require a separate live readback: %+v", again)
	}
	stmt(`UPDATE resources SET revision=revision+1 WHERE id=?`, db.ID)
	if _, _, _, err := s.ReadSiteLifecycle(ctx, key, site.ID, scope); !errors.Is(err, api.ErrActivationConflict) {
		t.Fatalf("drifted database still returned the historical seal: %v", err)
	}
}
