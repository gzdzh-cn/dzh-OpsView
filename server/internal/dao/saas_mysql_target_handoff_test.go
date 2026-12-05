package dao

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
	"opsview/internal/security"
)

func TestMySQLTargetHandoffRequiresEmptyPreparationAndContentReceipt(t *testing.T) {
	ctx := t.Context()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB.Close()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	nginx := model.Resource{Kind: "instance", Name: "nginx", Status: "ready", Config: model.Config{"software": "nginx", "mode": "native", "port": 80}}
	mysql := model.Resource{Kind: "instance", Name: "mysql", Status: "ready", Config: model.Config{"software": "mysql", "mode": "native", "port": 3306}}
	must(s.Create(&nginx))
	must(s.Create(&mysql))
	key := api.ActivationKey{Node: security.ID(), Principal: security.ID(), Site: security.ID(), Request: security.ID()}
	owner := api.ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site, Request: key.Request}
	spec := api.ProvisionSpec{Domain: "mysql-target.example.invalid", Name: "MySQL target", Bytes: 100, MySQL: mysql.ID, MessageStorage: "mysql",
		RestoreMySQL: &api.MySQLHandoffPreparation{Charset: "utf8mb4", Collation: "utf8mb4_unicode_ci", Privilege: "readwrite"}}
	allow := func() bool { return true }
	authority := func(model.Config, int, string) (bool, bool) { return false, true }
	digest := strings.Repeat("a", 64)
	grant := api.ProvisionGrant{Fingerprint: digest, Expires: time.Now().Add(time.Hour).Unix()}
	token, _, err := s.IssueSaaSProvision(ctx, owner, spec, nginx.ID, nginx.Revision, mysql.Revision, allow)
	must(err)
	provision, err := s.SubmitSaaSProvision(ctx, owner, spec, token, grant, "fixture", allow, authority)
	must(err)
	task, op, err := s.Claim()
	must(err)
	if provision.Task != task.ID {
		t.Fatal("wrong provisioning task")
	}
	site, err := s.ValidateSaaSPrepare(ctx, task, op, authority)
	must(err)
	if site.Config.String("saasMySQLTargetRequest") != key.Request {
		t.Fatal("target preparation did not bind the original request")
	}
	db, err := s.ResourceContext(ctx, site.Config.String("databaseId"))
	must(err)
	db.Config["managedAccount"], db.Config["owner"] = true, db.Config.String("username")
	db.Status = "ready"
	must(s.Update(&db))
	site.Config["tls"], site.Config["configHash"] = true, digest
	must(s.CompleteSaaSPrepare(task.ID, site))
	site, err = s.ResourceContext(ctx, site.ID)
	must(err)
	request := api.ActivationSpec{ResourceVersion: site.Revision, Candidate: security.ID(), Manifest: digest}
	if _, err := s.SubmitSaaSActivation(ctx, key, request, site.ID, grant, "fixture", allow); !errors.Is(err, api.ErrActivationConflict) {
		t.Fatalf("ordinary activation could bypass an empty target database: %v", err)
	}
	claim := api.MySQLHandoffClaim{Format: api.MySQLHandoffFormat,
		HandoffClaim: api.HandoffClaim{SourceNode: security.ID(), Site: key.Site, SourceRequest: security.ID(), TargetNode: key.Node, TargetRequest: key.Request,
			Recycle: security.ID(), Archive: digest, Entrance: digest, SourceVersion: 4, Release: security.ID(), Manifest: digest,
			Payload: saasruntime.PortableSQLiteState{Format: 1, Site: key.Site, Bytes: 8, SHA256: digest}, SealedAt: Now()},
		Database: api.MySQLHandoffDatabase{Resource: security.ID(), Instance: security.ID(), Version: 1, TargetServer: mysql.ID,
			ServerUUID: "12345678-1234-1234-1234-123456789abc", Identity: digest, Content: digest, DumpSHA256: digest, DumpBytes: 14,
			Charset: spec.RestoreMySQL.Charset, Collation: spec.RestoreMySQL.Collation, Privilege: spec.RestoreMySQL.Privilege, Messages: true},
	}
	_, signer, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	proof, err := claim.Sign(signer)
	must(err)
	binding, err := s.TargetMySQLHandoffBinding(ctx, key, site.ID, site.Revision, proof)
	must(err)
	hold, err := s.ReserveTargetHandoff(ctx, key, binding, "fixture", allow)
	must(err)
	if err := fenceSaaSSiteLifecycle(ctx, s.DB, db.ID); !errors.Is(err, api.ErrActivationBusy) {
		t.Fatalf("target database was mutable while reserved: %v", err)
	}
	_, err = s.RecordTargetHandoff(ctx, key, binding, binding.Stage(), "fixture", allow)
	must(err)
	request.TargetHandoff, request.KeepDisabled = hold.Receipt, true
	job, err := s.SubmitSaaSActivation(ctx, key, request, site.ID, grant, "fixture", allow)
	must(err)
	task, op, err = s.Claim()
	must(err)
	if task.ID != job.Task {
		t.Fatal("wrong activation task")
	}
	must(s.ValidateSaaSActivation(ctx, task, op, key))
	for _, got := range [][]string{{hold.Receipt}, {hold.Receipt, strings.Repeat("b", 64)}} {
		if err := s.CompleteSaaSActivation(ctx, key, site.ID, job.Task, digest, digest, allow, got...); !errors.Is(err, api.ErrActivationConflict) {
			t.Fatalf("activation accepted a missing or incorrect MySQL content digest: %v", err)
		}
	}
	must(s.CompleteSaaSActivation(ctx, key, site.ID, job.Task, digest, digest, allow, hold.Receipt, proof.Database.Content))
	receipt, committed, err := s.TargetHandoff(ctx, key, site.ID)
	must(err)
	if receipt.State != "activated" || committed != binding {
		t.Fatal("the activation replaced the original target hold")
	}
}
