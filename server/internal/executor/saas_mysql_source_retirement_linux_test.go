//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"opsview/internal/dao"
	"opsview/internal/model"
	api "opsview/internal/saasintegration"
	"opsview/internal/security"
)

type mysqlSourceRetirementFixture struct {
	instance                   model.Resource
	targetNode, targetInstance string
	setGrant                   func(bool)
}

func sourceHandoffFixtureMode() bool {
	switch os.Getenv("OPSVIEW_SAAS_TEST_SOURCE_HANDOFF") {
	case "1", "mysql":
		return true
	default:
		return false
	}
}

func checkSaaSMySQLSourceRetirementFixture(t *testing.T, ctx context.Context, e *Engine, store *dao.Store, original model.Operation,
	recycled api.SiteLifecycleReceipt, neighborConfig, base string, visit func(string, int, bool) string, neighbor func(),
	send func(string, string, any, int, ...string) []byte, fixture *mysqlSourceRetirementFixture) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// The ordinary recycle fixture seeds a synthetic SQLite message (now
	// verified in the encrypted archive). MySQL owns the outbox for this
	// branch; only the SQLite counter belongs in the portable companion.
	companionPath := filepath.Join(e.Root, "saas-managed", original.Resource.ID, "state", "messages.sqlite")
	companion, err := sql.Open("sqlite", "file:"+companionPath+"?mode=rw")
	must(err)
	_, err = companion.ExecContext(ctx, "DELETE FROM outbox; DELETE FROM messages; PRAGMA wal_checkpoint(TRUNCATE);")
	must(err)
	must(companion.Close())
	db, err := store.ResourceContext(ctx, original.Resource.Config.String("databaseId"))
	must(err)
	must(e.dbRun(ctx, fixture.instance, db.Name, "CREATE TABLE handoff_fixture(id INT PRIMARY KEY, value VARBINARY(8)); INSERT INTO handoff_fixture VALUES(3,X'00FF');"))
	request, targetRequest := security.ID(), security.ID()
	route := base + "source-handoffs/" + request
	type input struct {
		api.SiteLifecycleSpec
		Confirmation string `json:"confirmation,omitempty"`
	}
	binding := api.MySQLHandoffSourceBinding{Database: db.ID, Instance: fixture.instance.ID, Version: db.Revision, TargetInstance: fixture.targetInstance, Messages: true}
	submit := input{SiteLifecycleSpec: api.SiteLifecycleSpec{SiteRecycleBaseline: recycled.SiteRecycleBaseline,
		Recycle: recycled.Request, Archive: recycled.Backup.SHA256, TargetNode: fixture.targetNode, TargetRequest: targetRequest,
		SourceMySQL: binding, HandoffDomains: recycled.DomainsSHA}}
	if recycled.DomainsSHA != "" {
		_, err := e.SaaSHandoffPublicKey()
		must(err)
		legacy := submit
		legacy.HandoffDomains = ""
		send("POST", route+"/preflight", legacy, 409)
		legacy.HandoffDomains = saasHash([]byte("wrong archived domain set"))
		send("POST", route+"/preflight", legacy, 403)
	}
	fixture.setGrant(false)
	send("POST", route+"/preflight", submit, 403)
	fixture.setGrant(true)
	foreign := submit
	foreign.SourceMySQL.TargetInstance = security.ID()
	send("POST", route+"/preflight", foreign, 403)
	foreign = submit
	foreign.TargetNode = security.ID()
	send("POST", route+"/preflight", foreign, 403)
	foreign = submit
	foreign.SourceMySQL = api.MySQLHandoffSourceBinding{}
	send("POST", route+"/preflight", foreign, 409)
	var confirmation api.SiteLifecycleConfirmation
	must(json.Unmarshal(send("POST", route+"/preflight", submit, 200), &confirmation))
	submit.Confirmation = confirmation.Confirmation
	var accepted, receipt api.SiteLifecycleReceipt
	must(json.Unmarshal(send("PUT", route, submit, 202), &accepted))
	poll := func(state string) {
		t.Helper()
		for deadline := time.Now().Add(25 * time.Second); time.Now().Before(deadline); {
			must(json.Unmarshal(send("GET", route, nil, 200), &receipt))
			if receipt.State == state && receipt.Task == accepted.Task {
				return
			}
			time.Sleep(75 * time.Millisecond)
		}
		task, _ := store.Task(accepted.Task)
		events, _ := store.Events(accepted.Task, 0)
		t.Fatalf("wanted %s from original task; got %s, task=%+v, events=%+v", state, receipt.State, task, events)
	}
	poll("interrupted")
	fixture.setGrant(false)
	send("GET", route, nil, 403)
	send("GET", route+"/download", nil, 403)
	send("POST", route+"/continue", nil, 403)
	send("POST", route+"/cancel", nil, 403)
	fixture.setGrant(true)
	send("POST", route+"/continue", nil, 202)
	poll("sealed")
	if receipt.SQLite != nil || receipt.MySQLAttestation == nil {
		t.Fatal("MySQL request did not return its distinct v2 seal")
	}
	proof := *receipt.MySQLAttestation
	signer, err := e.saasHandoffSigner()
	must(err)
	public := signer.Public().(ed25519.PublicKey)
	clear(signer)
	if !proof.Verify(public) || !binding.Matches(proof.Database) || proof.DomainsSHA != recycled.DomainsSHA {
		t.Fatal("source seal did not match the original MySQL binding")
	}
	download := send("GET", route+"/download", nil, 200)
	must(proof.ReceiveMySQLHandoffPayload(ctx, public, bytes.NewReader(download), io.Discard, io.Discard))
	fixture.setGrant(false)
	send("GET", route+"/download", nil, 403)
	fixture.setGrant(true)
	observeDB := func() saasMySQLRecycleObservation {
		t.Helper()
		out, err := e.saasMySQLObserveRecycle(ctx, fixture.instance, db, proof.Site)
		must(err)
		if !out.Present || !out.Locked {
			t.Fatal("original MySQL database did not remain present and write fenced")
		}
		return out
	}
	before := observeDB()

	retirement := api.SourceRetirementSpec{TargetNode: proof.TargetNode, TargetRequest: proof.TargetRequest, TargetTask: security.ID(),
		TargetHold: security.ID(), TargetVersion: 4, AccessMode: "disabled", TargetPolicy: 1,
		Manifest: proof.Manifest, Payload: proof.Payload.SHA256, MySQLContent: proof.Database.Content}
	path := route + "/retirement"
	var targetSign ed25519.PrivateKey
	var live api.TargetDomainRuntimeAttestation
	var retirementInput any = retirement
	if recycled.DomainsSHA != "" {
		send("PUT", path, retirement, 409)
		path = route + "/domain-retirement"
		targetPublic, key, err := ed25519.GenerateKey(nil)
		must(err)
		targetSign = key
		defer clear(targetSign)
		peers := filepath.Join(e.Root, saasHandoffPeerDirectory)
		if err := os.Mkdir(peers, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			t.Fatal(err)
		}
		pin := filepath.Join(peers, proof.TargetNode+".pub")
		evidence := api.TargetDomainRuntimeEvidence{Source: proof.HandoffClaim, Task: retirement.TargetTask,
			Spec: api.TargetDomainRuntimeSpec{Version: retirement.TargetVersion, Payload: retirement.TargetHold, Manifest: retirement.Manifest},
			Proof: api.TargetDomainRuntimeProof{ConfigHash: saasHash([]byte("primary")), Ingress: saasHash([]byte("group")),
				Domains: proof.DomainsSHA, Certificates: saasHash([]byte("certificate set")), Revision: proof.TargetRequest,
				PolicyVersion: retirement.TargetPolicy, MySQLContent: retirement.MySQLContent}}
		live, err = evidence.Sign(targetSign, time.Now())
		must(err)
		send("GET", path, nil, 404)
		send("PUT", path, live, 409) // A signature alone cannot establish trust.
		must(os.WriteFile(pin, []byte(base64.RawURLEncoding.EncodeToString(targetPublic)), 0600))
		stale, err := evidence.Sign(targetSign, time.Now().Add(-6*time.Minute))
		must(err)
		send("PUT", path, stale, 400)
		bad := evidence
		bad.Source.Archive = saasHash([]byte("different original archive"))
		badLive, err := bad.Sign(targetSign, time.Now())
		must(err)
		send("PUT", path, badLive, 409)
		forged := live
		forged.Proof.PolicyVersion++
		send("PUT", path, forged, 409)
		send("GET", path, nil, 404)
		visit("/", 410, false)
		if observeDB() != before {
			t.Fatal("a refused target proof changed the fenced database")
		}
		retirement = api.DomainSourceRetirementSpec(evidence)
		retirementInput = live
	} else {
		bad := retirement
		bad.MySQLContent, bad.TargetPolicy = "", 0
		send("PUT", path, bad, 409)
	}
	fixture.setGrant(false)
	send("PUT", path, retirementInput, 403)
	fixture.setGrant(true)
	// Even a correct attestation cannot retire a source with operator-altered
	// business rows. The actual old HTTPS 410 must still be mounted.
	must(e.dbRun(ctx, fixture.instance, db.Name, "UPDATE handoff_fixture SET value=X'AAAA' WHERE id=3;"))
	send("PUT", path, retirementInput, 409)
	visit("/", 410, false)
	must(e.dbRun(ctx, fixture.instance, db.Name, "UPDATE handoff_fixture SET value=X'00FF' WHERE id=3;"))
	key := api.ActivationKey{Node: proof.SourceNode, Principal: original.Params.String("saasPrincipal"), Site: proof.Site, Request: proof.SourceRequest}
	_, operation, _, err := store.ReadSiteLifecycle(ctx, key, original.Resource.ID, api.SiteSourceHandoffScope)
	must(err)
	originalParams := maps.Clone(operation.Params)
	originalParams["saasNodeAddresses"] = original.Params["saasNodeAddresses"]
	originalParams["saasRetirePayload"], originalParams["saasRetireTargetTask"], originalParams["saasRetireTargetHold"] = retirement.Payload, retirement.TargetTask, retirement.TargetHold
	originalParams["saasRetireTargetVersion"], originalParams["saasRetireMySQLContent"], originalParams["saasRetireTargetPolicy"] = retirement.TargetVersion, retirement.MySQLContent, retirement.TargetPolicy
	if recycled.DomainsSHA != "" {
		aliases, err := store.SaaSSiteAliasRegistry(ctx, key, original.Resource.ID)
		must(err)
		originalParams["aliasPlan"] = aliases
		originalParams["saasRetireDomainAttestation"] = live
	}
	operation.Name, operation.Params = saasSourceHandoffRetire, originalParams
	interrupted, stop := context.WithCancel(ctx)
	_, err = e.Execute(interrupted, operation, func(line string) {
		if line == saasSourceRetirementUnmounted {
			stop()
		}
	})
	stop()
	if err == nil {
		t.Fatal("interruption incorrectly reported success")
	}
	ingress := filepath.Join(filepath.Dir(neighborConfig), original.Resource.ID+".conf")
	if _, err := os.Lstat(ingress); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("interruption must follow actual configuration removal", err)
	}
	var intermediate, adopted, confirmed api.SourceRetirementReceipt
	must(json.Unmarshal(send("GET", path, nil, 200), &intermediate))
	if intermediate.State != "reconcile" || intermediate.RetiredAt != "" || intermediate.SourceRetirementSpec != retirement {
		t.Fatal("removed file was accepted as worker drain")
	}
	if recycled.DomainsSHA != "" {
		changed := live.TargetDomainRuntimeEvidence
		changed.Proof.PolicyVersion++
		different, err := changed.Sign(targetSign, time.Now())
		must(err)
		send("PUT", path, different, 409)
		fresh, err := live.TargetDomainRuntimeEvidence.Sign(targetSign, time.Now())
		must(err)
		retirementInput = fresh
	}
	must(json.Unmarshal(send("PUT", path, retirementInput, 202), &adopted))
	if adopted.State != "recorded" || adopted.RetiredAt != "" || adopted.Live != nil {
		t.Fatal("retirement PUT was accepted as a readback")
	}
	must(json.Unmarshal(send("GET", path, nil, 200), &confirmed))
	if confirmed.State != "retired" || confirmed.RetiredAt == "" || confirmed.Archive != recycled.Backup.SHA256 ||
		confirmed.SourceRetirementSpec != retirement || observeDB() != before {
		t.Fatal("retirement did not preserve the original target, database fence and private archive")
	}
	if recycled.DomainsSHA != "" && (confirmed.Live == nil || !confirmed.Live.Verify(public, time.Now()) ||
		confirmed.Live.Domain != retirement.Domain || confirmed.Live.RetiredAt != confirmed.RetiredAt) {
		t.Fatal("source did not sign the live retirement of the MySQL domain group")
	}
	// Source archive bytes remain available to the original private
	// executor request. The public download still requires a live 410.
	var retained bytes.Buffer
	q := SaaSSourceHandoffDownload{Node: key.Node, Principal: key.Principal, Site: key.Site, Resource: original.Resource.ID,
		Request: key.Request, Target: proof.TargetNode, TargetRequest: proof.TargetRequest, Payload: proof.Payload, MySQL: &proof, DomainsSHA: proof.DomainsSHA}
	handler := httptest.NewRecorder()
	inputJSON, err := json.Marshal(q)
	must(err)
	e.handleSaaSSourceHandoffDownload(handler, httptest.NewRequest(http.MethodPost, saasSourceHandoffDownloadPath, bytes.NewReader(inputJSON)).WithContext(ctx))
	if handler.Code != http.StatusOK {
		t.Fatal("private source archive was not retained", handler.Code)
	}
	must(proof.ReceiveMySQLHandoffPayload(ctx, public, handler.Body, io.Discard, &retained))
	neighbor()
	t.Logf("verified MySQL source scope, signed two-part mTLS download, real HTTPS 410, retirement resume and unchanged neighboring ingress; domain group=%v", recycled.DomainsSHA != "")
}
