package executor

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"opsview/internal/dao"
	"opsview/internal/logic"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/security"
	"opsview/internal/service"
)

func TestLiveSaaSMySQLPreflightAndDedicatedAccount(t *testing.T) {
	e, inst := liveDatabaseWithID(t, "mysql", "mysql:8.4.8", security.ID())
	ctx := context.Background()
	site := strings.Repeat("e", 32)
	name, account := saasintegration.ProvisionDatabaseNames(site)
	check := func(site, want string) {
		t.Helper()
		result, err := e.Execute(ctx, model.Operation{Name: "instance.saas-mysql-preflight", Resource: inst, Params: model.Config{"site": site}}, func(string) {})
		if err != nil || result.String("blocker") != want {
			t.Fatalf("wanted %q, got %v (%v)", want, result, err)
		}
	}
	check(site, "")
	db := model.Resource{ID: security.ID(), Kind: "database", Name: name, Config: model.Config{"username": account, "password": security.ID() + security.ID(), "source": "127.0.0.1", "instanceId": inst.ID, "encoding": "utf8mb4", "collation": "utf8mb4_unicode_ci"}}
	if _, err := e.Execute(ctx, model.Operation{Name: "database.create", Resource: db, Params: model.Config{"resume": true, "saasDedicatedSite": site}}, func(string) {}); err != nil {
		t.Fatal(err)
	}
	check(site, "MYSQL_NAME_CONFLICT")
	check(strings.Repeat("f", 32), "")
	other := model.Resource{ID: security.ID(), Kind: "database", Name: "independent_fixture", Config: model.Config{"username": "other_fixture", "password": security.ID() + security.ID(), "source": "127.0.0.1", "instanceId": inst.ID}}
	if _, err := e.Execute(ctx, model.Operation{Name: "database.create", Resource: other}, func(string) {}); err != nil {
		t.Fatal(err)
	}
	query := func(sql string) error {
		c := exec.CommandContext(ctx, "docker", "exec", "-e", "MYSQL_PWD", "opsview-"+inst.ID, "mysql", "--protocol=TCP", "-h127.0.0.1", "-P"+strconv.Itoa(inst.Config.Int("port")), "-u"+account, name, "-e", sql)
		c.Env = append(os.Environ(), "MYSQL_PWD="+db.Config.String("password"))
		return c.Run()
	}
	if err := query("CREATE TABLE proof (id INT PRIMARY KEY); INSERT INTO proof VALUES(1);"); err != nil {
		t.Fatal("dedicated account could not write", err)
	}
	if err := query("CREATE TABLE independent_fixture.wrong (id INT);"); err == nil {
		t.Fatal("dedicated account escaped its own schema")
	}
	// An underscore in a MySQL database-level GRANT must not match a
	// lookalike schema on the same already-provisioned instance.
	lookalike := strings.Replace(name, "_", "x", 1)
	if err := e.dbRun(ctx, inst, "", "CREATE DATABASE "+dbQuote(lookalike, false)+";"); err != nil {
		t.Fatal("could not create isolated sibling schema", err)
	}
	if err := query("CREATE TABLE " + dbQuote(lookalike, false) + ".wrong (id INT);"); err == nil {
		t.Fatal("literal SaaS grant matched another schema")
	}
	if _, err := e.Execute(ctx, model.Operation{Name: "database.create", Resource: db, Params: model.Config{"resume": true, "saasDedicatedSite": site}}, func(string) {}); err != nil {
		t.Fatal("existing schema did not reconcile", err)
	}
	if err := query("SELECT id FROM proof;"); err != nil {
		t.Fatal("retry did not preserve data", err)
	}
	stored, err := e.load(db.ID)
	if err != nil {
		t.Fatal(err)
	}
	params := model.Config{"saasNode": security.ID(), "saasPrincipal": security.ID(), "saasSite": site,
		"saasRequest": security.ID(), "expected": "readwrite", "level": "readonly"}
	stored.Revision = 2
	grantOp := model.Operation{Name: "dbadmin.saas-grant", Resource: stored, Params: params}
	executeGrant := func(op model.Operation, state string) model.Config {
		t.Helper()
		data, err := e.Execute(ctx, op, func(string) {})
		if err != nil || data.String("state") != state {
			t.Fatalf("dedicated grant operation did not settle as %s: %v (%v)", state, data, err)
		}
		return data
	}
	executeGrant(grantOp, "blocked")
	params["expected"] = "admin"
	data := executeGrant(grantOp, "ready")
	if data.String("privilege") != "readonly" || query("SELECT * FROM proof;") != nil || query("INSERT INTO proof VALUES(2);") == nil {
		t.Fatal("verified readonly grant did not constrain the actual account")
	}
	// Recreate the executor object to prove the original journal is enough
	// to reconcile a verified change without changing privileges again.
	restarted := &Engine{Root: e.Root, Vault: e.Vault}
	if same, err := restarted.Execute(ctx, grantOp, func(string) {}); err != nil || same.String("privilege") != "readonly" {
		t.Fatalf("could not reconcile the original grant request: %v (%v)", same, err)
	}
	params["level"] = "readwrite"
	if _, err := restarted.Execute(ctx, grantOp, func(string) {}); err == nil {
		t.Fatal("same grant request accepted different privileges")
	}
	params["saasRequest"], params["expected"] = security.ID(), "readonly"
	stop, cancel := context.WithCancel(ctx)
	defer cancel()
	if _, err := restarted.Execute(stop, grantOp, func(line string) {
		if line == "本站 MySQL 授权已撤销，准备写入新权限" {
			cancel()
		}
	}); !errors.Is(err, context.Canceled) || query("SELECT * FROM proof;") == nil {
		t.Fatal("interruption did not leave only the prepared grant and removed privileges", err)
	}
	data = executeGrant(grantOp, "ready")
	if data.String("privilege") != "readwrite" || query("INSERT INTO proof VALUES(2);") != nil || query("CREATE TABLE forbidden (id INT);") == nil {
		t.Fatal("verified readwrite grant did not constrain the actual account")
	}
	if query("SELECT * FROM "+dbQuote(lookalike, false)+".wrong;") == nil {
		t.Fatal("managed privilege update crossed its dedicated database")
	}

	// Exercise literal matching on a server with partial revokes enabled as
	// well. Only the disposable instance's runtime configuration is changed.
	if err := e.dbRun(ctx, inst, "", "SET GLOBAL partial_revokes=ON;"); err != nil {
		t.Fatal("could not enable partial revokes on fixture", err)
	}
	newSite := strings.Repeat("d", 32)
	newName, newUser := saasintegration.ProvisionDatabaseNames(newSite)
	otherMode := model.Resource{ID: security.ID(), Kind: "database", Name: newName, Config: model.Config{
		"username": newUser, "password": security.ID() + security.ID(), "source": "127.0.0.1", "instanceId": inst.ID,
	}}
	if _, err := e.Execute(ctx, model.Operation{Name: "database.create", Resource: otherMode, Params: model.Config{"saasDedicatedSite": newSite}}, func(string) {}); err != nil {
		t.Fatal("exact SaaS grant did not work with partial revokes enabled", err)
	}
	local, err := e.load(otherMode.ID)
	if err != nil {
		t.Fatal(err)
	}
	result, err := e.Execute(ctx, model.Operation{Name: "dbadmin.saas-connection", Resource: local, Params: model.Config{"saasSite": newSite}}, func(string) {})
	if err != nil || result.String("connection") != "verified" {
		t.Fatalf("exact SaaS grant was not verified with partial revokes enabled: %v (%v)", result, err)
	}
}

// Exercise the real application queue against isolated MySQL. The separate
// Linux acceptance test supplies the real Nginx side of the same queue.
func TestLiveSaaSProvisionQueueMySQL(t *testing.T) {
	e, mysql := liveDatabaseWithID(t, "mysql", "mysql:8.4.8", security.ID())
	panel := t.TempDir()
	store, err := dao.Open(panel)
	if err != nil {
		t.Fatal(err)
	}
	defer store.DB.Close()
	if err = store.Create(&mysql); err != nil {
		t.Fatal(err)
	}
	nginx := model.Resource{ID: security.ID(), Name: "nginx-admission-fixture", Status: "ready", Kind: "instance", Config: model.Config{"software": "nginx", "mode": "native", "port": 8000}}
	if err = store.Create(&nginx); err != nil {
		t.Fatal(err)
	}
	k := saasintegration.ProvisionKey{Node: security.ID(), Principal: security.ID(), Site: security.ID(), Request: security.ID()}
	serverCert, serverKey, ca, roots, client := saasTLSFixture(t, panel)
	grant := saasintegration.ProvisionGrant{Fingerprint: saasHash(client.Certificate[0]), Expires: time.Now().Add(10 * time.Minute).Unix()}
	spec := saasintegration.ProvisionSpec{Domain: "site.mysql.invalid", Name: "mysql fixture", Bytes: 2048, MySQL: mysql.ID}
	policy := filepath.Join(panel, "allowlist.json")
	writePolicy := func(read bool, mysqlID string, note ...bool) {
		t.Helper()
		scopes := []string{"node.read", "site.provision"}
		if read {
			scopes = append(scopes, saasintegration.DedicatedDatabaseReadScope, saasintegration.DatabaseGrantScope, saasintegration.DatabaseBackupScope)
			if len(note) < 2 || note[1] {
				scopes = append(scopes, saasintegration.DatabaseRotationScope)
			}
			if len(note) == 0 || note[0] {
				scopes = append(scopes, saasintegration.DatabaseNoteScope)
			}
		}
		raw, err := json.Marshal(map[string]any{"node_id": k.Node, "clients": map[string]any{grant.Fingerprint: map[string]any{
			"principal": k.Principal, "scopes": scopes, "provision_sites": []string{k.Site}, "provision_domain_suffixes": []string{"mysql.invalid"},
			"mysql_instances": []string{mysqlID},
		}}})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(policy+".next", raw, 0600); err != nil {
			t.Fatal(err)
		}
		if err = os.Rename(policy+".next", policy); err != nil {
			t.Fatal(err)
		}
	}
	writePolicy(true, mysql.ID)
	authorize := func() bool { return saasintegration.AuthorizeProvision(policy, k, spec, grant) }
	grantRequest, rotationRequest, earlyRotationRequest, backupRequest := security.ID(), security.ID(), security.ID(), security.ID()
	app := &logic.App{Store: store, Executor: &saasProvisionMockIngress{Executor: e, interruptGrant: grantRequest, interruptRotation: rotationRequest, earlyRotation: earlyRotationRequest, interruptBackup: backupRequest}, Root: e.Root}
	app.SetSaaSDatabaseGrantPolicy(policy)
	app.SetSaaSDatabaseRotationPolicy(policy)
	app.SetSaaSDatabaseBackupPolicy(policy)
	app.SetSaaSProvisionPolicy(policy)
	app.Start()
	defer app.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), 65*time.Second)
	defer cancel()
	// Let the existing startup inventory task release the MySQL instance lock.
	for {
		var active int
		if err = store.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM tasks WHERE state IN ('queued','running')`).Scan(&active); err != nil {
			t.Fatal(err)
		}
		if active == 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	mysql, err = store.Resource(mysql.ID)
	if err != nil {
		t.Fatal(err)
	}
	backend := &logic.SaaSProvision{Store: store, Executor: e, CheckLocal: func(context.Context, saasintegration.PreflightInput) (saasintegration.SitePreflight, error) {
		return saasintegration.SitePreflight{Nginx: nginx.ID, NginxRevision: nginx.Revision}, nil
	}}
	check, err := backend.Check(ctx, k, spec, false, authorize)
	if err != nil || check.Token == "" {
		t.Fatalf("database preflight failed: %+v %v", check, err)
	}
	receipt, err := backend.Submit(ctx, k, spec, check.Token, grant, "local-test", authorize)
	if err != nil {
		t.Fatal(err)
	}
	for {
		got, err := backend.Status(ctx, k)
		if err != nil {
			t.Fatal(err)
		}
		if got.State != "queued" && got.State != "running" {
			if got.State != "succeeded" || got.Task != receipt.Task || got.Reconcile {
				task, _ := store.Task(got.Task)
				t.Fatalf("unexpected MySQL completion: %+v %+v", got, task)
			}
			break
		}
		time.Sleep(120 * time.Millisecond)
	}
	siteID, err := backend.Resolve(ctx, k)
	if err != nil {
		t.Fatal(err)
	}
	site, err := store.Resource(siteID)
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Resource(site.Config.String("databaseId"))
	if err != nil {
		t.Fatal(err)
	}
	name, account := saasintegration.ProvisionDatabaseNames(k.Site)
	if db.Name != name || db.Status != "ready" || db.Config.String("username") != account {
		t.Fatal("database binding did not match site")
	}
	cmd := exec.CommandContext(ctx, "docker", "exec", "-e", "MYSQL_PWD", "opsview-"+mysql.ID, "mysql", "--protocol=TCP", "-h127.0.0.1", "-P"+strconv.Itoa(mysql.Config.Int("port")), "-u"+account, name, "-e", "SELECT 1;")
	cmd.Env = append(os.Environ(), "MYSQL_PWD="+db.Config.String("password"))
	if err = cmd.Run(); err != nil {
		t.Fatal("created database account cannot connect", err)
	}
	if repeated, err := backend.Submit(ctx, k, spec, check.Token, grant, "local-test", authorize); err != nil || repeated.Task != receipt.Task {
		t.Fatalf("retry did not reuse task: %+v %v", repeated, err)
	}
	listener, err := saasintegration.Open(saasintegration.Config{
		Address: "127.0.0.1:0", CertFile: serverCert, KeyFile: serverKey, ClientCA: ca, Allowlist: policy,
		EnableProvision: true, Provision: backend, EnableDatabaseRead: true, ReadDedicatedDatabase: app.ReadSaaSDedicatedDatabase,
		EnableDatabaseNotes: true, DatabaseNote: store.SaaSDedicatedDatabaseNote,
		EnableDatabaseGrants: true, DatabaseGrant: store.SaaSDedicatedDatabaseGrant,
		EnableDatabaseRotation: true, DatabaseRotation: store.SaaSDedicatedDatabaseRotation,
		EnableDatabaseBackup: true, DatabaseBackup: store.SaaSDedicatedDatabaseBackup,
		Describe: func(_ context.Context, instances []string) (saasintegration.Node, error) {
			return saasintegration.Node{MySQL: []saasintegration.Instance{{ID: instances[0], Status: "ready"}}}, nil
		},
		ReadManagedSite: func(ctx context.Context, id string) (*saasintegration.ManagedSite, error) {
			r, err := store.ResourceContext(ctx, id)
			if err != nil {
				return nil, err
			}
			return &saasintegration.ManagedSite{Domains: logic.SiteDomainNames(r.Config)}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = listener.Run() }()
	defer listener.Close()
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{client}, MinVersion: tls.VersionTLS13}}
	defer transport.CloseIdleConnections()
	machine := &http.Client{Transport: transport, Timeout: 7 * time.Second}
	send := func(method, route string, expected int, body ...string) []byte {
		t.Helper()
		var input io.Reader
		if len(body) != 0 {
			input = strings.NewReader(body[0])
		}
		req, err := http.NewRequestWithContext(ctx, method, "https://"+listener.Addr().String()+"/api/v1/integrations/saas/"+route, input)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("SaaS-Node-ID", k.Node)
		if input != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := machine.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != expected {
			t.Fatalf("%s %s returned %d (%v), expected %d", method, route, resp.StatusCode, err, expected)
		}
		if strings.Contains(string(data), db.Config.String("password")) || strings.Contains(string(data), mysql.Config.String("password")) ||
			strings.Contains(string(data), account) || strings.Contains(string(data), db.ID) {
			t.Fatal("database machine API returned private server details")
		}
		return data
	}
	route := "sites/" + k.Site + "/database"
	var node saasintegration.Node
	if err := json.Unmarshal(send("GET", "node", 200), &node); err != nil || !slices.Contains(node.Capabilities, saasintegration.DedicatedDatabaseReadScope) ||
		!slices.Contains(node.Capabilities, saasintegration.DatabaseNoteScope) || !slices.Contains(node.Capabilities, saasintegration.DatabaseGrantScope) || !slices.Contains(node.Capabilities, saasintegration.DatabaseRotationScope) ||
		!slices.Contains(node.Capabilities, saasintegration.DatabaseBackupScope) {
		t.Fatal("database capability was not advertised")
	}
	expectedNote, expectedPrivilege := "", "admin"
	read := func(route, connection string) {
		t.Helper()
		var out saasintegration.DedicatedDatabase
		if err := json.Unmarshal(send("GET", route, 200), &out); err != nil || out.Node != k.Node || out.Site != k.Site ||
			out.Instance != mysql.ID || out.Name != db.Name || out.Version != db.Revision || out.Engine != "mysql" || out.Connection != connection || out.Note != expectedNote ||
			(connection == "verified" && out.Privilege != expectedPrivilege) || (connection != "verified" && out.Privilege != "") {
			t.Fatalf("unexpected scoped database report: %+v (%v)", out, err)
		}
	}
	read(route, "")
	read(route+"/health", "verified")
	send("POST", route+"/health", 405)
	send("GET", "sites/"+security.ID()+"/database", 404)
	writePolicy(false, mysql.ID)
	send("GET", route, 403)
	writePolicy(true, security.ID())
	send("GET", route+"/health", 404)
	writePolicy(true, mysql.ID)
	if err := e.dbRun(ctx, mysql, "", "ALTER USER "+sqlLiteral(account)+"@'127.0.0.1' ACCOUNT LOCK;"); err != nil {
		t.Fatal("could not lock isolated database account", err)
	}
	read(route+"/health", "unavailable")
	if err := e.dbRun(ctx, mysql, "", "ALTER USER "+sqlLiteral(account)+"@'127.0.0.1' ACCOUNT UNLOCK;"); err != nil {
		t.Fatal("could not unlock isolated database account", err)
	}
	read(route+"/health", "verified")
	unscopedGrant := "GRANT SELECT ON *.* TO " + sqlLiteral(account) + "@'127.0.0.1';"
	if err := e.dbRun(ctx, mysql, "", unscopedGrant); err != nil {
		t.Fatal("could not add fixture grant drift", err)
	}
	send("GET", route+"/health", 409)
	if err := e.dbRun(ctx, mysql, "", "REVOKE SELECT ON *.* FROM "+sqlLiteral(account)+"@'127.0.0.1';"); err != nil {
		t.Fatal("could not restore fixture grant", err)
	}
	read(route+"/health", "verified")
	noteRoute := route + "/note-requests/" + security.ID()
	send("GET", noteRoute, 404)
	send("PUT", noteRoute, 400, `{"resource_version":2}`)
	noteBody := func(version int, note string) string {
		data, err := json.Marshal(saasintegration.DatabaseNoteSpec{Version: version, Note: &note})
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	expectedNote = "运营备注"
	patch := noteBody(db.Revision, expectedNote)
	writePolicy(true, mysql.ID, false)
	send("PUT", noteRoute, 403, patch)
	writePolicy(true, mysql.ID)
	original := send("PUT", noteRoute, 200, patch)
	var note saasintegration.DatabaseNoteReceipt
	if err := json.Unmarshal(original, &note); err != nil || note.BaseVersion != db.Revision || note.Version != db.Revision+1 {
		t.Fatalf("invalid database note receipt: %+v (%v)", note, err)
	}
	if duplicate := send("PUT", noteRoute, 200, patch); string(duplicate) != string(original) {
		t.Fatal("repeated database description update changed the receipt")
	}
	send("PUT", noteRoute, 409, noteBody(db.Revision, "different request content"))
	send("PUT", route+"/note-requests/"+security.ID(), 409, patch)
	db.Revision = note.Version
	read(route, "")
	read(route+"/health", "verified")
	expectedNote = ""
	send("PUT", route+"/note-requests/"+security.ID(), 200, noteBody(db.Revision, expectedNote))
	db.Revision++
	read(route, "")
	if historical := send("GET", noteRoute, 200); string(historical) != string(original) {
		t.Fatal("subsequent note change overwrote historical receipt")
	}
	var noteAudit int
	if err := store.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit WHERE action='saas.database.note' AND resource_id=?`, db.ID).Scan(&noteAudit); err != nil || noteAudit != 2 {
		t.Fatalf("note change and audit must be committed just once per request: %d %v", noteAudit, err)
	}

	grantPath := route + "/grant-requests/" + grantRequest
	grantJSON := func(spec saasintegration.DatabaseGrantSpec) string {
		data, err := json.Marshal(spec)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	specGrant := saasintegration.DatabaseGrantSpec{Version: db.Revision, Expected: "admin", Level: "readwrite"}
	grantBody := grantJSON(specGrant)
	send("GET", grantPath, 404)
	send("PUT", grantPath, 400, `{"resource_version":1,"privilege":"*"}`)
	var originalGrant saasintegration.DatabaseTaskReceipt
	if err := json.Unmarshal(send("PUT", grantPath, 202, grantBody), &originalGrant); err != nil {
		t.Fatal(err)
	}
	waitMutation := func(route, state string) saasintegration.DatabaseTaskReceipt {
		t.Helper()
		deadline := time.Now().Add(9 * time.Second)
		for {
			var got saasintegration.DatabaseTaskReceipt
			if err := json.Unmarshal(send("GET", route, 200), &got); err != nil {
				t.Fatal(err)
			}
			if got.State == state {
				return got
			}
			if time.Now().After(deadline) || got.State == "failed" || got.State == "succeeded" {
				events, _ := store.Events(got.Task, 0)
				t.Fatalf("database task did not reach %s: %+v %+v", state, got, events)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	interrupted := waitMutation(grantPath, "interrupted")
	expectedPrivilege = "readwrite"
	read(route+"/health", "verified")
	if interrupted.Task != originalGrant.Task || !interrupted.CanContinue || interrupted.Version != db.Revision {
		t.Fatalf("missing retained original grant task: %+v", interrupted)
	}
	send("POST", grantPath+"/cancel", 409)
	send("PUT", route+"/grant-requests/"+security.ID(), 409, grantBody)
	send("PUT", route+"/note-requests/"+security.ID(), 409, noteBody(db.Revision, "must wait for grant"))
	panelEdit, err := store.Resource(db.ID)
	if err != nil {
		t.Fatal(err)
	}
	panelEdit.Config["note"] = "blocked panel edit"
	if err := store.Update(&panelEdit); err == nil {
		t.Fatal("unresolved grant allowed a panel metadata update")
	}
	if _, err := store.Enqueue(model.Operation{Name: "dbadmin.recycle", Resource: panelEdit}); err == nil {
		t.Fatal("unresolved grant allowed a panel recycle")
	}
	if err := store.ApplyDatabaseResources([]model.Resource{panelEdit}); err != nil {
		t.Fatal(err)
	}
	read(route, "")
	send("PUT", grantPath, 202, grantBody)
	specGrant.Level = "readonly"
	send("PUT", grantPath, 409, grantJSON(specGrant))
	writePolicy(false, mysql.ID)
	send("POST", grantPath+"/continue", 403)
	writePolicy(true, mysql.ID)
	send("POST", grantPath+"/continue", 202)
	completed := waitMutation(grantPath, "succeeded")
	if completed.Task != originalGrant.Task || completed.Version != db.Revision+1 || completed.CanContinue {
		t.Fatalf("grant continuation did not commit the original request: %+v", completed)
	}
	db.Revision++
	read(route+"/health", "verified")
	// Actual MySQL baseline remains authoritative if a caller guesses a
	// stale privilege even when the requested resource revision is current.
	staleGrant := route + "/grant-requests/" + security.ID()
	send("PUT", staleGrant, 202, grantJSON(saasintegration.DatabaseGrantSpec{Version: db.Revision, Expected: "admin", Level: "readonly"}))
	if got := waitMutation(staleGrant, "failed"); got.Blocker != "DATABASE_GRANT_BASELINE_CHANGED" || got.Version != db.Revision {
		t.Fatalf("stale grant baseline did not fail safely: %+v", got)
	}
	read(route+"/health", "verified")

	rotationRoute := route + "/rotation-requests/" + rotationRequest
	rotationBody := fmt.Sprintf(`{"resource_version":%d}`, db.Revision)
	send("GET", rotationRoute, 404)
	send("PUT", rotationRoute, 400, `{"resource_version":2,"password":"must not accept input"}`)
	send("PUT", rotationRoute, 409, fmt.Sprintf(`{"resource_version":%d}`, db.Revision-1))
	writePolicy(true, mysql.ID, true, false)
	send("PUT", rotationRoute, 403, rotationBody)
	writePolicy(true, mysql.ID)
	send("PUT", rotationRoute, 202, rotationBody)
	rotating := waitMutation(rotationRoute, "interrupted")
	candidate, err := store.SaaSDatabaseRotationSecret(ctx, rotating.Task)
	if err != nil || len(candidate) != 64 || db.Config.String("password") == candidate {
		t.Fatal("one private candidate must be preserved for the original request")
	}
	var envelope string
	if err := store.DB.QueryRowContext(ctx, `SELECT payload FROM tasks WHERE id=?`, rotating.Task).Scan(&envelope); err != nil {
		t.Fatal(err)
	}
	plain, err := store.Vault.Decrypt(envelope)
	if err != nil || strings.Contains(string(plain), candidate) || strings.Contains(string(plain), db.Config.String("password")) {
		t.Fatal("password present in ordinary task payload")
	}
	for _, body := range [][]byte{send("GET", rotationRoute, 200), send("PUT", rotationRoute, 202, rotationBody)} {
		if strings.Contains(string(body), candidate) || strings.Contains(string(body), "password") {
			t.Fatal("password present in machine receipt")
		}
	}
	if e.saasProbeMySQLAccount(ctx, mysql, name, account, candidate) != "verified" ||
		e.saasProbeMySQLAccount(ctx, mysql, name, account, db.Config.String("password")) != "denied" {
		t.Fatal("rotation did not correctly change the actual dedicated credential before interruption")
	}
	send("GET", route+"/health", 409)
	send("POST", rotationRoute+"/cancel", 409)
	send("PUT", route+"/grant-requests/"+security.ID(), 409,
		grantJSON(saasintegration.DatabaseGrantSpec{Version: db.Revision, Expected: "readwrite", Level: "readonly"}))
	send("PUT", route+"/rotation-requests/"+security.ID(), 409, rotationBody)
	writePolicy(true, security.ID())
	send("POST", rotationRoute+"/continue", 404)
	writePolicy(true, mysql.ID)
	send("POST", rotationRoute+"/continue", 202)
	rotated := waitMutation(rotationRoute, "succeeded")
	if rotated.Task != rotating.Task || rotated.Version != db.Revision+1 || rotated.Level != "" {
		t.Fatalf("unexpected original rotation receipt: %+v", rotated)
	}
	if _, err := store.SaaSDatabaseRotationSecret(ctx, rotating.Task); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("pending rotation input was not removed after commit")
	}
	db, err = store.Resource(db.ID)
	if err != nil || db.Config.String("password") != candidate {
		t.Fatal("panel credential did not commit with the original receipt")
	}
	read(route+"/health", "verified")
	events, err := store.Events(rotating.Task, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		if strings.Contains(event.Message, candidate) {
			t.Fatal("event contained a private credential")
		}
	}

	// Also stop immediately after the MySQL change, before saving the
	// executor's new credential. The same candidate must still be adopted.
	earlyRoute := route + "/rotation-requests/" + earlyRotationRequest
	rotationBody = fmt.Sprintf(`{"resource_version":%d}`, db.Revision)
	send("PUT", earlyRoute, 202, rotationBody)
	early := waitMutation(earlyRoute, "interrupted")
	read(route+"/health", "unavailable")
	preContinue, err := store.SaaSDatabaseRotationSecret(ctx, early.Task)
	if err != nil || preContinue == candidate {
		t.Fatal("second rotation did not retain its own private candidate")
	}
	send("POST", earlyRoute+"/continue", 202)
	if completed := waitMutation(earlyRoute, "succeeded"); completed.Task != early.Task || completed.Version != db.Revision+1 {
		t.Fatalf("lost MySQL response did not reconcile: %+v", completed)
	}
	db, err = store.Resource(db.ID)
	if err != nil || db.Config.String("password") != preContinue {
		t.Fatal("same secret was not used on continuation")
	}
	read(route+"/health", "verified")
	backupRoute := route + "/backup-requests/" + backupRequest
	backupBody := fmt.Sprintf(`{"resource_version":%d}`, db.Revision)
	if err := e.dbRun(ctx, mysql, name, "CREATE TABLE opsview_saas_fixture (id INT PRIMARY KEY, content VARCHAR(50)); INSERT INTO opsview_saas_fixture VALUES (1,'scoped-archive-fixture');"); err != nil {
		t.Fatal(err)
	}
	send("GET", backupRoute, 404)
	send("PUT", backupRoute, 400, `{"resource_version":2,"path":"/tmp/invalid"}`)
	send("PUT", backupRoute, 409, fmt.Sprintf(`{"resource_version":%d}`, db.Revision-1))
	writePolicy(true, security.ID())
	send("PUT", backupRoute, 404, backupBody)
	writePolicy(true, mysql.ID)
	send("PUT", backupRoute, 202, backupBody)
	backupPending := waitMutation(backupRoute, "interrupted")
	backupID := "saas-db-" + backupPending.Task
	originalArchive, err := e.load(backupID)
	if err != nil || backupPending.Backup != nil {
		t.Fatal("interruption did not retain the private archive and pending receipt")
	}
	send("PUT", backupRoute, 202, backupBody)
	folder := filepath.Join(e.Root, "backups", backupID)
	artifactPath := filepath.Join(folder, originalArchive.Config.String("artifact"))
	originalBytes, err := os.ReadFile(artifactPath)
	if err != nil || len(originalBytes) == 0 {
		t.Fatal("missing original private archive")
	}
	tampered := append([]byte(nil), originalBytes...)
	tampered[len(tampered)-1] ^= 1
	if err := os.WriteFile(artifactPath, tampered, 0600); err != nil {
		t.Fatal(err)
	}
	send("POST", backupRoute+"/continue", 202)
	unconfirmed := waitMutation(backupRoute, "interrupted")
	observed, err := os.ReadFile(artifactPath)
	if err != nil || !bytes.Equal(observed, tampered) || unconfirmed.Backup != nil || unconfirmed.Task != backupPending.Task {
		t.Fatal("a corrupt registered artifact was replaced or marked as verified")
	}
	if err := os.WriteFile(artifactPath, originalBytes, 0600); err != nil {
		t.Fatal(err)
	}
	send("POST", backupRoute+"/continue", 202)
	backedUp := waitMutation(backupRoute, "succeeded")
	if backedUp.Task != backupPending.Task || backedUp.Version != db.Revision || !backedUp.Backup.Valid() ||
		backedUp.Backup.SHA256 != originalArchive.Config.String("sha256") {
		t.Fatalf("backup retry did not keep original verified archive: %+v", backedUp)
	}
	files, err := filepath.Glob(filepath.Join(folder, "*.ovb"))
	if err != nil || len(files) != 1 || filepath.Base(files[0]) != originalArchive.Config.String("artifact") {
		t.Fatal("backup retry did not keep one private artifact")
	}
	keyVault, err := security.OpenVault(filepath.Join(e.Root, "backup.key"))
	if err != nil {
		t.Fatal(err)
	}
	clear := filepath.Join(t.TempDir(), "fixture.sql")
	if err := decryptBackup(keyVault, files[0], clear); err != nil {
		t.Fatal(err)
	}
	sqlBytes, err := os.ReadFile(clear)
	if err != nil || !strings.Contains(string(sqlBytes), "scoped-archive-fixture") ||
		!strings.Contains(string(sqlBytes), "opsview_saas_fixture") {
		t.Fatal("sealed archive cannot recover the expected database bytes")
	}
	// Use the existing node backup service to prove the exact machine
	// artifact is restorable without changing the source. The machine
	// restore route itself is a separate operation and isn't exercised here.
	if err := e.dbRun(ctx, mysql, name, "UPDATE opsview_saas_fixture SET content='changed-after-backup' WHERE id=1;"); err != nil {
		t.Fatal(err)
	}
	restoredName := "recovered" + security.ID()[:12]
	if _, err := e.Execute(ctx, model.Operation{Name: "backup.restore", Resource: originalArchive, Params: model.Config{"databaseName": restoredName}}, func(string) {}); err != nil {
		t.Fatal("could not restore private archive to isolated database:", err)
	}
	for schema, value := range map[string]string{name: "changed-after-backup", restoredName: "scoped-archive-fixture"} {
		var content string
		if err := e.sql(ctx, mysql, schema, strings.NewReader("SELECT content FROM opsview_saas_fixture WHERE id=1;"), func(line string) {
			content = line
		}); err != nil || content != value {
			t.Fatal("restored value or original database did not match expected state")
		}
	}
	read(route+"/health", "verified")
	app.Stop()
	cancelRoute := route + "/rotation-requests/" + security.ID()
	rotationBody = fmt.Sprintf(`{"resource_version":%d}`, db.Revision)
	send("PUT", cancelRoute, 202, rotationBody)
	queued := waitMutation(cancelRoute, "queued")
	send("POST", cancelRoute+"/cancel", 200)
	if cancelled := waitMutation(cancelRoute, "cancelled"); cancelled.Task != queued.Task || cancelled.Version != db.Revision {
		t.Fatalf("cancelled rotation changed the original receipt: %+v", cancelled)
	}
	if _, err := store.SaaSDatabaseRotationSecret(ctx, queued.Task); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("unused candidate survived cancellation")
	}
	read(route+"/health", "verified")

	// Prove the live lookup will not accept a mutable site pointer as proof
	// of database ownership, even when the original prepared site still exists.
	site.Config["databaseId"] = security.ID()
	if err := store.Update(&site); err != nil {
		t.Fatal(err)
	}
	send("GET", route, 409)

}

type saasProvisionMockIngress struct {
	service.Executor
	interruptGrant, interruptRotation, earlyRotation, interruptBackup string
	interrupted, rotationInterrupted, backupInterrupted               atomic.Bool
}

func (x *saasProvisionMockIngress) Execute(ctx context.Context, op model.Operation, emit func(string)) (model.Config, error) {
	switch op.Name {
	case "instance.saas-preflight":
		return model.Config{}, nil
	case "site.saas-prepare":
		return model.Config{"configHash": strings.Repeat("a", 64), "disabled": true, "runtimeStatus": "stopped"}, nil
	}
	if op.Name == "dbadmin.saas-rotate" && op.Params.String("saasRequest") == x.earlyRotation {
		probe, cancel := context.WithCancel(ctx)
		defer cancel()
		return x.Executor.Execute(probe, op, func(line string) {
			emit(line)
			if line == rotationChanged {
				cancel()
				x.earlyRotation = ""
			}
		})
	}
	if (op.Name == "dbadmin.saas-grant" && op.Params.String("saasRequest") == x.interruptGrant && x.interrupted.CompareAndSwap(false, true)) ||
		(op.Name == "dbadmin.saas-rotate" && op.Params.String("saasRequest") == x.interruptRotation && x.rotationInterrupted.CompareAndSwap(false, true)) ||
		(op.Name == "dbadmin.saas-backup" && op.Params.String("saasRequest") == x.interruptBackup && x.backupInterrupted.CompareAndSwap(false, true)) {
		out, err := x.Executor.Execute(ctx, op, emit)
		if err == nil && out.String("state") == "ready" {
			return nil, errors.New("isolated executor reply interrupted")
		}
		return out, err
	}
	return x.Executor.Execute(ctx, op, emit)
}
