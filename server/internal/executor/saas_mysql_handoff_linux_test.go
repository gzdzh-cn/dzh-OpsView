//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"

	"opsview/internal/dao"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
	"opsview/internal/security"
)

func TestSaaSMySQLHandoffCaptureSystemd(t *testing.T) {
	password := os.Getenv("OPSVIEW_TEST_MYSQL_PASSWORD")
	targetPassword := os.Getenv("OPSVIEW_TEST_MYSQL_HANDOFF_TARGET_PASSWORD")
	if os.Getenv("OPSVIEW_SAAS_SITE_SYSTEMD_FIXTURE") != "isolated-container" || password == "" || targetPassword == "" {
		t.Skip("requires the isolated Linux and two MySQL daemons")
	}
	ctx, stop := context.WithTimeout(t.Context(), 100*time.Second)
	defer stop()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	e, nginx, _, _ := saasNginxFixtureFor(t, "/var/lib", 80, 110*time.Second)
	_, err := security.OpenVault(filepath.Join(e.Root, "backup.key"))
	must(err)
	instance := func(label, pwd string, port int) model.Resource {
		r := model.Resource{ID: security.ID(), Kind: "instance", Name: label, Status: "ready",
			Config: model.Config{"software": "mysql", "mode": "native", "version": "8.4.8", "port": port, "password": pwd, "bind": "127.0.0.1"}}
		bin := filepath.Join(e.Root, "instances", r.ID, "runtime", "bin")
		must(os.MkdirAll(bin, 0755))
		for _, f := range []string{"mysql", "mysqldump"} {
			must(os.Symlink(filepath.Join(os.Getenv("OPSVIEW_TEST_MYSQL_CLIENT_DIR"), f), filepath.Join(bin, f)))
		}
		must(e.save(r))
		for e.dbRun(ctx, r, "", "SELECT 1;") != nil {
			select {
			case <-ctx.Done():
				t.Fatal("isolated MySQL is not ready", label)
			case <-time.After(150 * time.Millisecond):
			}
		}
		return r
	}
	inst := instance("isolated-mysql-source", password, 3306)
	targetInst := instance("isolated-mysql-target", targetPassword, 3307)
	create := func(inst model.Resource, site string, messages, fixtureData bool) model.Resource {
		name, account := saasintegration.ProvisionDatabaseNames(site)
		db := model.Resource{ID: security.ID(), Kind: "database", Name: name, Revision: 1, Config: model.Config{
			"username": account, "password": security.ID() + security.ID(), "source": "127.0.0.1",
			"instanceId": inst.ID, "encoding": "utf8mb4", "collation": "utf8mb4_unicode_ci",
		}}
		_, err := e.Execute(ctx, model.Operation{Name: "database.create", Resource: db,
			Params: model.Config{"saasDedicatedSite": site, "saasMessageStore": messages, "resume": true}}, func(string) {})
		must(err)
		if fixtureData {
			must(e.dbRun(ctx, inst, db.Name, "CREATE TABLE body (id INT NOT NULL AUTO_INCREMENT PRIMARY KEY, bytes VARBINARY(32), label VARCHAR(40)) ENGINE=InnoDB; INSERT INTO body VALUES (4,X'00FFA2',NULL),(8,NULL,'中文'); ALTER TABLE body AUTO_INCREMENT=53;"))
		}
		return db
	}
	site := security.ID()
	source, other := create(inst, site, true, true), create(inst, security.ID(), false, true)
	targetDB, targetOther := create(targetInst, site, true, false), create(targetInst, security.ID(), false, true)
	admin := func(schema, port, pwd string) *sql.DB {
		cfg := mysql.NewConfig()
		cfg.Net, cfg.Addr, cfg.DBName = "tcp", "127.0.0.1:"+port, schema
		cfg.User, cfg.Passwd = "root", pwd
		db, err := sql.Open("mysql", cfg.FormatDSN())
		must(err)
		return db
	}
	originalMessages := admin(source.Name, "3306", password)
	must(saasruntime.InitializeMySQLMessageSchema(ctx, originalMessages, site))
	must(originalMessages.Close())
	message, raw := security.ID(), []byte(`{"source":"保留原始留言字节"}`)
	messageSHA := saasHash(raw)
	must(e.dbRun(ctx, inst, source.Name, "START TRANSACTION; INSERT INTO messages (seq,id,payload,digest,form,ip,submitted) VALUES (7,"+
		sqlLiteral(message)+",X'"+hex.EncodeToString(raw)+"',"+sqlLiteral(messageSHA)+",'fixture',"+sqlLiteral(saasHash([]byte("visitor")))+",120); "+
		"INSERT INTO outbox VALUES (7); COMMIT;"))
	dir := t.TempDir()
	must(os.Chmod(dir, 0700))
	root, err := os.OpenRoot(dir)
	must(err)
	defer root.Close()
	verifyStopped := func() error { return nil }
	if _, err := e.captureSaaSMySQLHandoff(ctx, source, site, inst.ID, true, root, verifyStopped); !errors.Is(err, errSaaSConflict) {
		t.Fatal("an unlocked writer was accepted", err)
	}
	key := saasintegration.ActivationKey{Node: security.ID(), Principal: security.ID(), Site: site, Request: security.ID()}
	sourceKey := saasintegration.ActivationKey{Node: security.ID(), Principal: security.ID(), Site: site, Request: security.ID()}
	controlDir := t.TempDir()
	must(os.Chmod(controlDir, 0700))
	control, err := os.OpenRoot(controlDir)
	must(err)
	defer control.Close()
	fence := func(write bool) error {
		return e.fenceSaaSMySQLHandoff(ctx, sourceKey, key.Node, key.Request, targetInst.ID, source, control, write, verifyStopped)
	}
	account := "ALTER USER " + sqlLiteral(source.Config.String("username")) + "@'127.0.0.1' ACCOUNT "
	must(e.dbRun(ctx, inst, "", account+"LOCK;"))
	if err := fence(true); !errors.Is(err, errSaaSConflict) {
		t.Fatal("an unrelated account lock was adopted as a source fence", err)
	}
	must(e.dbRun(ctx, inst, "", account+"UNLOCK;"))
	if err := fence(false); !errors.Is(err, errSaaSConflict) {
		t.Fatal("observation unexpectedly created a fence", err)
	}
	must(fence(true))
	must(fence(false))
	var pending saasMySQLHandoffFenceReceipt
	must(saasLoad(control, saasMySQLHandoffFence, &pending))
	// Simulate loss of the completion write after MySQL locked the account.
	pending.Phase = "pending"
	must(saasJSON(control, saasMySQLHandoffFence, pending))
	if err := fence(false); !errors.Is(err, errSaaSConflict) {
		t.Fatal("read-only observation settled an interrupted lock", err)
	}
	if err := e.fenceSaaSMySQLHandoff(ctx, sourceKey, key.Node, security.ID(), targetInst.ID, source, control, true, verifyStopped); !errors.Is(err, errSaaSConflict) {
		t.Fatal("another target request acquired the source fence", err)
	}
	must(fence(true))
	must(fence(false))
	must(e.dbRun(ctx, inst, "", account+"UNLOCK;"))
	if err := fence(true); !errors.Is(err, errSaaSConflict) {
		t.Fatal("settled task silently overrode an administrative unlock", err)
	}
	must(e.dbRun(ctx, inst, "", account+"LOCK;"))
	must(fence(false))
	captured, err := e.captureSaaSMySQLHandoff(ctx, source, site, targetInst.ID, true, root, verifyStopped)
	must(err)
	// A small sentinel exercises the signed two-part wire framing. The
	// separate SQLite tests cover real companion snapshot validation.
	companion := []byte("companion sentinel")
	digest := saasHash([]byte("isolated baseline"))
	claim := saasintegration.MySQLHandoffClaim{Format: saasintegration.MySQLHandoffFormat, Database: captured,
		HandoffClaim: saasintegration.HandoffClaim{SourceNode: sourceKey.Node, Site: site, SourceRequest: sourceKey.Request, TargetNode: key.Node, TargetRequest: key.Request,
			Recycle: security.ID(), Archive: digest, Entrance: digest, SourceVersion: 2, Release: security.ID(), Manifest: digest,
			Payload: saasruntime.PortableSQLiteState{Site: site, Format: 1, Bytes: int64(len(companion)), SHA256: saasHash(companion)}, SealedAt: time.Now().UTC().Format(time.RFC3339Nano)}}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	vault, err := e.saasHandoffVault()
	must(err)
	must(saasWriteNew(root, saasHandoffPayload, 0600, func(out io.Writer) error {
		return security.EncryptFileTo(vault, bytes.NewReader(companion), out)
	}))
	att, err := sealSaaSMySQLHandoffBundle(ctx, root, vault, claim, priv)
	must(err)
	sameSeal, err := sealSaaSMySQLHandoffBundle(ctx, root, vault, claim, priv)
	must(err)
	if att != sameSeal {
		t.Fatal("sealing the original request changed the signed receipt")
	}
	foreignClaim := claim
	foreignClaim.TargetRequest = security.ID()
	if _, err := sealSaaSMySQLHandoffBundle(ctx, root, vault, foreignClaim, priv); !errors.Is(err, errSaaSConflict) {
		t.Fatal("seal silently reused files for another target request", err)
	}
	cipher, err := root.Open(saasMySQLHandoffCapture)
	must(err)
	var plain bytes.Buffer
	must(security.DecryptFileTo(vault, cipher, &plain))
	must(cipher.Close())
	var outbound bytes.Buffer
	must(streamSaaSMySQLHandoffBundle(ctx, root, vault, att, pub, &outbound))
	joined := outbound.Bytes()
	if !bytes.Equal(joined, append(append([]byte(nil), companion...), plain.Bytes()...)) {
		t.Fatal("source stream omitted or changed a component")
	}
	must(root.Rename(saasMySQLHandoffCapture, "visible-only-in-fixture.enc"))
	var rejected bytes.Buffer
	if err := streamSaaSMySQLHandoffBundle(ctx, root, vault, att, pub, &rejected); err == nil || rejected.Len() != 0 {
		t.Fatal("source stream began sending before finding the second part missing", err)
	}
	must(root.Rename("visible-only-in-fixture.enc", saasMySQLHandoffCapture))
	for _, bad := range [][]byte{joined[:len(joined)-1], append(append([]byte(nil), joined...), 0)} {
		if err := att.ReceiveMySQLHandoffPayload(ctx, pub, bytes.NewReader(bad), &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
			t.Fatal("truncated or overlong private bundle was accepted")
		}
	}
	var actualSQLite, actualDump bytes.Buffer
	must(att.ReceiveMySQLHandoffPayload(ctx, pub, bytes.NewReader(joined), &actualSQLite, &actualDump))
	if !bytes.Equal(actualSQLite.Bytes(), companion) || !bytes.Equal(actualDump.Bytes(), plain.Bytes()) {
		t.Fatal("portable capture lost part of its payload")
	}
	legacy, err := claim.HandoffClaim.Sign(priv)
	must(err)
	old := att
	old.Signature = legacy.Signature
	if old.Verify(pub) {
		t.Fatal("legacy SQLite signature was accepted for a MySQL transfer")
	}
	dest := t.TempDir()
	must(os.Chmod(dest, 0700))
	quarantine, err := os.OpenRoot(dest)
	must(err)
	defer quarantine.Close()
	targetVault, err := security.OpenVault(filepath.Join(t.TempDir(), "target-backup.key"))
	must(err)
	if err := receiveSaaSMySQLHandoff(ctx, key, att, pub, quarantine, targetVault, bytes.NewReader(joined[:len(joined)-1])); !errors.Is(err, errSaaSConflict) {
		t.Fatal("truncated receive did not reject and discard staged inputs", err)
	}
	for _, entry := range []string{saasMySQLHandoffCompanion, saasMySQLHandoffCapture} {
		if _, err := quarantine.Lstat(entry); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("failed receive left a partial file", entry, err)
		}
	}
	must(receiveSaaSMySQLHandoff(ctx, key, att, pub, quarantine, targetVault, bytes.NewReader(joined)))
	transferred, err := quarantine.ReadFile(saasMySQLHandoffCompanion)
	must(err)
	if !bytes.Equal(transferred, companion) {
		t.Fatal("destination lost the SQLite companion")
	}
	if err := receiveSaaSMySQLHandoff(ctx, key, att, pub, quarantine, targetVault, bytes.NewReader(joined)); !errors.Is(err, os.ErrExist) {
		t.Fatal("receive tried to overwrite a staged attempt", err)
	}
	wrong := key
	wrong.Site = security.ID()
	if err := e.stageSaaSMySQLHandoff(ctx, wrong, att, pub, quarantine, targetVault, nil); !errors.Is(err, errSaaSConflict) {
		t.Fatal("a second site could stage the protected capture", err)
	}
	if err := e.stageSaaSMySQLHandoff(ctx, key, att, pub, quarantine, vault, nil); !errors.Is(err, errSaaSConflict) {
		t.Fatal("target capture unexpectedly used the source vault", err)
	}
	must(quarantine.Link(saasMySQLHandoffCapture, "extra-link"))
	if err := e.stageSaaSMySQLHandoff(ctx, key, att, pub, quarantine, targetVault, nil); !errors.Is(err, errSaaSConflict) {
		t.Fatal("restore accepted a shared ciphertext inode", err)
	}
	must(quarantine.Remove("extra-link"))
	sameServer := claim
	sameServer.Database.TargetServer = inst.ID
	sameServerAtt, err := sameServer.Sign(priv)
	must(err)
	if err := e.stageSaaSMySQLHandoff(ctx, key, sameServerAtt, pub, quarantine, targetVault, nil); !errors.Is(err, errSaaSConflict) {
		t.Fatal("restore used the physical source database daemon as a target", err)
	}
	targetSite := model.Resource{ID: security.ID(), Kind: "site", Status: "stopped", Revision: 1,
		Config: model.Config{"disabled": true, "databaseId": targetDB.ID, "saasMySQLMessages": true, "saasPrepareProof": digest}}
	targetSite.Config["saasPrepareOwner"] = saasPreparedOwnerDigest(key.Node, key.Principal, key.Site, targetSite.ID)
	hold := func(ref model.Resource, write bool) (saasMySQLHandoffHoldReceipt, error) {
		return e.holdSaaSMySQLHandoffTarget(ctx, key, att, pub, targetSite, ref, control, quarantine, targetVault, write, verifyStopped)
	}
	if _, err := hold(targetDB, false); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("read-only request created a target hold", err)
	}
	restored, err := hold(targetDB, true)
	must(err)
	t.Cleanup(func() {
		_ = e.dbRun(context.Background(), targetInst, "", "DROP DATABASE "+dbQuote(restored.Schema, false)+";")
	})
	for _, write := range []bool{false, true} {
		same, err := hold(targetDB, write)
		must(err)
		if same != restored {
			t.Fatal("lost response caused a second import")
		}
	}
	if _, err := hold(targetOther, true); !errors.Is(err, errSaaSConflict) {
		t.Fatal("hold accepted another site's database", err)
	}
	// Read the source message through the site's real local outbox in
	// the isolated staged schema, without issuing a runtime credential.
	messages := admin(restored.Schema, "3307", targetPassword)
	store, err := saasruntime.OpenMySQLMessages(ctx, messages, site)
	if err != nil {
		_ = messages.Close()
		t.Fatal(err)
	}
	outbox, err := store.Pending(ctx, 2)
	must(err)
	if len(outbox) != 1 || outbox[0].ID != message || outbox[0].SHA256 != messageSHA || !bytes.Equal(outbox[0].Payload, raw) {
		t.Fatal("restored MySQL outbox differs from original bytes")
	}
	must(store.Close())
	must(e.dbRun(ctx, targetInst, restored.Schema, "DELETE FROM outbox;"))
	if _, err := hold(targetDB, true); !errors.Is(err, errSaaSConflict) {
		t.Fatal("write retry accepted or overwrote drifted staging data", err)
	}
	if n, err := e.saasMySQLRestoreTables(ctx, targetInst, targetDB.Name); err != nil || len(n) != 0 {
		t.Fatal("staging wrote to the target site's assigned schema", err)
	}
	must(e.dbRun(ctx, targetInst, restored.Schema, "INSERT INTO outbox VALUES (7);"))
	interrupted, interrupt := context.WithCancel(ctx)
	defer interrupt()
	moved := false
	install := func(run context.Context, target saasintegration.ActivationKey, write bool, emit func(string)) error {
		return e.installSaaSMySQLHandoffTarget(run, target, targetSite, targetDB, control, write, verifyStopped, emit)
	}
	if err := install(interrupted, key, true, func(event string) {
		if event == saasMySQLHandoffTablesMoved {
			moved = true
			interrupt()
		}
	}); err == nil || !moved {
		t.Fatal("could not interrupt after the committed MySQL table move", err)
	}
	if err := install(ctx, key, false, nil); !errors.Is(err, errSaaSConflict) {
		t.Fatal("read-only observation wrote an installation receipt", err)
	}
	otherInstall := key
	otherInstall.Request = security.ID()
	if err := install(ctx, otherInstall, true, nil); !errors.Is(err, errSaaSConflict) {
		t.Fatal("different request adopted already moved tables", err)
	}
	later := targetSite.Revision
	targetSite.Revision++
	if err := install(ctx, key, true, nil); !errors.Is(err, errSaaSConflict) {
		t.Fatal("a changed site resource revision adopted already moved tables", err)
	}
	targetSite.Revision = later
	must(install(ctx, key, true, nil))
	must(install(ctx, key, false, nil))
	if !saasPrivateMessageCredential(e.Root, targetSite.ID) {
		t.Fatal("verified target was not bound to its private runtime credential")
	}
	credentialFile := filepath.Join(e.Root, saasMessageCredentialDir(targetSite.ID), saasMessageCredentialName)
	must(os.Rename(credentialFile, credentialFile+".test"))
	if err := install(ctx, key, false, nil); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("readback accepted a missing target message credential", err)
	}
	must(os.Rename(credentialFile+".test", credentialFile))
	c := saasMySQLMessageCredential(site, targetDB, targetInst)
	running, err := c.Open(ctx, site)
	must(err)
	gotOutbox, err := running.Pending(ctx, 2)
	must(err)
	if len(gotOutbox) != 1 || gotOutbox[0].ID != message || gotOutbox[0].SHA256 != messageSHA || !bytes.Equal(gotOutbox[0].Payload, raw) {
		t.Fatal("the assigned target account could not read the original outbox")
	}
	must(running.Close())
	claim.Database.Content = saasHash([]byte("different logical data"))
	changed, err := claim.Sign(priv)
	must(err)
	if err := e.stageSaaSMySQLHandoff(ctx, key, changed, pub, quarantine, targetVault, nil); !errors.Is(err, errSaaSConflict) {
		t.Fatal("authentication alone accepted a logical data mismatch", err)
	}
	observed, err := e.saasMySQLObserveRecycle(ctx, inst, source, site)
	must(err)
	if !observed.Locked || !observed.Present ||
		e.saasProbeMySQLAccount(ctx, inst, other.Name, other.Config.String("username"), other.Config.String("password")) != "verified" ||
		e.saasProbeMySQLAccount(ctx, targetInst, targetOther.Name, targetOther.Config.String("username"), targetOther.Config.String("password")) != "verified" {
		t.Fatal("verification altered source or unrelated site access")
	}
	t.Log("verified source fence, private staging, actual target MySQL adoption after interruption, and unchanged binary values, NULL, AUTO_INCREMENT and message outbox")
	t.Run("source lifecycle publishes and observes the same seal", func(t *testing.T) {
		must := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}
		site := security.ID()
		db := create(inst, site, true, true)
		sourceMessages := admin(db.Name, "3306", password)
		must(saasruntime.InitializeMySQLMessageSchema(ctx, sourceMessages, site))
		must(sourceMessages.Close())
		owner := saasCandidateOwner{Node: security.ID(), Principal: security.ID(), Site: site, Resource: security.ID()}
		digest := saasHash([]byte("integrated source lifecycle"))
		published, targetCandidate := security.ID(), security.ID()
		def := saasruntime.Definition{Schema: 1, Site: site, Release: published,
			Counters: map[string]saasruntime.CounterBinding{"18": {URL: "/", Baseline: 24}}}
		runtimeJSON, err := json.Marshal(def)
		must(err)
		pc, mobile := []byte("MySQL handoff desktop"), []byte("MySQL handoff mobile")
		layout := saasLayout{Release: published, Runtime: &saasintegration.RuntimeFile{SHA256: saasHash(runtimeJSON), Size: int64(len(runtimeJSON))},
			Files: []saasintegration.StaticFile{
				{URL: "/", Device: "mobile", SHA256: saasHash(mobile), Size: int64(len(mobile))},
				{URL: "/", Device: "pc", SHA256: saasHash(pc), Size: int64(len(pc))},
			}}
		manifestRaw, err := json.Marshal(layout)
		must(err)
		manifest := saasHash(manifestRaw)
		binding := saasSiteBackupBinding{Owner: owner, Request: security.ID(), Instance: security.ID(), Version: 2,
			Installed: saasActivated{Revision: security.ID(), Manifest: manifest}, Ingress: digest, Policy: digest}
		ref := model.Resource{ID: owner.Resource, Kind: "site", Status: "stopped", Revision: 2,
			Config: model.Config{"databaseId": db.ID, "type": "static", "domains": "handoff-source.opsview.invalid", "saasMySQLMessages": true}}
		must(e.save(ref))
		managedPath := filepath.Join(e.Root, "saas-managed", ref.ID)
		must(os.MkdirAll(managedPath, 0700))
		must(os.Chmod(filepath.Dir(managedPath), 0711))
		state := filepath.Join(managedPath, "state")
		must(os.Mkdir(state, 0700))
		messageStore, err := saasruntime.OpenMessages(ctx, state, site)
		must(err)
		must(messageStore.Close())
		managed, err := os.OpenRoot(managedPath)
		must(err)
		defer managed.Close()
		private, unlock, err := e.lockSaaSHandoff(ctx, ref.ID, true)
		must(err)
		release := sync.OnceFunc(unlock)
		defer release()
		request, target, targetRequest := security.ID(), security.ID(), security.ID()
		attach := saasintegration.MySQLHandoffSourceBinding{Database: db.ID, Instance: inst.ID, Version: db.Revision,
			TargetInstance: targetInst.ID, Messages: true}
		op := model.Operation{Name: saasSourceHandoffObserve, Resource: ref, Params: model.Config{
			"saasRequest": request, "saasTargetNode": target, "saasTargetRequest": targetRequest,
			"saasExpectedTombstone": digest, "saasSourceDatabaseName": db.Name,
		}}
		attach.PutParams(op.Params)
		service := saasService{Resource: ref.ID, Manifest: manifest, Directory: managedPath}
		unit := filepath.Join("/etc/systemd/system", service.unit())
		relay := filepath.Join("/etc/systemd/system", managedSaaSRelayUnit(ref.ID))
		must(os.WriteFile(unit, []byte("[Service]\nType=oneshot\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n"), 0644))
		must(os.WriteFile(relay, saasRelayUnitConfig(ref.ID, managedPath, "", service.UID, service.GID), 0644))
		t.Cleanup(func() {
			_ = os.Remove(unit)
			_ = os.Remove(relay)
			_, _ = output(context.Background(), "systemctl", "daemon-reload")
		})
		_, err = output(ctx, "systemctl", "daemon-reload")
		must(err)
		var checks int
		execute := func() (model.Config, error) {
			return e.saasSealSourceHandoff(ctx, op, private, managed, []saasService{service},
				binding, saasSiteBackupReceipt{Binding: binding, SHA256: digest}, digest, func(context.Context) error { checks++; return nil })
		}
		if _, err := execute(); !errors.Is(err, os.ErrNotExist) || !saasHandoffOpen(private) {
			t.Fatalf("observation mutated the source before a seal: %v", err)
		}
		op.Name = saasSourceHandoffSeal
		first, err := execute()
		must(err)
		if saasHandoffOpen(private) || checks == 0 || first.String("signature") != "" {
			t.Fatal("source did not fence the site or emitted a SQLite-only proof")
		}
		var proof saasintegration.MySQLHandoffAttestation
		must(json.Unmarshal([]byte(first.String("mysql_attestation")), &proof))
		pub, err := e.saasHandoffSigner()
		must(err)
		defer clear(pub)
		if !proof.Verify(pub.Public().(ed25519.PublicKey)) || !attach.Matches(proof.Database) {
			t.Fatal("source emitted an invalid or unrelated MySQL seal")
		}
		for _, name := range []string{saasSourceHandoffObserve, saasSourceHandoffSeal} {
			op.Name = name
			same, err := execute()
			must(err)
			if same.String("mysql_attestation") != first.String("mysql_attestation") {
				t.Fatal("readback or retry replaced the original receipt")
			}
		}
		op.Name = saasSourceHandoffObserve
		cipher := saasHandoffFinal + "/" + saasMySQLHandoffCapture
		must(private.Rename(cipher, cipher+".test"))
		if _, err := execute(); err == nil {
			t.Fatal("observation reported a seal with missing MySQL bytes")
		}
		must(private.Rename(cipher+".test", cipher))
		release()
		q := SaaSSourceHandoffDownload{Node: owner.Node, Principal: owner.Principal, Site: owner.Site, Resource: owner.Resource,
			Request: request, Target: target, TargetRequest: targetRequest, Payload: proof.Payload, MySQL: &proof}
		fetch := func(q SaaSSourceHandoffDownload) *httptest.ResponseRecorder {
			wire, err := json.Marshal(q)
			must(err)
			rec := httptest.NewRecorder()
			e.handleSaaSSourceHandoffDownload(rec, httptest.NewRequest(http.MethodPost, saasSourceHandoffDownloadPath, bytes.NewReader(wire)).WithContext(ctx))
			return rec
		}
		got := fetch(q)
		if got.Code != http.StatusOK || got.Header().Get("X-SaaS-MySQL-State-SHA256") != proof.Database.DumpSHA256 {
			t.Fatal("source download did not bind both components", got.Code)
		}
		stream := bytes.Clone(got.Body.Bytes())
		peer := pub.Public().(ed25519.PublicKey)
		must(proof.ReceiveMySQLHandoffPayload(ctx, peer, got.Body, io.Discard, io.Discard))
		trust := filepath.Join(e.Root, saasHandoffPeerDirectory)
		must(os.Mkdir(trust, 0700))
		must(os.WriteFile(filepath.Join(trust, owner.Node+".pub"), []byte(base64.RawURLEncoding.EncodeToString(peer)), 0600))
		targetKey := saasintegration.ActivationKey{Node: target, Principal: owner.Principal, Site: site, Request: targetRequest}
		name, account := saasintegration.ProvisionDatabaseNames(site)
		targetRef := model.Resource{ID: security.ID(), Kind: "database", Name: name, Revision: 1, Config: model.Config{
			"username": account, "password": security.ID() + security.ID(), "source": "127.0.0.1",
			"instanceId": targetInst.ID, "encoding": proof.Database.Charset, "collation": proof.Database.Collation,
			"privilege": proof.Database.Privilege, "saasMySQLTargetRequest": targetRequest, "saasMySQLMessages": true,
		}}
		_, err = e.Execute(ctx, model.Operation{Name: "database.create", Resource: targetRef, Params: model.Config{
			"saasDedicatedSite": site, "saasMySQLTargetRequest": targetRequest, "saasMessageStore": true, "resume": true,
		}}, func(string) {})
		must(err)
		const host = "handoff-target.opsview.invalid"
		prepared := model.Resource{ID: security.ID(), Kind: "site", Name: host, Status: "pending", Revision: 3,
			Config: model.Config{"disabled": true, "databaseId": targetRef.ID, "saasMySQLTargetRequest": targetRequest,
				"type": "static", "instanceId": nginx.ID, "domains": host, "saasMySQLMessages": true}}
		_, err = e.Execute(ctx, model.Operation{Name: "site.saas-prepare", Resource: prepared, Params: model.Config{
			"saasNode": target, "saasPrincipal": owner.Principal, "saasSite": site, "saasRequest": targetRequest, "proof": digest,
		}}, func(string) {})
		must(err)
		prepared, err = e.load(prepared.ID)
		must(err)
		certDir := t.TempDir()
		cert, tlsKey, ca, _, _ := saasTLSFixture(t, certDir, host)
		t.Setenv("SSL_CERT_FILE", ca)
		t.Setenv("SSL_CERT_DIR", filepath.Join(certDir, "empty"))
		chain, err := os.ReadFile(cert)
		must(err)
		priv, err := os.ReadFile(tlsKey)
		must(err)
		delete(prepared.Config, "rootDirectory")
		_, err = e.Execute(ctx, model.Operation{Name: "site.certificate", Resource: prepared, Params: model.Config{
			"certificate": string(chain), "privateKey": string(priv),
		}}, func(string) {})
		clear(priv)
		must(err)
		prepared, err = e.load(prepared.ID)
		must(err)
		targetBinding := SaaSTargetHandoffBinding{Principal: targetKey.Principal, Resource: prepared.ID, Database: targetRef.ID, Version: prepared.Revision,
			DatabaseVersion: targetRef.Revision, Ingress: prepared.Config.String("configHash"), MySQL: proof}
		stageTarget := func(reader io.Reader) (saasMySQLTargetStateReceipt, saasMySQLHandoffHoldReceipt, error) {
			return e.stageSaaSMySQLTargetState(ctx, targetBinding, prepared, targetRef, peer, reader, verifyStopped)
		}
		if _, _, err := stageTarget(nil); !errors.Is(err, saasintegration.ErrActivationMissing) {
			t.Fatal("no uploaded target package nevertheless returned a staged result", err)
		}
		if _, _, err := stageTarget(bytes.NewReader(stream[:len(stream)-1])); err == nil {
			t.Fatal("target accepted an incomplete stream")
		}
		receipt, hold, err := stageTarget(bytes.NewReader(stream))
		must(err)
		legacyBlocked, err := e.saasIngressManaged(prepared.ID)
		must(err)
		if !legacyBlocked {
			t.Fatal("legacy site mutation would bypass the installed MySQL target hold")
		}
		t.Cleanup(func() {
			_ = e.dbRun(context.Background(), targetInst, "", "DROP DATABASE "+dbQuote(hold.Schema, false)+";")
		})
		retry := bytes.NewReader([]byte("must not read a new package"))
		for _, source := range []io.Reader{nil, retry} {
			again, sameHold, err := stageTarget(source)
			must(err)
			if again != receipt || sameHold != hold || retry.Len() == 0 {
				t.Fatal("target readback or replay replaced the verified package")
			}
		}
		targetRoot, err := os.OpenRoot(filepath.Join(e.Root, "saas-site-handoffs", prepared.ID))
		must(err)
		defer targetRoot.Close()
		packageFile := filepath.Join(saasMySQLTargetState, saasTargetHandoffData)
		must(targetRoot.Rename(packageFile, packageFile+".test"))
		if _, _, err := stageTarget(nil); err == nil {
			t.Fatal("readback accepted a missing SQLite companion")
		}
		must(targetRoot.Rename(packageFile+".test", packageFile))
		if names, err := e.saasMySQLRestoreTables(ctx, targetInst, targetRef.Name); err != nil || len(names) != 0 {
			t.Fatal("target staging changed the reserved target database", names, err)
		}
		staged, err := e.receiveSaaSMySQLTargetOperation(ctx, targetBinding, nil)
		must(err)
		if staged != targetBinding.Stage() {
			t.Fatal("executor did not confirm the actual stopped ingress and both staged payloads")
		}
		candidatePath := filepath.Join(e.Root, "saas-candidates", prepared.ID)
		versionPath := filepath.Join(candidatePath, "versions", manifest)
		must(os.MkdirAll(versionPath, 0700))
		must(os.Mkdir(filepath.Join(candidatePath, "requests"), 0700))
		must(os.WriteFile(filepath.Join(versionPath, "routes.json"), manifestRaw, 0600))
		must(os.WriteFile(filepath.Join(versionPath, "runtime.json"), runtimeJSON, 0600))
		for _, page := range [][]byte{pc, mobile} {
			must(os.WriteFile(filepath.Join(versionPath, saasHash(page)), page, 0600))
		}
		attempt := saasCandidateAttempt{Request: targetCandidate, Upload: published, Manifest: manifest, Ingress: targetBinding.Ingress, ResourceVersion: prepared.Revision}
		workspace, err := os.OpenRoot(candidatePath)
		must(err)
		defer workspace.Close()
		must(saasJSON(workspace, "owner.json", saasCandidateOwner{target, owner.Principal, site, prepared.ID}))
		requestPath := "requests/" + targetCandidate
		must(e.saasPrivateWebServer(ctx, nginx, versionPath, saasActivated{Revision: targetCandidate, Manifest: manifest}, layout, &def))
		must(saasJSON(workspace, requestPath, attempt))
		must(saasJSON(workspace, requestPath+".verified", saasCandidateProof{Attempt: attempt, State: "runtime_verified"}))
		addresses := []netip.Addr{netip.MustParseAddr("192.0.2.40")}
		spec := saasintegration.ActivationSpec{Candidate: targetCandidate, ResourceVersion: prepared.Revision, Manifest: manifest,
			TargetHandoff: security.ID(), KeepDisabled: true}
		// A panel edit and prepared certificate advance the control-plane
		// revision. The executor's native JSON may keep the creation revision.
		native := prepared
		native.Revision--
		if native.Revision < 1 {
			t.Fatal("test requires different positive panel and executor revisions")
		}
		must(e.save(native))
		ordinary := spec
		ordinary.TargetHandoff, ordinary.KeepDisabled = "", false
		if _, err := e.saasActivateManagedRelease(ctx, prepared, targetKey, ordinary, SaaSTargetHandoffBinding{}, manifest, addresses, func(string) {}); !errors.Is(err, errSaaSConflict) {
			t.Fatal("ordinary publishing bypassed the target's restore requirement", err)
		}
		unitTarget := (saasService{Resource: prepared.ID, Manifest: manifest}).unit()
		t.Cleanup(func() {
			_, _ = output(context.Background(), "systemctl", "disable", "--now", "--", unitTarget)
			_ = os.Remove(filepath.Join("/etc/systemd/system", unitTarget))
			_, _ = output(context.Background(), "systemctl", "daemon-reload")
		})
		activate := func(run context.Context, log func(string)) (model.Config, error) {
			return e.saasActivateManagedRelease(run, prepared, targetKey, spec, targetBinding, manifest, addresses, log)
		}
		installed, err := activate(ctx, func(string) {})
		must(err)
		if installed.String("state") != "active" || installed.String("mysql_content_sha256") != proof.Database.Content || installed.String("access_mode") != "disabled" {
			t.Fatal("did not confirm restored MySQL state while keeping the actual ingress closed")
		}
		// Simulate losing the process after the exact switch receipt was
		// written, before it saved the executor's active registration.
		activeFile := filepath.Join(e.Root, "saas-managed", prepared.ID, "active.json")
		must(os.Remove(activeFile))
		must(e.save(native))
		resumed, err := activate(ctx, func(string) {})
		must(err)
		if resumed.String("state") != "active" || resumed.String("mysql_content_sha256") != installed.String("mysql_content_sha256") {
			t.Fatal("did not resume the original closed HTTPS switch")
		}
		activeRef, err := e.load(prepared.ID)
		must(err)
		observed, err := e.saasObserveManagedRelease(ctx, activeRef, targetKey, manifest, addresses)
		must(err)
		if observed.String("mysql_content_sha256") != proof.Database.Content || observed.Int("access_policy_version") < 1 {
			t.Fatal("installed state lacked independent HTTPS and MySQL readback")
		}
		must(e.dbRun(ctx, targetInst, targetRef.Name, "UPDATE body SET label='detected drift' WHERE id=8;"))
		if _, err := e.saasObserveManagedRelease(ctx, activeRef, targetKey, manifest, addresses); !errors.Is(err, errSaaSConflict) {
			t.Fatal("disabled receipt accepted changed target rows", err)
		}
		must(e.dbRun(ctx, targetInst, targetRef.Name, "UPDATE body SET label='中文' WHERE id=8;"))
		policy := model.Operation{Name: saasSitePolicyApply, Resource: activeRef, Params: model.Config{
			"saasNode": target, "saasPrincipal": owner.Principal, "saasSite": site,
			"saasNodeAddresses": addresses, "saasRequest": security.ID(), "policyMode": "enabled",
			"installedRevision": targetKey.Request, "basePolicyVersion": dao.SitePolicyVersion(activeRef),
		}}
		access, err := e.Execute(ctx, policy, func(string) {})
		must(err)
		if access.String("effective_mode") != "enabled" {
			t.Fatal("the separate enable request did not verify the restored website", access.String("effective_mode"))
		}
		activeRef, err = e.load(prepared.ID)
		must(err)
		activeRef.Config["saasPolicyMode"], activeRef.Config["saasPolicyVersion"], activeRef.Config["saasPolicyDigest"] =
			"enabled", access.Int("policy_version"), access.String("policy_sha256")
		must(e.dbRun(ctx, targetInst, targetRef.Name, "UPDATE body SET label='legitimate new content' WHERE id=8;"))
		afterEnable, err := e.saasObserveManagedRelease(ctx, activeRef, targetKey, manifest, addresses)
		must(err)
		if afterEnable.String("access_mode") != "enabled" || afterEnable.String("mysql_content_sha256") != proof.Database.Content {
			t.Fatal("live write invalidated the immutable handoff receipt")
		}
		t.Log("verified real closed Nginx ingress, resume after switch, and independent MySQL content readback")
		legacy := q
		legacy.MySQL = nil
		if got := fetch(legacy); got.Code != http.StatusNotFound {
			t.Fatal("legacy transport read part of a MySQL envelope", got.Code)
		}
		q.Principal = security.ID()
		if got := fetch(q); got.Code != http.StatusNotFound {
			t.Fatal("another principal downloaded the source bundle", got.Code)
		}
		must(e.dbRun(ctx, inst, "", "ALTER USER "+sqlLiteral(db.Config.String("username"))+"@'127.0.0.1' ACCOUNT UNLOCK;"))
		private, unlock, err = e.lockSaaSHandoff(ctx, ref.ID, false)
		must(err)
		defer unlock()
		if _, err := execute(); !errors.Is(err, errSaaSConflict) {
			t.Fatalf("observation accepted a released MySQL fence: %v", err)
		}
	})

}
