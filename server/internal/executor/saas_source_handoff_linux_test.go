//go:build linux

package executor

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"opsview/internal/dao"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
	"opsview/internal/security"
)

func checkSaaSSourceHandoffFixture(t *testing.T, ctx context.Context, e *Engine, store *dao.Store, original model.Operation, recycled saasintegration.SiteLifecycleReceipt,
	neighborConfig, database, base, foreignSite string, visit func(string, int, bool) string, neighbor func(),
	send func(string, string, any, int, ...string) []byte, writePolicy func(bool)) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ref := original.Resource
	node, site := original.Params.String("saasNode"), original.Params.String("saasSite")
	revision := ref.Config.String("saasManagedRevision")
	form := saasruntime.FormDefinition{TypeID: 17, Language: "cn", Name: "留言", Fields: []saasruntime.FormField{{ID: 4, Name: "姓名", Required: true}}}
	def, err := json.Marshal(form)
	must(err)
	const ip = "192.0.2.2"
	payload, err := json.Marshal(saasruntime.Message{Site: site, ID: managedWorkflowSiteRecycle, Revision: revision,
		FormSHA256: saasHash(def), Definition: form, IP: ip, Submitted: 1, Values: map[int64]string{4: "待补传"}})
	must(err)
	// Simulate the writer's final durable updates after the ordinary backup.
	// The portable handoff must reflect the actual stopped database.
	db, err := sql.Open("sqlite", "file:"+database+"?mode=rw")
	must(err)
	_, err = db.ExecContext(ctx, "UPDATE messages SET payload=?,digest=?,ip=? WHERE id=?", payload, saasHash(payload), saasHash([]byte(site+":"+ip)), managedWorkflowSiteRecycle)
	must(err)
	_, err = db.ExecContext(ctx, "UPDATE counters SET value=72 WHERE document=431270")
	must(err)
	must(db.Close())
	startSaaSRelayFixture(t, ctx, &Engine{Root: e.Root}, ref.ID, node, site, string(payload), false)
	// The daemon remains active on a normally recycled site, but its public
	// access policy already prevents new sends.
	ingress := filepath.Join(filepath.Dir(neighborConfig), ref.ID+".conf")
	nginx, err := os.ReadFile(ingress)
	must(err)
	params := maps.Clone(original.Params)
	params["saasRecycleRequest"], params["saasArchiveSHA"], params["saasExpectedTombstone"] = recycled.Request, recycled.Backup.SHA256, saasHash(nginx)
	request, target, targetRequest := security.ID(), security.ID(), security.ID()
	params["saasRequest"], params["saasTargetNode"], params["saasTargetRequest"] = request, target, targetRequest
	if recycled.DomainsSHA != "" {
		_, err := e.SaaSHandoffPublicKey()
		must(err)
		aliases, err := store.SaaSSiteAliasRegistry(ctx, saasintegration.ActivationKey{Node: node, Principal: original.Params.String("saasPrincipal"), Site: site, Request: request}, ref.ID)
		must(err)
		params["saasSourceDomainsSHA"], params["aliasPlan"] = recycled.DomainsSHA, aliases
	}
	seal := model.Operation{Name: saasSourceHandoffSeal, Resource: ref, Params: params}
	observe := seal
	observe.Name = saasSourceHandoffObserve
	report := func(line string) { t.Log(line) }
	if _, err := e.Execute(ctx, observe, report); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("observation created state or returned a false receipt: %v", err)
	}
	foreign := seal
	foreign.Params = maps.Clone(params)
	foreign.Params["saasArchiveSHA"] = saasHash([]byte("unrelated archive"))
	if _, err := e.Execute(ctx, foreign, report); err == nil {
		t.Fatal("accepted a nonmatching recycle")
	}
	unit := managedSaaSRelayUnit(ref.ID)
	running, err := output(ctx, "systemctl", "is-active", "--", unit)
	must(err)
	if strings.TrimSpace(running) != "active" {
		t.Fatalf("invalid request changed relay: %q", running)
	}
	route := base + "source-handoffs/" + request
	type input struct {
		saasintegration.SiteLifecycleSpec
		Confirmation string `json:"confirmation,omitempty"`
	}
	submit := input{SiteLifecycleSpec: saasintegration.SiteLifecycleSpec{SiteRecycleBaseline: recycled.SiteRecycleBaseline,
		Recycle: recycled.Request, Archive: recycled.Backup.SHA256, TargetNode: target, TargetRequest: targetRequest, HandoffDomains: recycled.DomainsSHA}}
	if recycled.DomainsSHA != "" {
		legacy := submit
		legacy.HandoffDomains = ""
		send("POST", route+"/preflight", legacy, 409)
	}
	var confirm saasintegration.SiteLifecycleConfirmation
	var accepted, receipt saasintegration.SiteLifecycleReceipt
	// The target requires DNS to point at its own ingress before preparing.
	// Move the fixture's hostname away from the source without touching its
	// running 410. Ordinary lifecycle observation must still enforce public DNS.
	if os.Getenv("OPSVIEW_SAAS_SITE_SYSTEMD_FIXTURE") != "isolated-container" {
		t.Fatal("DNS reassignment test requires the isolated fixture container")
	}
	hosts, err := os.ReadFile("/etc/hosts")
	must(err)
	domain := ref.Config.String("domains")
	var otherHosts []string
	for line := range strings.SplitSeq(string(hosts), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 1 && fields[1] == domain {
			if len(fields) != 2 {
				t.Fatal("source hostname must have its own fixture entry")
			}
			continue
		}
		otherHosts = append(otherHosts, line)
	}
	const reassignedIP = "192.0.2.71"
	t.Cleanup(func() { must(os.WriteFile("/etc/hosts", hosts, 0644)) })
	must(os.WriteFile("/etc/hosts", []byte(strings.Join(otherHosts, "\n")+"\n"+reassignedIP+" "+domain+"\n"), 0644))
	dnsDeadline, stopDNS := context.WithTimeout(ctx, 12*time.Second)
	defer stopDNS()
	must(retrySaaSLifecycleProbe(dnsDeadline, func(ctx context.Context) error {
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", domain+".")
		if err != nil || len(ips) != 1 || ips[0].Unmap() != netip.MustParseAddr(reassignedIP) {
			return errors.New("fixture DNS has not moved to the target")
		}
		return nil
	}))
	var recycleNow saasintegration.SiteLifecycleReceipt
	must(json.Unmarshal(send("GET", base+"recycle-requests/"+recycled.Request, nil, 200), &recycleNow))
	if recycleNow.State != "reconcile" {
		t.Fatalf("normal recycle observation ignored changed DNS: %+v", recycleNow)
	}
	send("GET", route+"/download", nil, 404)
	send("POST", route+"/preflight", submit, 200)
	must(json.Unmarshal(send("POST", route+"/preflight", submit, 200), &confirm))
	submit.Confirmation = confirm.Confirmation
	wrongTarget := submit
	wrongTarget.TargetNode = security.ID()
	send("PUT", route, wrongTarget, 409)
	must(json.Unmarshal(send("PUT", route, submit, 202), &accepted))
	if accepted.Task == "" || accepted.State != "queued" {
		t.Fatal(accepted)
	}
	poll := func(state string) {
		t.Helper()
		for deadline := time.Now().Add(14 * time.Second); time.Now().Before(deadline); {
			must(json.Unmarshal(send("GET", route, nil, 200), &receipt))
			if receipt.State == state && receipt.Task == accepted.Task {
				return
			}
			time.Sleep(60 * time.Millisecond)
		}
		events, _ := store.Events(accepted.Task, 0)
		t.Fatalf("wanted %s: %+v events=%+v", state, receipt, events)
	}
	poll("interrupted")
	if receipt.CanCancel || !receipt.CanContinue || receipt.SQLite != nil {
		t.Fatal(receipt)
	}
	send("GET", route+"/download", nil, 409)
	send("POST", route+"/cancel", nil, 409)
	send("PUT", route, wrongTarget, 409)
	send("POST", "sites/"+foreignSite+"/source-handoffs/"+request+"/preflight", submit.SiteLifecycleSpec, 404)
	tryRestore := input{SiteLifecycleSpec: saasintegration.SiteLifecycleSpec{SiteRecycleBaseline: recycled.SiteRecycleBaseline,
		Recycle: recycled.Request, Archive: recycled.Backup.SHA256}}
	send("POST", base+"restore-requests/"+security.ID()+"/preflight", tryRestore, 409)
	if _, err := store.Enqueue(model.Operation{Name: "site.certificate", Resource: ref}); !errors.Is(err, saasintegration.ErrActivationBusy) {
		t.Fatalf("source handoff did not retain panel hold: %v", err)
	}
	var managed saasintegration.ManagedSite
	must(json.Unmarshal(send("GET", strings.TrimSuffix(base, "/"), nil, 200), &managed))
	if managed.Lifecycle != "source_handoff_pending" {
		t.Fatal(managed)
	}
	writePolicy(false)
	send("POST", route+"/continue", nil, 403)
	send("GET", route+"/download", nil, 403)
	writePolicy(true)
	must(json.Unmarshal(send("POST", route+"/continue", nil, 202), &receipt))
	if receipt.Task != accepted.Task {
		t.Fatal(receipt)
	}
	poll("sealed")
	if receipt.SQLite == nil || receipt.TargetNode != target || receipt.TargetRequest != targetRequest || receipt.Stopped.Installed != revision {
		t.Fatal(receipt)
	}
	signer, err := e.saasHandoffSigner()
	must(err)
	pub := signer.Public().(ed25519.PublicKey)
	clear(signer)
	a := receipt.Attestation
	if a == nil || !a.Verify(pub) || a.Payload != *receipt.SQLite || a.Release != revision ||
		a.TargetNode != target || a.TargetRequest != targetRequest || a.Entrance != saasHash(nginx) || a.SealedAt != receipt.SealedAt || a.DomainsSHA != recycled.DomainsSHA {
		t.Fatal("source receipt does not authenticate the original physical seal")
	}
	must(json.Unmarshal(send("GET", strings.TrimSuffix(base, "/"), nil, 200), &managed))
	if managed.Lifecycle != "source_handoff_recorded" {
		t.Fatal(managed)
	}
	var diagnostics struct {
		Operations []saasintegration.SiteOperation
	}
	must(json.Unmarshal(send("GET", base+"diagnostics/operations", nil, 200), &diagnostics))
	seen := false
	for _, operation := range diagnostics.Operations {
		seen = seen || operation.Request == request && operation.Action == "site_source_handoff" && operation.State == "succeeded"
	}
	if !seen {
		t.Fatal("source handoff task is missing from site-scoped diagnostics")
	}

	var duplicate saasintegration.SiteLifecycleReceipt
	must(json.Unmarshal(send("PUT", route, submit, 202), &duplicate))
	if duplicate.Task != receipt.Task || duplicate.State != "reconcile" || duplicate.SQLite != nil {
		t.Fatal(duplicate)
	}
	must(json.Unmarshal(send("GET", base+"recycle-requests/"+recycled.Request, nil, 200), &duplicate))
	if duplicate.State != "superseded" {
		t.Fatal(duplicate)
	}
	send("POST", base+"restore-requests/"+security.ID()+"/preflight", tryRestore, 409)
	sealed, err := e.Execute(ctx, observe, report)
	must(err)
	if sealed.String("state") != "sealed" || sealed.String("sqlite_sha256") != receipt.SQLite.SHA256 {
		t.Fatal("source API receipt disagrees with executor seal")
	}
	seed := filepath.Join(e.Root, saasHandoffKeyDirectory, saasHandoffSigningSeed)
	must(os.Rename(seed, seed+".saved"))
	func() {
		defer func() { must(os.Rename(seed+".saved", seed)) }()
		if _, err := e.Execute(ctx, observe, report); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("lost signing key still allowed a source seal read: %v", err)
		}
		if _, err := os.Lstat(seed); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("reading a seal replaced its signing identity: %v", err)
		}
	}()
	foreign.Params["saasArchiveSHA"], foreign.Params["saasTargetNode"] = recycled.Backup.SHA256, security.ID()
	if _, err := e.Execute(ctx, foreign, report); err == nil {
		t.Fatal("another destination obtained or replaced the original receipt")
	}
	if err := (&Engine{Root: e.Root}).SetSaaSMessageRelay(ctx, ref.ID, true); err == nil {
		t.Fatal("sealed source relay could restart")
	}
	restore := seal
	restore.Name, restore.Params = saasSiteRecover, maps.Clone(params)
	restore.Params["saasRequest"] = security.ID()
	if _, err := e.Execute(ctx, restore, report); err == nil {
		t.Fatal("sealed source could be restored to the original node")
	}
	visit("/", 410, true)
	neighbor()

	// Expiry uses the dedicated site's policy, and must not replace the
	// original recycle entrance with a legacy Nginx configuration.
	local, err := e.load(ref.ID)
	must(err)
	unchanged := maps.Clone(local.Config)
	local.Config["expiresAt"] = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	must(e.save(local))
	e.enforceSiteExpiry(ctx)
	after, err := os.ReadFile(ingress)
	must(err)
	if string(after) != string(nginx) {
		t.Fatal("generic expiry rewrote a sealed source entrance")
	}
	local.Config = unchanged
	must(e.save(local))
	visit("/", 410, false)
	neighbor()

	stage := t.TempDir()
	must(os.Chmod(stage, 0700))
	socket := filepath.Join(stage, "executor.sock")
	listen, err := net.Listen("unix", socket)
	must(err)
	restarted := &Engine{Root: e.Root, Vault: e.Vault}
	instance := &http.Server{Handler: http.HandlerFunc(restarted.handle), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = instance.Serve(listen) }()
	defer instance.Close()
	client := NewClient(socket)
	num, ok := sealed["sqlite_bytes"].(int64)
	if !ok {
		t.Fatal("missing SQLite archive size")
	}
	desc := saasruntime.PortableSQLiteState{Format: sealed.Int("sqlite_format"), Site: site, Bytes: num, SHA256: sealed.String("sqlite_sha256")}
	dl := SaaSSourceHandoffDownload{Node: node, Site: site, Resource: ref.ID, Principal: original.Params.String("saasPrincipal"),
		Target: target, TargetRequest: targetRequest, Request: request, Payload: desc, DomainsSHA: recycled.DomainsSHA}
	receivedFile := filepath.Join(stage, "private.sqlite")
	file, err := os.OpenFile(receivedFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	must(err)
	wrong := dl
	wrong.Principal = security.ID()
	if err := client.FetchSaaSSourceHandoff(ctx, wrong, file); err == nil {
		t.Fatal("another machine principal read the sealed state")
	}
	must(client.FetchSaaSSourceHandoff(ctx, dl, file))
	must(file.Close())
	streamed := send("GET", route+"/download", nil, 200)
	if int64(len(streamed)) != desc.Bytes || saasHash(streamed) != desc.SHA256 {
		t.Fatal("machine API returned bytes that disagree with the seal")
	}
	writePolicy(false)
	send("GET", route+"/download", nil, 403)
	writePolicy(true)
	remoteFile := filepath.Join(stage, "machine.sqlite")
	must(os.WriteFile(remoteFile, streamed, 0600))
	targetStage := t.TempDir()
	must(os.Chmod(targetStage, 0700))
	must(saasruntime.PreparePortableSQLiteRestore(ctx, remoteFile, targetStage, site, desc))
	restored, err := saasruntime.OpenMessages(ctx, targetStage, site)
	must(err)
	defer restored.Close()
	pending, err := restored.Pending(ctx, 8)
	must(err)
	if len(pending) != 1 || string(pending[0].Payload) != string(payload) {
		t.Fatal("portable SQLite did not preserve the latest outbox")
	}
	verify, err := sql.Open("sqlite", "file:"+filepath.Join(targetStage, "messages.sqlite")+"?mode=ro")
	must(err)
	defer verify.Close()
	var count int
	must(verify.QueryRowContext(ctx, "SELECT value FROM counters WHERE document=431270").Scan(&count))
	if count != 72 {
		t.Fatal("portable SQLite used the old backup counters")
	}
	t.Log("verified mTLS source handoff and Unix transfer after HTTP(S) 410; resumed the same task after a real executor exit, and verified the source restore and relay fences")

	// The privileged executor receives these only after orchestration has
	// confirmed target activation; this fixture exercises the source side.
	retire := seal
	retire.Name, retire.Params = saasSourceHandoffRetire, maps.Clone(seal.Params)
	retire.Params["saasRetirePayload"] = desc.SHA256
	retire.Params["saasRetireTargetTask"] = security.ID()
	retire.Params["saasRetireTargetHold"] = security.ID()
	retire.Params["saasRetireTargetVersion"] = 4
	retirementPath := route + "/retirement"
	spec := saasintegration.SourceRetirementSpec{
		TargetNode: target, TargetRequest: targetRequest, TargetTask: retire.Params.String("saasRetireTargetTask"),
		TargetHold: retire.Params.String("saasRetireTargetHold"), TargetVersion: 4, AccessMode: "disabled",
		Manifest: receipt.Manifest, Payload: desc.SHA256,
	}
	var retirementInput any = spec
	var targetSign ed25519.PrivateKey
	if recycled.DomainsSHA != "" {
		send("PUT", retirementPath, spec, 409)
		retirementPath = route + "/domain-retirement"
		targetPublic, signingKey, err := ed25519.GenerateKey(nil)
		must(err)
		targetSign = signingKey
		defer clear(targetSign)
		evidence := saasintegration.TargetDomainRuntimeEvidence{Source: a.HandoffClaim, Task: spec.TargetTask,
			Spec: saasintegration.TargetDomainRuntimeSpec{Version: spec.TargetVersion, Payload: spec.TargetHold, Manifest: spec.Manifest},
			Proof: saasintegration.TargetDomainRuntimeProof{ConfigHash: saasHash([]byte("target primary")), Ingress: saasHash([]byte("target group")),
				Domains: recycled.DomainsSHA, Certificates: saasHash([]byte("target certificate set")), Revision: targetRequest, PolicyVersion: 1}}
		live, err := evidence.Sign(targetSign, time.Now())
		must(err)
		send("PUT", retirementPath, live, 409)
		peers := filepath.Join(e.Root, saasHandoffPeerDirectory)
		if err := os.Mkdir(peers, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			t.Fatal(err)
		}
		must(os.WriteFile(filepath.Join(peers, target+".pub"), []byte(base64.RawURLEncoding.EncodeToString(targetPublic)), 0600))
		stale, err := evidence.Sign(targetSign, time.Now().Add(-6*time.Minute))
		must(err)
		send("PUT", retirementPath, stale, 400)
		spec = saasintegration.DomainSourceRetirementSpec(evidence)
		retire.Params["saasRetireTargetPolicy"], retire.Params["saasRetireDomainAttestation"] = spec.TargetPolicy, live
		retirementInput = live
	}
	send("GET", retirementPath, nil, 404)
	foreignPath := strings.Replace(retirementPath, base, "sites/"+foreignSite+"/", 1)
	send("GET", foreignPath, nil, 404)
	if recycled.DomainsSHA == "" {
		send("PUT", foreignPath, retirementInput, 404)
	} else {
		send("PUT", foreignPath, retirementInput, 400)
	}
	writePolicy(false)
	send("PUT", retirementPath, retirementInput, 403)
	writePolicy(true)
	if recycled.DomainsSHA == "" {
		badSpec := spec
		badSpec.AccessMode = "enabled"
		send("PUT", retirementPath, badSpec, 400)
		badSpec = spec
		badSpec.TargetRequest = security.ID()
		send("PUT", retirementPath, badSpec, 409)
	}
	checkRetired := retire
	checkRetired.Name = saasSourceRetireObserve
	checkRetired.Params = maps.Clone(retire.Params)
	delete(checkRetired.Params, "saasRetireDomainAttestation")
	if result, err := e.Execute(ctx, checkRetired, report); err != nil || result.String("state") != "missing" {
		t.Fatalf("missing retirement returned a receipt: %v", err)
	}
	wrongRetire := retire
	wrongRetire.Params = maps.Clone(retire.Params)
	wrongRetire.Params["saasRetirePayload"] = strings.Repeat("f", 64)
	if _, err := e.Execute(ctx, wrongRetire, report); err == nil {
		t.Fatal("wrong visitor state was allowed to retire source")
	}
	visit("/", 410, false)
	interrupted, stop := context.WithCancel(ctx)
	if _, err := e.Execute(interrupted, retire, func(line string) {
		if line == saasSourceRetirementUnmounted {
			stop()
		}
	}); err == nil {
		stop()
		t.Fatal("interrupted retirement reported success")
	}
	stop()
	if _, err := os.Lstat(ingress); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("fixture did not interrupt after removing the exact ingress: %v", err)
	}
	recon, err := restarted.Execute(ctx, checkRetired, report)
	if err != nil {
		t.Fatalf("observe interrupted retirement: %v", err)
	}
	var reconAPI saasintegration.SourceRetirementReceipt
	must(json.Unmarshal(send("GET", retirementPath, nil, 200), &reconAPI))
	if reconAPI.State != "reconcile" || reconAPI.RetiredAt != "" || reconAPI.Live != nil || reconAPI.SourceRetirementSpec != spec {
		t.Fatal("interrupted operation did not stick to the original retirement", reconAPI)
	}
	if recon.String("state") != "reconcile" {
		t.Fatal("missing file was taken as retirement proof", recon)
	}
	// Change the target activation identity after interrupting; even though
	// the source config is absent this cannot reuse the prepared retirement.
	wrongRetire.Params["saasRetirePayload"] = desc.SHA256
	wrongRetire.Params["saasRetireTargetTask"] = security.ID()
	if _, err := restarted.Execute(ctx, wrongRetire, report); err == nil {
		t.Fatal("retirement switched to another target activation")
	}
	if recycled.DomainsSHA != "" {
		drift := spec.Domain
		drift.Proof.PolicyVersion++
		different, err := drift.Sign(targetSign, time.Now())
		must(err)
		send("PUT", retirementPath, different, 409)
		fresh, err := spec.Domain.Sign(targetSign, time.Now())
		must(err)
		retire.Params["saasRetireDomainAttestation"] = fresh
		retirementInput = fresh
	} else {
		badSpec := spec
		badSpec.TargetTask = security.ID()
		send("PUT", retirementPath, badSpec, 409)
	}
	var recorded, fresh saasintegration.SourceRetirementReceipt
	must(json.Unmarshal(send("PUT", retirementPath, retirementInput, 202), &recorded))
	if recorded.State != "recorded" || recorded.RetiredAt != "" || recorded.Live != nil || recorded.SourceRetirementSpec != spec {
		t.Fatal("retirement write returned proof without an independent read", recorded)
	}
	must(json.Unmarshal(send("GET", retirementPath, nil, 200), &fresh))
	retired, err := restarted.Execute(ctx, retire, report)
	must(err)
	currentProof, err := restarted.Execute(ctx, checkRetired, report)
	if err != nil {
		t.Fatalf("observe completed retirement: %v", err)
	}
	if fresh.State != "retired" || fresh.RetiredAt != retired.String("retired_at") || fresh.SourceRetirementSpec != spec ||
		retired.String("state") != "retired" || currentProof.String("retired_at") != retired.String("retired_at") ||
		retired.String("target_task_id") != retire.Params.String("saasRetireTargetTask") || retired.String("archive_sha256") != recycled.Backup.SHA256 {
		t.Fatal("retirement proof did not preserve the source and target identities", retired, currentProof)
	}
	if recycled.DomainsSHA != "" {
		if fresh.Live == nil || !fresh.Live.Verify(pub, time.Now()) || fresh.Live.Domain != spec.Domain || fresh.Live.RetiredAt != fresh.RetiredAt {
			t.Fatal("source did not independently sign the live group retirement evidence")
		}
		// Remount the saved vhost, then remove its file without a reload.
		// An on-disk verification alone would falsely return a signature.
		inst, err := restarted.load(ref.Config.String("instanceId"))
		must(err)
		nginxBase := filepath.Join(restarted.Root, "instances", inst.ID)
		before, err := saasNginxProcesses(ctx, nginxBase)
		must(err)
		must(os.WriteFile(ingress, nginx, 0644))
		must(restarted.nginx(ctx, inst, report, "-s", "reload"))
		drainCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		must(waitSaaSNginxDrain(drainCtx, nginxBase, before, true))
		cancel()
		visit("/", 410, false)
		must(os.Remove(ingress))
		send("GET", retirementPath, nil, 409)
		must(restarted.saasDrainReclaimWeb(ctx, inst, []string{domain}))
		must(json.Unmarshal(send("GET", retirementPath, nil, 200), &fresh))
		if fresh.Live == nil || !fresh.Live.Verify(pub, time.Now()) {
			t.Fatal("source could not verify retirement after the old workers drained")
		}
	}
	// The same private package is retained even after removing the public entry.
	later, err := os.OpenFile(filepath.Join(stage, "retired-private.sqlite"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	must(err)
	must(client.FetchSaaSSourceHandoff(ctx, dl, later))
	must(later.Close())
	if err := restarted.SetSaaSMessageRelay(ctx, ref.ID, true); err == nil {
		t.Fatal("physical retirement lost the source relay fence")
	}
	neighbor()
	t.Logf("SQLite retirement resumed after removal, verified the old web server workers or process exited, preserved archives and left the neighboring ingress online; domain group=%v", recycled.DomainsSHA != "")
}
