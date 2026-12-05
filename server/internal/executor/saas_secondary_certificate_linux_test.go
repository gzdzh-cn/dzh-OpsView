//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"opsview/internal/logic"
	"opsview/internal/model"
	api "opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
	"opsview/internal/security"
	"opsview/internal/service"
)

func testSecondaryAliasQueue(t *testing.T, ctx context.Context, app *logic.App, ref model.Resource, base api.DomainChangeSpec,
	addresses []netip.Addr, key api.ActivationKey, grant api.ProvisionGrant, allowlist string, publish func(string) model.Resource) {
	t.Helper()
	const host = "secondary-workflow.opsview.invalid"
	primary := ref.Config.String("domains")
	change := api.SiteAliasChange{Version: base.Version, Active: base.Active, Manifest: base.Manifest, Domain: host, RedirectHTTP: true}
	submit := func(key api.ActivationKey, spec api.SiteAliasChange) api.SiteAliasReservation {
		t.Helper()
		authorize := func() bool { return api.AuthorizeSiteAlias(allowlist, key, ref.ID, primary, spec, grant) }
		rec, err := app.Store.SubmitSaaSSiteAlias(ctx, key, ref.ID, spec, grant, "local-fixture", logic.SaaSAuthorityTaken, authorize)
		if err != nil || rec.State != "queued" {
			t.Fatalf("secondary request was not queued: %+v %v", rec, err)
		}
		return rec
	}
	wait := func(key api.ActivationKey, queued api.SiteAliasReservation, state string) api.SiteAliasReservation {
		t.Helper()
		until := time.Now().Add(45 * time.Second)
		for time.Now().Before(until) {
			rec, err := app.Store.SaaSSiteAliasRequest(ctx, key, ref.ID)
			if err == nil && rec.Task == queued.Task && rec.State == state {
				return rec
			}
			if err != nil || rec.State != "queued" && rec.State != "running" {
				events, _ := app.Store.Events(queued.Task, 0)
				t.Fatalf("expected secondary queue state %s: %+v %v %+v", state, rec, err, events)
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("secondary task did not settle", state)
		return api.SiteAliasReservation{}
	}
	queued := submit(key, change)
	lost := wait(key, queued, "interrupted")
	if !lost.CanContinue || lost.CanCancel || lost.ResultVersion != 0 {
		t.Fatal("cutover without receipt lost the reservation", lost)
	}
	for _, ip := range addresses {
		check, stop := context.WithTimeout(ctx, 3*time.Second)
		err := saasProbeSecondaryHTTP(check, host, ip, true)
		stop()
		if err != nil {
			events, _ := app.Store.Events(queued.Task, 0)
			t.Fatalf("process did not reach the cutover boundary: %v %+v", err, events)
		}
	}
	authorize := func() bool { return api.AuthorizeSiteAlias(allowlist, key, ref.ID, primary, change, grant) }
	retry, err := app.Store.ContinueSaaSSiteAlias(ctx, key, ref.ID, grant, "local-fixture", logic.SaaSAuthorityTaken, authorize)
	if err != nil || retry.Task != queued.Task || retry.State != "queued" {
		t.Fatal("could not continue the same alias request", retry, err)
	}
	if rec := wait(key, queued, "recorded"); rec.ResultVersion != 1 {
		t.Fatal("initial binding did not record version 1", rec)
	}
	var certificate string
	if err := app.Store.DB.QueryRowContext(ctx, "SELECT certificate_sha256 FROM saas_site_alias_bindings WHERE domain=?", host).Scan(&certificate); err != nil {
		t.Fatal(err)
	}
	old := ref
	if publish != nil {
		ref = publish(certificate)
		change.Version, change.Active = ref.Revision, ref.Config.String("saasManagedRevision")
		// The callback rolls back to the same sealed content under a new
		// activation revision, so its manifest remains the same.
	}
	redirect := key
	redirect.Request = security.ID()
	update := change
	update.Previous, update.BindingVersion, update.RedirectHTTP = host, 1, false
	if rec := wait(redirect, submit(redirect, update), "recorded"); rec.ResultVersion != 2 {
		t.Fatal("changed redirect did not record version 2", rec)
	}
	var unchanged string
	if err := app.Store.DB.QueryRowContext(ctx, "SELECT certificate_sha256 FROM saas_site_alias_bindings WHERE domain=?", host).Scan(&unchanged); err != nil || unchanged != certificate {
		t.Fatal("changing redirect reissued the certificate", err)
	}
	readCertificate := func() (string, string) {
		t.Helper()
		var leaf, end string
		if err := app.Store.DB.QueryRowContext(ctx, "SELECT certificate_sha256,certificate_not_after FROM saas_site_alias_bindings WHERE domain=?", host).Scan(&leaf, &end); err != nil {
			t.Fatal(err)
		}
		return leaf, end
	}
	oldLeaf, oldEnd := readCertificate()
	renew := update
	renew.BindingVersion, renew.RenewSHA = 2, oldLeaf
	bad := renew
	bad.RenewSHA = strings.Repeat("f", 64)
	renewalKey := key
	renewalKey.Request = managedWorkflowSecondaryRenewalRequest
	if _, err := app.Store.CheckSaaSSiteAliasBaseline(ctx, renewalKey, ref.ID, bad, logic.SaaSAuthorityTaken); !errors.Is(err, api.ErrActivationConflict) {
		t.Fatal("renewal allowed a stale leaf", err)
	}
	bad = renew
	bad.RedirectHTTP = true
	if _, err := app.Store.CheckSaaSSiteAliasBaseline(ctx, renewalKey, ref.ID, bad, logic.SaaSAuthorityTaken); !errors.Is(err, api.ErrActivationConflict) {
		t.Fatal("renewal allowed changing the redirect", err)
	}
	checker := &logic.SaaSActivation{App: app}
	if got, err := checker.CheckSiteAlias(ctx, renewalKey, ref.ID, renew); err != nil || got != primary {
		t.Fatal("read-only renewal preflight failed", got, err)
	}
	if _, err := app.Store.SaaSSiteAliasRequest(ctx, renewalKey, ref.ID); !errors.Is(err, api.ErrActivationMissing) {
		t.Fatal("renewal preflight created a task", err)
	}
	if _, err := os.Lstat(filepath.Join(app.Root, saasSecondaryOrderPath(ref.ID, renewalKey.Request))); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("renewal preflight modified private issuance state")
	}
	observeLeaf := func(want string) {
		t.Helper()
		bound, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		for _, ip := range addresses {
			tr := &http.Transport{TLSClientConfig: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, VerifyConnection: func(s tls.ConnectionState) error {
				if len(s.PeerCertificates) == 0 || saasHash(s.PeerCertificates[0].Raw) != want {
					return errSaaSConflict
				}
				return nil
			}}, DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(ip.String(), "443"))
			}}
			req, err := http.NewRequestWithContext(bound, "GET", "https://"+host+"/", nil)
			if err != nil {
				t.Fatal(err)
			}
			res, err := (&http.Client{Transport: tr}).Do(req)
			if err != nil {
				t.Fatal("incorrect live secondary certificate", err)
			}
			res.Body.Close()
			tr.CloseIdleConnections()
		}
	}
	revert := key
	revert.Request = managedWorkflowSecondaryRevertRequest
	failure := wait(revert, submit(revert, renew), "failed")
	if failure.ResultVersion != 0 || failure.CanContinue || failure.CanCancel {
		t.Fatal("rollback left a false success", failure)
	}
	if leaf, end := readCertificate(); leaf != oldLeaf || end != oldEnd {
		t.Fatal("rollback changed the registered certificate")
	}
	observeLeaf(oldLeaf)
	pending := submit(renewalKey, renew)
	for attempt := 0; attempt < 3; attempt++ {
		stopped := wait(renewalKey, pending, "interrupted")
		if !stopped.CanContinue || stopped.CanCancel || stopped.ResultVersion != 0 || stopped.RenewSHA != oldLeaf {
			t.Fatal("renewal lost its original reservation", stopped)
		}
		if leaf, end := readCertificate(); leaf != oldLeaf || end != oldEnd {
			t.Fatal("renewal registered an unconfirmed certificate")
		}
		if attempt < 2 {
			observeLeaf(oldLeaf)
		}
		grantStillValid := func() bool { return api.AuthorizeSiteAlias(allowlist, renewalKey, ref.ID, primary, renew, grant) }
		retried, err := app.Store.ContinueSaaSSiteAlias(ctx, renewalKey, ref.ID, grant, "local-fixture", logic.SaaSAuthorityTaken, grantStillValid)
		if err != nil || retried.Task != pending.Task || retried.State != "queued" {
			t.Fatal("could not resume renewal", retried, err)
		}
	}
	if rec := wait(renewalKey, pending, "recorded"); rec.ResultVersion != 3 {
		t.Fatal("renewal did not record version 3", rec)
	}
	leaf, end := readCertificate()
	if !renew.AcceptsRenewal(oldEnd, leaf, end) {
		t.Fatal("renewal registered an invalid leaf or expiry")
	}
	observeLeaf(leaf)
	t.Log("secondary renewal: old certificate restored after cancellation, original request resumed before ordering, after issuance and after cutover, new leaf pinned on both addresses")
	remove := key
	remove.Request = security.ID()
	update.Domain, update.BindingVersion = "", 3
	if rec := wait(remove, submit(remove, update), "recorded"); rec.ResultVersion != 4 {
		t.Fatal("removal did not record version 4", rec)
	}
	stale := model.Operation{Name: saasSecondaryChange, Resource: old, Params: model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request,
		"saasExpected": base.Active, "saasManifest": base.Manifest, "newAlias": host, "aliasRedirectHTTPS": true,
		"saasNodeAddresses": addresses, "acmeContact": "test@opsview.invalid", "aliasPlan": api.SiteAliasPlan{},
	}}
	if _, err := app.Executor.Execute(ctx, stale, func(string) {}); err == nil {
		t.Fatal("stale panel baseline recreated the removed alias")
	}
	final, err := app.Store.ResourceContext(ctx, ref.ID)
	if err != nil || final.Revision != ref.Revision || final.Config.String("configHash") != ref.Config.String("configHash") ||
		final.Config.String("saasTLSFingerprint") != ref.Config.String("saasTLSFingerprint") ||
		final.Config.String("saasManagedRevision") != ref.Config.String("saasManagedRevision") {
		t.Fatal("secondary operations changed the primary registration", err)
	}
	stale.Name, stale.Resource = "site.saas-managed-observe", final
	stale.Params["saasRequest"] = change.Active
	if _, err := app.Executor.Execute(ctx, stale, func(string) {}); err == nil {
		t.Fatal("publication observation trusted a restored alias generation")
	}
	t.Log("secondary queue: original interrupted request reconciled, redirect reused certificate, removal recorded, stale replay denied")
}

func testSecondaryCertificateStaging(t *testing.T, ctx context.Context, e *Engine, withCrash, plain service.Executor, ref model.Resource,
	key api.ActivationKey, baseline api.DomainChangeSpec, addresses []netip.Addr, roots *x509.CertPool, nginxConfig string, checkPrimary func()) {
	t.Helper()
	const host = "secondary-workflow.opsview.invalid"
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	primary := read(nginxConfig)
	cert := filepath.Join(e.Root, "sites", ref.ID, "cert", "fullchain.pem")
	primaryCert := read(cert)
	stage := model.Operation{Name: saasSecondaryCertificateStage, Resource: ref, Params: model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request,
		"saasExpected": baseline.Active, "saasManifest": baseline.Manifest, "newAlias": host,
		"aliasRedirectHTTPS": true, "saasNodeAddresses": addresses, "acmeContact": "test@opsview.invalid",
	}}
	emit := func(line string) { t.Log(line) }
	if _, err := withCrash.Execute(ctx, stage, emit); err == nil || err.Error() != "executor reply interrupted" {
		t.Fatal("secondary certificate did not reach the persisted issuance boundary", err)
	}
	temporary := filepath.Join(filepath.Dir(nginxConfig), saasSecondaryChallengeName(ref.ID))
	if _, err := os.Stat(temporary); err != nil {
		t.Fatal("interrupted secondary certificate lost the original challenge listener", err)
	}
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 2 * time.Second}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+host+"/", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 404 || resp.Header.Get("X-OpsView-Revision") != "" {
		t.Fatal("temporary challenge exposed secondary content")
	}
	fresh := stage
	fresh.Params = maps.Clone(stage.Params)
	fresh.Params["saasRequest"] = security.ID()
	if _, err := plain.Execute(ctx, fresh, emit); err == nil {
		t.Fatal("another request could take over the challenge")
	}
	fresh.Params["saasRequest"], fresh.Params["aliasRedirectHTTPS"] = key.Request, false
	if _, err := plain.Execute(ctx, fresh, emit); err == nil {
		t.Fatal("changed operation could take over the original order")
	}
	again, err := plain.Execute(ctx, stage, emit)
	if err != nil || again.String("state") != "certificate_staged" || again.String("request_id") != key.Request ||
		again.String("new_domain") != host || again.String("active_revision") != baseline.Active || again.String("active_manifest_sha256") != baseline.Manifest {
		t.Fatalf("original secondary order not reconciled: %+v (%v)", again, err)
	}
	if _, err := os.Lstat(temporary); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("secondary order left a temporary vhost", err)
	}
	work, err := os.OpenRoot(filepath.Join(e.Root, saasSecondaryOrderPath(ref.ID, key.Request)))
	if err != nil {
		t.Fatal(err)
	}
	defer work.Close()
	leaf, err := saasVerifyInstalledCertificate(work, host, roots, time.Now())
	if err != nil || leaf != again.String("certificate_sha256") {
		t.Fatal("secondary certificate was not independently verified", err)
	}
	if _, err := saasVerifyInstalledCertificate(work, ref.Config.String("domains"), roots, time.Now()); err == nil {
		t.Fatal("secondary certificate was silently reused for the primary authority")
	}
	if retry, err := plain.Execute(ctx, stage, emit); err != nil || !maps.Equal(again, retry) ||
		!bytes.Equal(read(cert), primaryCert) || !bytes.Equal(read(nginxConfig), primary) {
		t.Fatal("retry changed the primary site's config, certificate or original receipt", err)
	}
	checkPrimary()
	t.Log("secondary HTTP-01: process exited after issuance; original request verified existing certificate and removed only its challenge listener")
	testSecondaryIngressCutover(t, ctx, e, ref, key, baseline, host, leaf, nginxConfig, addresses, roots, work)
	checkPrimary()
}

func testSecondaryIngressCutover(t *testing.T, ctx context.Context, e *Engine, ref model.Resource, key api.ActivationKey,
	baseline api.DomainChangeSpec, host, leaf, configFile string, addresses []netip.Addr, roots *x509.CertPool, certWork *os.Root) {
	t.Helper()
	owner := saasCandidateOwner{Node: key.Node, Principal: key.Principal, Site: key.Site, Resource: ref.ID}
	instance, err := e.load(ref.Config.String("instanceId"))
	if err != nil {
		t.Fatal(err)
	}
	managed, err := os.OpenRoot(filepath.Join(e.Root, "saas-managed", ref.ID))
	if err != nil {
		t.Fatal(err)
	}
	defer managed.Close()
	ingress, err := os.OpenRoot(filepath.Dir(configFile))
	if err != nil {
		t.Fatal(err)
	}
	defer ingress.Close()
	primary, err := saasSecondaryPrimaryBaseline(managed, ref, owner, baseline)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := managed.Lstat("policy.json")
	if err != nil {
		t.Fatal(err)
	}
	gid := int(policy.Sys().(*syscall.Stat_t).Gid)
	layout, err := saasLoadLayout(managed, baseline.Manifest)
	if err != nil || layout.Runtime == nil || saasCheckVersion(ctx, managed, baseline.Manifest, layout) != nil {
		t.Fatal("missing sealed runtime layout", err)
	}
	baseRel := filepath.Join("versions", baseline.Manifest)
	raw, err := saasRead(managed, filepath.Join(baseRel, "runtime.json"), layout.Runtime.Size)
	if err != nil || saasHash(raw) != layout.Runtime.SHA256 {
		t.Fatal("incorrect sealed runtime definition", err)
	}
	def, err := saasruntime.DecodeDefinition(raw, key.Site, layout.Release, func(path, device string) bool {
		return slices.ContainsFunc(layout.Files, func(f api.StaticFile) bool { return f.URL == path && f.Device == device })
	})
	if err != nil {
		t.Fatal(err)
	}
	spec := api.SiteAliasChange{Version: ref.Revision, Active: baseline.Active, Manifest: baseline.Manifest, Domain: host, RedirectHTTP: true}
	binding, err := e.saasInstallSecondaryCertificate(ref, primary, key, spec, certWork, ingress, leaf)
	if err != nil {
		t.Fatal(err)
	}
	binding.Version = 1
	registry := saasSecondaryRegistry{Owner: owner, Primary: primary.Domain, Items: []saasSecondaryBinding{binding}}
	enabled, err := registry.render(e, layout, filepath.Join(managed.Name(), baseRel),
		filepath.Join(saasManagedSocketDir(e.Root, ref.ID, baseline.Manifest), "site.sock"), def, primary.Version, addresses)
	if err != nil {
		t.Fatal(err)
	}
	access := enabled.Grant
	empty := saasSecondarySnapshot{}
	apply := func(ctx context.Context, work *os.Root, request string, before, after saasSecondarySnapshot, log func(string)) (string, error) {
		t.Helper()
		change := saasSecondarySwitch{Owner: owner, Instance: instance.ID, Request: request, Primary: primary.Domain,
			PrimaryHash: primary.ConfigHash, Publication: primary.Version, Before: before.digest(), After: after.digest()}
		e.siteMu.Lock()
		defer e.siteMu.Unlock()
		return e.saasSwitchSecondaryIngress(ctx, managed, work, ingress, instance, gid, change, before, after,
			func(ctx context.Context, useAfter bool) error {
				if _, err := e.saasVerifyManagedLive(ctx, ref, primary, addresses); err != nil {
					return err
				}
				state := before
				if useAfter {
					state = after
				}
				if len(state.Conf) == 0 {
					return e.saasDrainReclaimNginx(ctx, instance, []string{"server_name " + host + ";"})
				}
				diag, err := e.saasManagedDiagnostic(ctx, ref.ID, host, primary, layout)
				if err != nil || diag.AliasDigest != saasHash(access) || diag.Policy != "enabled" {
					return errors.New("active runtime did not verify secondary grant")
				}
				return saasProbeSecondaryIngress(ctx, key.Site, primary.Domain, host, addresses, leaf, roots, primary.Version, layout, true)
			}, log)
	}
	emit := func(line string) { t.Log(line) }
	// Kill a separate executor after real HTTPS is serving the alias and
	// before it can write the terminal receipt. A new request cannot resume it.
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	input := testSecondaryCutoverInput{Ref: ref, Active: primary, Target: enabled, Host: host, Leaf: leaf, GID: gid, Work: certWork.Name(),
		Addresses: addresses, Request: key.Request}
	payload, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	proc := exec.CommandContext(ctx, executable, "-test.run=^TestSaaSSecondaryCutoverExecutorExit$")
	proc.Stdin = bytes.NewReader(payload)
	proc.Env = append(os.Environ(), "OPSVIEW_SAAS_SECONDARY_EXIT_ROOT="+e.Root)
	log, err := proc.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 83 {
		t.Fatalf("secondary cutover failed to reach actual HTTPS: %v %s", err, log)
	}
	if _, err := certWork.Lstat("secondary-receipt.json"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("crashed secondary operation wrote success", err)
	}
	if state, err := apply(ctx, certWork, security.ID(), empty, enabled, emit); err == nil || state != "reconcile" {
		t.Fatalf("unrelated request took over pending secondary ingress: %s (%v)", state, err)
	}
	// The original operation verifies its installed version and finishes
	// without reloading it or rewriting the primary resource.
	if state, err := apply(ctx, certWork, key.Request, empty, enabled, func(line string) {
		emit(line)
		if strings.Contains(line, "signal process started") {
			t.Error("resume reloaded a verified secondary ingress")
		}
	}); err != nil || state != "active" {
		t.Fatalf("secondary cutover: %s (%v)", state, err)
	}
	if state, err := apply(ctx, certWork, key.Request, empty, enabled, emit); err != nil || state != "active" {
		t.Fatalf("readback of original cutover: %s (%v)", state, err)
	}
	cancelledWork, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cancelledWork.Close()
	cancelledRequest := security.ID()
	interrupt, cancel := context.WithCancel(ctx)
	defer cancel()
	if state, err := apply(interrupt, cancelledWork, cancelledRequest, enabled, empty, func(line string) {
		emit(line)
		if line == saasSecondaryProbeComplete {
			cancel()
		}
	}); err != nil || state != "rolled_back" {
		t.Fatalf("revoked secondary removal did not restore old entry: %s (%v)", state, err)
	}
	if state, err := apply(ctx, cancelledWork, cancelledRequest, enabled, empty, emit); err != nil || state != "rolled_back" {
		t.Fatalf("the rollback receipt permitted replay: %s (%v)", state, err)
	}
	removeWork, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer removeWork.Close()
	removeRequest := security.ID()
	if state, err := apply(ctx, removeWork, removeRequest, enabled, empty, emit); err != nil || state != "active" {
		t.Fatalf("secondary removal: %s (%v)", state, err)
	}
	rawConf, err := saasRead(ingress, ref.ID+".conf", 16<<20)
	if main, aliases, splitErr := saasSplitIngress(rawConf); err != nil || splitErr != nil || len(aliases) != 0 || saasHash(main) != primary.ConfigHash {
		t.Fatal("removed secondary vhost remains present", err)
	}
	if _, err := managed.Lstat(saasruntime.LocalAliasFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("removed secondary grant remains present", err)
	}
	if state, err := apply(ctx, certWork, key.Request, empty, enabled, emit); state != "reconcile" || err == nil {
		t.Fatalf("historical successful cutover could reactivate a removed alias: %s (%v)", state, err)
	}
	t.Log("secondary cutover: verified HTTPS and redirect; revoked removal restored old ingress; accepted removal drained old workers; historical bind could not replay")
}

type testSecondaryCutoverInput struct {
	Ref           model.Resource
	Active        saasManagedActive
	Target        saasSecondarySnapshot
	Host, Leaf    string
	Work, Request string
	Addresses     []netip.Addr
	GID           int
}

func TestSaaSSecondaryCutoverExecutorExit(t *testing.T) {
	root := os.Getenv("OPSVIEW_SAAS_SECONDARY_EXIT_ROOT")
	if root == "" || os.Getenv("OPSVIEW_SAAS_SITE_SYSTEMD_FIXTURE") != "isolated-container" {
		t.Skip("child process for the isolated secondary ingress test")
	}
	var input testSecondaryCutoverInput
	if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
		t.Fatal(err)
	}
	e := &Engine{Root: root}
	if err := e.Initialize(); err != nil {
		t.Fatal(err)
	}
	ref, active := input.Ref, input.Active
	inst, err := e.load(ref.Config.String("instanceId"))
	if err != nil {
		t.Fatal(err)
	}
	resolve := func(path string) *os.Root {
		t.Helper()
		dir, err := os.OpenRoot(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = dir.Close() })
		return dir
	}
	managed := resolve(filepath.Join(root, "saas-managed", ref.ID))
	work := resolve(input.Work)
	ingress := resolve(filepath.Join(root, "instances", inst.ID, "conf", "sites"))
	layout, err := saasLoadLayout(managed, active.Version.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	before, after := saasSecondarySnapshot{}, input.Target
	change := saasSecondarySwitch{Owner: active.Owner, Instance: inst.ID, Request: input.Request, Primary: active.Domain,
		PrimaryHash: active.ConfigHash, Publication: active.Version, Before: before.digest(), After: after.digest()}
	probe := func(ctx context.Context, activated bool) error {
		if _, err := e.saasVerifyManagedLive(ctx, ref, active, input.Addresses); err != nil || !activated {
			return err
		}
		return saasProbeSecondaryIngress(ctx, active.Owner.Site, active.Domain, input.Host, input.Addresses,
			input.Leaf, nil, active.Version, layout, true)
	}
	state, err := e.saasSwitchSecondaryIngress(t.Context(), managed, work, ingress, inst, input.GID, change,
		before, after, probe, func(message string) {
			if message == saasSecondaryProbeComplete {
				os.Exit(83)
			}
		})
	t.Fatalf("process did not reach the secondary cutover boundary: %s (%v)", state, err)
}
