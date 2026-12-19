//go:build linux

package executor

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
	"opsview/internal/saasruntime"
	"opsview/internal/security"
	"opsview/internal/service"
)

const managedWorkflowInterruptedRequest = "66666666666666666666666666666666"
const managedWorkflowSitePolicyRequest = "99999999999999999999999999999999"
const managedWorkflowSiteEditRequest = "95959595959595959595959595959595"
const managedWorkflowRenewalRequest = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
const managedWorkflowImportRequest = "abababababababababababababababab"
const managedWorkflowCertificateRequest = "88888888888888888888888888888888"
const managedWorkflowSecondaryCertificateRequest = "ababcdcdabcdabcdabcdabcdabcdabcd"
const managedWorkflowDomainCertificateRequest = "dadadada12341234dadadada12341234"
const managedWorkflowRecycleRequest = "54545454545454545454545454545454"
const managedWorkflowRestoreRequest = "56565656565656565656565656565656"
const managedWorkflowMigrationRequest = "57575757575757575757575757575757"
const managedWorkflowMigrationCleanupRequest = "59595959595959595959595959595959"
const managedWorkflowPurgeRequest = "58585858585858585858585858585858"
const managedWorkflowSiteRecycle = "00000000000000000000000000000000"
const managedWorkflowSiteRecover = "90909090909090909090909090909090"
const managedWorkflowReleaseReclaim = "74747474747474747474747474747474"
const managedWorkflowSecondaryRenewalRequest = "79797979797979797979797979797979"
const managedWorkflowSecondaryRevertRequest = "78787878787878787878787878787878"
const managedWorkflowSecondaryQueueRequest = "76767676767676767676767676767676"

// Run the actual managed activation in a separate process and exit after
// Nginx is verified, before the switch receipt can be written. A context
// cancellation now rolls back, so it cannot stand in for abrupt termination.
func TestSaaSManagedWorkflowExecutorExit(t *testing.T) {
	root := os.Getenv("OPSVIEW_SAAS_WORKFLOW_EXIT_ROOT")
	if root == "" || os.Getenv("OPSVIEW_SAAS_SITE_SYSTEMD_FIXTURE") != "isolated-container" {
		t.Skip("invoked by the isolated managed workflow")
	}
	var op model.Operation
	if err := json.NewDecoder(os.Stdin).Decode(&op); err != nil {
		t.Fatal(err)
	}
	e := &Engine{Root: root, testACMEDirectory: os.Getenv("OPSVIEW_SAAS_WORKFLOW_EXIT_ACME")}
	if err := e.Initialize(); err != nil {
		t.Fatal(err)
	}
	_, err := e.Execute(t.Context(), op, func(line string) {
		if os.Getenv("OPSVIEW_SAAS_WORKFLOW_EXIT_STAGE") == "1" {
			if line == saasManagedTreeStaged {
				os.Exit(83)
			}
			return
		}
		if op.Name == saasSecondaryChange {
			boundary := saasSecondaryProbeComplete
			switch os.Getenv("OPSVIEW_SAAS_WORKFLOW_EXIT_ALIAS") {
			case "prepared":
				boundary = saasSecondaryRenewalPrepared
			case "issued":
				boundary = saasSecondaryRenewalIssued
			}
			if line == boundary {
				os.Exit(83)
			}
			return
		}
		if line == saasTargetDomainIngressProbed || line == saasSourceHandoffCommitted || line == saasReclaimAtQuarantine || line == saasManagedProbeComplete || line == saasCertificateProbeComplete || line == saasDomainCertificateStaged || line == saasSitePolicyProbeComplete || line == saasDatabaseRecycleDropped || line == saasDatabaseRestoreMoved || line == saasDatabasePurgeAccountRemoved || line == saasDatabaseMigrationSwitched || line == saasMigrationSourceAccountRemoved || line == "SaaS managed HTTPS certificate verified before receipt" {
			os.Exit(83)
		}
	})
	t.Fatalf("executor failed to reach the verified ingress boundary: %v", err)
}

type saasWorkflowExit struct {
	domainPrepBlocked     atomic.Bool
	domainPrepDBReply     atomic.Bool
	domainPrepSiteReply   atomic.Bool
	domainCertificateExit atomic.Bool
	domainIngressReply    atomic.Bool
	domainPayloadReply    atomic.Bool
	domainRuntimeExit     atomic.Bool
	service.Executor
	local                                                                                                           *Engine
	report                                                                                                          func(string, ...any)
	root, acme                                                                                                      string
	used, usedACME, usedPolicy, usedRenewal, usedImport, usedRecycle, usedRestore, usedPurge, usedMove, usedCleanup atomic.Bool
	usedSecondaryCertificate                                                                                        atomic.Bool
	usedSecondaryRenewalPrepare, usedSecondaryRenewalIssue, usedSecondaryRenewalSwitch                              atomic.Bool
	usedSecondaryCutover                                                                                            atomic.Bool
	usedDomainCertificate                                                                                           atomic.Bool
	usedDomainSwitch                                                                                                atomic.Bool
	usedSiteRecycle, usedSiteRecover, usedReleaseReclaim                                                            atomic.Bool
	usedSiteEdit, usedTreeStage, usedSourceHandoff                                                                  atomic.Bool
	blockedCertificateProbe                                                                                         atomic.Bool
}

func (x *saasWorkflowExit) FetchSaaSSourceHandoff(ctx context.Context, request saasintegration.SaaSSourceHandoffDownload, out io.Writer) error {
	return x.Executor.(logic.SaaSSourceHandoffTransport).FetchSaaSSourceHandoff(ctx, request, out)
}

func (x *saasWorkflowExit) StageSaaSTargetHandoff(ctx context.Context, request saasintegration.SaaSTargetHandoffBinding, in io.Reader) (saasintegration.SaaSTargetHandoffStage, error) {
	stage, err := x.Executor.(logic.SaaSTargetHandoffTransport).StageSaaSTargetHandoff(ctx, request, in)
	if err == nil && request.IsDomainGroup() && x.domainPayloadReply.CompareAndSwap(true, false) {
		return saasintegration.SaaSTargetHandoffStage{}, errors.New("domain payload fixture: reply interrupted after write")
	}
	return stage, err
}

func (x *saasWorkflowExit) ObserveSaaSTargetHandoff(ctx context.Context, request saasintegration.SaaSTargetHandoffBinding) (saasintegration.SaaSTargetHandoffStage, error) {
	return x.Executor.(logic.SaaSTargetHandoffTransport).ObserveSaaSTargetHandoff(ctx, request)
}

func (x *saasWorkflowExit) Execute(ctx context.Context, op model.Operation, log func(string)) (model.Config, error) {
	if op.Name == "instance.saas-preflight" && op.Params.String("domain") == "handoff-hold-alias.opsview.invalid" && x.domainPrepBlocked.Load() {
		return model.Config{"blocker": "NGINX_HEALTH_UNAVAILABLE"}, nil
	}
	loseDB := op.Name == "database.create" && op.Params.String("saasMySQLTargetRequest") != "" && x.domainPrepDBReply.CompareAndSwap(true, false)
	loseSite := op.Name == "site.saas-prepare" && op.Params.String("saasDomainGroup") != "" && x.domainPrepSiteReply.CompareAndSwap(true, false)
	loseIngress := op.Name == saasTargetHandoffDomainIngressInstall && x.domainIngressReply.CompareAndSwap(true, false)
	if loseDB || loseSite || loseIngress {
		if _, err := x.Executor.Execute(ctx, op, log); err != nil {
			x.report("domain preparation fixture executor %s: %v", op.Name, err)
			return nil, err
		}
		return nil, errors.New("domain preparation fixture: reply interrupted after write")
	}
	switchActivation := op.Name == "site.saas-managed-activate" && op.Params.String("saasRequest") == managedWorkflowInterruptedRequest && x.used.CompareAndSwap(false, true)
	installCertificate := x.acme != "" && op.Name == "site.saas-prepared-certificate" && op.Params.String("saasRequest") == managedWorkflowCertificateRequest && !x.blockedCertificateProbe.Load() && x.usedACME.CompareAndSwap(false, true)
	stageSecondaryCertificate := x.acme != "" && op.Name == saasSecondaryCertificateStage && op.Params.String("saasRequest") == managedWorkflowSecondaryCertificateRequest && x.usedSecondaryCertificate.CompareAndSwap(false, true)
	if op.Name == saasSecondaryChange && op.Params.String("saasRequest") == managedWorkflowSecondaryRevertRequest {
		bound, cancel := context.WithCancel(ctx)
		defer cancel()
		return x.local.Execute(bound, op, func(line string) {
			log(line)
			if line == saasSecondaryProbeComplete {
				cancel()
			}
		})
	}
	renewal := x.acme != "" && op.Name == saasSecondaryChange && op.Params.String("saasRequest") == managedWorkflowSecondaryRenewalRequest
	exitBeforeSecondaryOrder := renewal && x.usedSecondaryRenewalPrepare.CompareAndSwap(false, true)
	exitAfterSecondaryIssue := renewal && !exitBeforeSecondaryOrder && x.usedSecondaryRenewalIssue.CompareAndSwap(false, true)
	exitAfterSecondarySwitch := renewal && !exitBeforeSecondaryOrder && !exitAfterSecondaryIssue && x.usedSecondaryRenewalSwitch.CompareAndSwap(false, true)
	switchSecondary := x.acme != "" && op.Name == saasSecondaryChange && op.Params.String("saasRequest") == managedWorkflowSecondaryQueueRequest && x.usedSecondaryCutover.CompareAndSwap(false, true)
	stageDomainCertificate := x.acme != "" && op.Name == saasDomainCertificateStage && op.Params.String("saasRequest") == managedWorkflowDomainCertificateRequest && x.usedDomainCertificate.CompareAndSwap(false, true)
	stageDomainCertificate = stageDomainCertificate || op.Name == saasTargetHandoffDomainCertificateStage && x.domainCertificateExit.CompareAndSwap(true, false)
	switchDomain := x.acme != "" && op.Name == saasDomainSwitch && op.Params.String("saasRequest") == managedWorkflowDomainCertificateRequest && x.usedDomainSwitch.CompareAndSwap(false, true)
	switchPolicy := op.Name == saasSitePolicyApply && op.Params.String("saasRequest") == managedWorkflowSitePolicyRequest && x.usedPolicy.CompareAndSwap(false, true)
	switchPolicy = switchPolicy || op.Name == saasSitePolicyApply && op.Params.String("saasRequest") == managedWorkflowSiteEditRequest && x.usedSiteEdit.CompareAndSwap(false, true)
	renewCertificate := x.acme != "" && op.Name == "site.saas-certificate-renewal" && op.Params.String("saasRequest") == managedWorkflowRenewalRequest && x.usedRenewal.CompareAndSwap(false, true)
	importCertificate := op.Name == "site.saas-certificate-renewal" && op.Params.String("saasRequest") == managedWorkflowImportRequest &&
		op.Params.String("importDigest") != "" && x.usedImport.CompareAndSwap(false, true)
	recycle := op.Name == saasMySQLRecycleOperation && op.Params.String("saasRequest") == managedWorkflowRecycleRequest && x.usedRecycle.CompareAndSwap(false, true)
	restore := op.Name == saasMySQLRestoreOperation && op.Params.String("saasRequest") == managedWorkflowRestoreRequest && x.usedRestore.CompareAndSwap(false, true)
	purge := op.Name == saasMySQLPurgeOperation && op.Params.String("saasRequest") == managedWorkflowPurgeRequest && x.usedPurge.CompareAndSwap(false, true)
	move := op.Name == saasMySQLMigrationOperation && op.Params.String("saasRequest") == managedWorkflowMigrationRequest && x.usedMove.CompareAndSwap(false, true)
	cleanup := op.Name == saasMySQLMigrationCleanupOperation && op.Params.String("saasRequest") == managedWorkflowMigrationCleanupRequest && x.usedCleanup.CompareAndSwap(false, true)
	siteRecycle := op.Name == saasSiteRecycle && op.Params.String("saasRequest") == managedWorkflowSiteRecycle && x.usedSiteRecycle.CompareAndSwap(false, true)
	doRecover := op.Name == saasSiteRecover && op.Params.String("saasRequest") == managedWorkflowSiteRecover
	treeStage := doRecover && os.Getenv("OPSVIEW_SAAS_TEST_LOST_TREE") == "1" && x.usedTreeStage.CompareAndSwap(false, true)
	siteRecover := doRecover && (treeStage || x.usedSiteRecover.CompareAndSwap(false, true))
	reclaim := op.Name == "site.saas-release-reclaim" && op.Params.String("saasRequest") == managedWorkflowReleaseReclaim && x.usedReleaseReclaim.CompareAndSwap(false, true)
	sourceHandoff := op.Name == saasSourceHandoffSeal && (sourceHandoffFixtureMode() || os.Getenv("OPSVIEW_SAAS_TEST_SOURCE_DOMAIN_SEAL") == "1") && x.usedSourceHandoff.CompareAndSwap(false, true)
	switchGroupRuntime := op.Name == saasintegration.TargetHandoffDomainRuntimeInstall && x.domainRuntimeExit.CompareAndSwap(true, false)
	if !switchGroupRuntime && !sourceHandoff && !reclaim && !cleanup && !move && !switchActivation && !installCertificate && !stageDomainCertificate && !stageSecondaryCertificate && !switchSecondary && !exitBeforeSecondaryOrder && !exitAfterSecondaryIssue && !exitAfterSecondarySwitch && !switchDomain && !switchPolicy && !renewCertificate && !importCertificate && !recycle && !restore && !purge && !siteRecycle && !siteRecover {
		result, err := x.Executor.Execute(ctx, op, log)
		if err != nil && op.Name == saasSitePolicyApply && op.Resource.Config.String("domains") == "handoff-hold.opsview.invalid" {
			x.report("adopted site policy executor: %v", err)
		}
		if err != nil && op.Name == saasSourceHandoffSeal {
			x.report("source handoff fixture worker: %v", err)
		}
		if err != nil && os.Getenv("OPSVIEW_SAAS_TEST_QUEUE_HANDOFF") == "mysql" &&
			op.Name == "site.saas-managed-activate" && op.Params.String("saasTargetHandoffReceipt") != "" {
			reason := "unclassified error"
			for _, prefix := range []string{"managed activation ingress", "managed activation candidate", "managed activation MySQL restore",
				"managed activation runtime installation", "managed activation companion restore", "site revision or request has changed", "执行器拒绝请求", "本机执行器不可用"} {
				if strings.HasPrefix(err.Error(), prefix) {
					reason = prefix
					break
				}
			}
			x.report("MySQL handoff fixture activation: %s", reason)
		}
		if err != nil && (os.Getenv("OPSVIEW_SAAS_TEST_QUEUE_HANDOFF") == "1" || os.Getenv("OPSVIEW_SAAS_TEST_QUEUE_HANDOFF") == "mysql") && op.Name == "site.saas-managed-observe" {
			for _, reason := range []string{"active release receipt mismatch", "installed restore state mismatch", "active TLS binding mismatch",
				"active release history mismatch", "active access policy mismatch", "restored runtime diagnostic unavailable",
				"restored runtime access policy mismatch", "restored HTTPS ingress not disabled"} {
				if strings.HasPrefix(err.Error(), reason+":") {
					x.report("handoff observation: %s", reason)
					break
				}
			}
		}
		return result, err
	}
	binary, err := os.Executable()
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(op)
	if err != nil {
		return nil, err
	}
	proc := exec.CommandContext(ctx, binary, "-test.run=^TestSaaSManagedWorkflowExecutorExit$")
	proc.Env = append(os.Environ(), "OPSVIEW_SAAS_WORKFLOW_EXIT_ROOT="+x.root, "OPSVIEW_SAAS_WORKFLOW_EXIT_ACME="+x.acme)
	if exitBeforeSecondaryOrder {
		proc.Env = append(proc.Env, "OPSVIEW_SAAS_WORKFLOW_EXIT_ALIAS=prepared")
	} else if exitAfterSecondaryIssue {
		proc.Env = append(proc.Env, "OPSVIEW_SAAS_WORKFLOW_EXIT_ALIAS=issued")
	}
	if treeStage {
		proc.Env = append(proc.Env, "OPSVIEW_SAAS_WORKFLOW_EXIT_STAGE=1")
	}
	proc.Stdin = bytes.NewReader(body)
	out, err := proc.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 83 {
		log(string(out))
		if x.report != nil {
			x.report("fixture executor %s did not reach its verified boundary: %v\n%s", op.Name, err, out)
		}
		return nil, errors.New("executor did not exit at the expected boundary")
	}
	log("fixture executor exited at the verified boundary, before receipt")
	return nil, errors.New("executor reply interrupted")
}

func TestSaaSManagedWorkflowSystemd(t *testing.T) {
	if os.Getenv("OPSVIEW_SAAS_SITE_SYSTEMD_FIXTURE") != "isolated-container" {
		t.Skip("run only with scripts/test-saas-systemd-linux.sh")
	}
	domain := "full-workflow.opsview.invalid"
	fixtureNode := os.Getenv("OPSVIEW_SAAS_QUEUE_NODE")
	if fixtureNode != "" && fixtureNode != "one" && fixtureNode != "two" {
		t.Fatal("invalid isolated queue fixture")
	}
	if fixtureNode == "two" {
		domain = "second-workflow.opsview.invalid"
	}
	address := "192.0.2.40"
	publicFixture := os.Getenv("OPSVIEW_SAAS_PUBLIC_QUEUE") == "1"
	contact := "test@opsview.invalid"
	if publicFixture {
		if fixtureNode != "one" {
			t.Fatal("public verification is only available to the isolated single-node fixture")
		}
		domain = os.Getenv("OPSVIEW_SAAS_PUBLIC_DOMAIN")
		address = os.Getenv("OPSVIEW_SAAS_PUBLIC_ADDRESS")
		if ip, err := netip.ParseAddr(address); domain == "" || err != nil || saasintegration.ValidateActivationAddresses([]netip.Addr{ip}) != nil {
			t.Fatal("public verification requires the explicitly authorized fixture domain and address")
		}
		contact = os.Getenv("OPSVIEW_SAAS_PUBLIC_ACME_CONTACT")
		if !saasintegration.ValidACMEContact(contact) {
			t.Fatal("public verification needs a valid ACME contact")
		}
	}
	timeout := 180 * time.Second
	if fixtureNode != "" {
		timeout = 21 * time.Minute
		if mode := os.Getenv("OPSVIEW_SAAS_TEST_QUEUE_HANDOFF"); mode == "domains" || mode == "domains-mysql" {
			timeout = 34 * time.Minute
		}
		if os.Getenv("OPSVIEW_SAAS_TEST_QUEUE_SLOW_RENDER") == "1" {
			timeout = 44 * time.Minute
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	var e *Engine
	var inst model.Resource
	if caddy := os.Getenv("OPSVIEW_TEST_SYSTEM_CADDY"); caddy != "" {
		e, inst = saasCaddySystemdFixture(t, ctx, caddy)
	} else {
		e, inst, _, _ = saasNginxFixtureFor(t, "/var/lib", 80, timeout)
	}
	if fixtureNode != "" {
		e.testSaaSCandidateError = func(err error) { t.Logf("private candidate probe failed: %v", err) }
	}
	// The container has no external network. Its dedicated loopback address,
	// /etc/hosts entry and non-public CA exercise the same system DNS and
	// certificate checks as the production operation.
	addresses := []netip.Addr{netip.MustParseAddr(address), netip.MustParseAddr("2001:db8::40")}
	if publicFixture {
		addresses = addresses[:1]
	}
	if observed, err := saasintegration.VerifyIngressDNS(ctx, net.DefaultResolver, domain, addresses); err != nil || len(observed) != len(addresses) {
		t.Fatalf("the fixture must resolve both ingress families: %v (%v)", observed, err)
	}
	p := t.TempDir()
	cert, key, ca, roots, clientCert := saasTLSFixture(t, p, domain)
	caForVerification := ca
	acme, caForVerification, stopACME := startSaaSTestACME(t, ctx, p, cert, key, ca, roots)
	if publicFixture {
		acme = "https://acme-v02.api.letsencrypt.org/directory"
	}
	e.testACMEDirectory = acme
	readFixture := func(path string) []byte {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	importCert, importKey, importCA, _, _ := saasTLSFixture(t, t.TempDir(), domain)
	wrongCert, wrongKey, wrongCA, _, _ := saasTLSFixture(t, t.TempDir(), "elsewhere.opsview.invalid")
	expiredCert, expiredKey, expiredCA, _, _ := saasTLSFixtureAt(t, t.TempDir(), time.Now().Add(-2*time.Hour), domain)
	allRoots := readFixture(caForVerification)
	if publicFixture {
		systemCA := readFixture("/etc/ssl/certs/ca-certificates.crt")
		if !roots.AppendCertsFromPEM(systemCA) {
			t.Fatal("public verification needs the system trust store")
		}
		allRoots = append(allRoots, systemCA...)
	}
	var cdn, ossCDN *managedCDNFixture
	if os.Getenv("OPSVIEW_SAAS_MANAGED_CDN_FIXTURE") == "1" {
		ingressDir := filepath.Join(e.Root, "instances", inst.ID, "conf", "sites")
		cdn = startManagedCDNFixture(t, strings.Repeat("c", 32), ingressDir, "qiniu")
		ossCDN = startManagedCDNFixture(t, strings.Repeat("c", 32), ingressDir, "oss")
		allRoots = append(append(allRoots, cdn.ca...), ossCDN.ca...)
	}
	for _, path := range []string{importCA, wrongCA, expiredCA} {
		root := readFixture(path)
		if !roots.AppendCertsFromPEM(root) {
			t.Fatal("failed to add import test trust root")
		}
		allRoots = append(allRoots, root...)
	}
	caForVerification = filepath.Join(p, "system-trust.pem")
	if err := os.WriteFile(caForVerification, allRoots, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", caForVerification)
	t.Setenv("SSL_CERT_DIR", filepath.Join(p, "empty-certs"))
	store, err := dao.Open(filepath.Join(p, "panel"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.DB.Close() })
	if err := store.Create(&inst); err != nil {
		t.Fatal(err)
	}
	var mysql model.Resource
	if password := os.Getenv("OPSVIEW_TEST_MYSQL_PASSWORD"); password != "" {
		mysql = model.Resource{ID: security.ID(), Kind: "instance", Name: "mysql-workflow-fixture", Status: "ready",
			Config: model.Config{"software": "mysql", "version": "8.4.8", "mode": "native", "catalogId": "mysql-workflow-fixture", "port": 3306, "password": password, "bind": "127.0.0.1"}}
		bin := filepath.Join(e.Root, "instances", mysql.ID, "runtime", "bin")
		if err := os.MkdirAll(bin, 0755); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"mysql", "mysqldump"} {
			if err := os.Symlink(filepath.Join(os.Getenv("OPSVIEW_TEST_MYSQL_CLIENT_DIR"), name), filepath.Join(bin, name)); err != nil {
				t.Fatal(err)
			}
		}
		if err := e.save(mysql); err != nil {
			t.Fatal(err)
		}
		if err := store.Create(&mysql); err != nil {
			t.Fatal(err)
		}
		ready, end := context.WithTimeout(ctx, 30*time.Second)
		defer end()
		for e.dbRun(ready, mysql, "", "SELECT 1;") != nil {
			if ready.Err() != nil {
				t.Fatal("isolated MySQL did not start or its client is unavailable")
			}
			time.Sleep(150 * time.Millisecond)
		}
	}

	if fixtureNode == "" && !publicFixture {
		env, err := e.saasEnvironmentProbe(ctx, inst)
		wantPort := "occupied" // The Nginx fixture runs outside a managed systemd unit.
		if inst.Config.String("software") == "caddy" {
			wantPort = "managed"
		}
		if err != nil || !env.Bool("runtime") || env.String("80") != wantPort || env.String("443") != "free" ||
			mysql.ID != "" && env.String("3306") != "occupied" {
			t.Fatalf("environment port ownership: %+v %v", env, err)
		}
		if mysql.ID != "" {
			result, err := e.saasMySQLPreflight(ctx, model.Operation{Name: "instance.saas-mysql-environment", Resource: mysql})
			if err != nil || result.String("blocker") != "" {
				t.Fatalf("environment MySQL probe: %+v %v", result, err)
			}
		}
	}

	// Exercise cancellation and operation serialization across the native
	// executor's HTTP protocol over a private Unix socket.
	sock := filepath.Join(p, "executor.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	execHTTP := &http.Server{Handler: http.HandlerFunc(e.handle)}
	go func() { _ = execHTTP.Serve(l) }()
	t.Cleanup(func() { _ = execHTTP.Close() })
	executor := NewClient(sock)
	node, principal, site, provisionReq := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32), strings.Repeat("d", 32)
	if fixtureNode == "two" {
		node = strings.Repeat("f", 32)
	}
	allow := filepath.Join(p, "policy.json")
	queueMode := os.Getenv("OPSVIEW_SAAS_TEST_QUEUE_HANDOFF")
	queueDomains := fixtureNode != "" && (queueMode == "domains" || queueMode == "domains-mysql")
	apiDomainAlias := acme != "" && (os.Getenv("OPSVIEW_SAAS_TEST_DOMAIN_SWITCH") == "api-alias" || queueDomains)
	apiDomainSwitch := acme != "" && (os.Getenv("OPSVIEW_SAAS_TEST_DOMAIN_SWITCH") == "api" || apiDomainAlias)
	mysqlMessages := os.Getenv("OPSVIEW_SAAS_TEST_LIVE_MYSQL_SITE") == "1" || os.Getenv("OPSVIEW_SAAS_TEST_LIVE_MYSQL_SITE") == "lifecycle"
	foreignDatabase := os.Getenv("OPSVIEW_SAAS_FOREIGN_CLIENT_FIXTURE") == "1" && mysql.ID != ""
	if mysqlMessages && mysql.ID == "" {
		t.Fatal("managed MySQL messages require the isolated database")
	}
	queueMySQL := fixtureNode != "" && (queueMode == "mysql" || queueMode == "domains-mysql")
	queueHandoff := fixtureNode != "" && (queueMode == "1" || queueMySQL || queueDomains)
	sourceHandoff := sourceHandoffFixtureMode() || queueHandoff && fixtureNode == "one" || apiDomainAlias && fixtureNode == ""
	sourceDomainSeal := queueDomains && fixtureNode == "one" || apiDomainAlias && fixtureNode == "" && os.Getenv("OPSVIEW_SAAS_TEST_SOURCE_DOMAIN_SEAL") == "1"
	targetHandoff := queueHandoff && fixtureNode == "two" || apiDomainAlias && fixtureNode == ""
	mysqlDomainPrepare := os.Getenv("OPSVIEW_SAAS_TEST_DOMAIN_PREPARE_MYSQL") == "1"
	domainPrepare := apiDomainAlias && (fixtureNode == "" || queueDomains && targetHandoff)
	mysqlTarget := (queueMySQL || mysqlDomainPrepare) && targetHandoff
	if queueMySQL && (!mysqlMessages || mysql.ID == "") {
		t.Fatal("both queue nodes need independent MySQL message stores")
	}
	if queueMySQL && mysqlTarget {
		if err := os.WriteFile("/queue-peers/target-mysql.next", []byte(mysql.ID), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename("/queue-peers/target-mysql.next", "/queue-peers/target-mysql"); err != nil {
			t.Fatal(err)
		}
	}
	if queueHandoff && sourceHandoff {
		public, err := e.SaaSHandoffPublicKey()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("/queue-peers/source.next", []byte(public), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename("/queue-peers/source.next", "/queue-peers/source.pub"); err != nil {
			t.Fatal(err)
		}
	}
	if queueDomains && targetHandoff {
		public, err := e.SaaSHandoffPublicKey()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("/queue-peers/target.next", []byte(public), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename("/queue-peers/target.next", "/queue-peers/target.pub"); err != nil {
			t.Fatal(err)
		}
	}
	if queueHandoff && targetHandoff || queueDomains && sourceHandoff {
		name, other := "source", strings.Repeat("a", 32)
		if sourceHandoff {
			name, other = "target", strings.Repeat("f", 32)
		}
		for deadline := time.Now().Add(25 * time.Second); ; {
			public, err := os.ReadFile("/queue-peers/" + name + ".pub")
			if err == nil {
				peers := filepath.Join(e.Root, saasHandoffPeerDirectory)
				if err := os.Mkdir(peers, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(peers, other+".pub"), public, 0600); err != nil {
					t.Fatal(err)
				}
				break
			}
			if !os.IsNotExist(err) || time.Now().After(deadline) {
				t.Fatal("isolated peer did not supply its public verification key")
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	var mysqlHandoff *mysqlSourceRetirementFixture
	allowMySQLHandoff := true
	if os.Getenv("OPSVIEW_SAAS_TEST_SOURCE_HANDOFF") == "mysql" {
		if !mysqlMessages || mysql.ID == "" {
			t.Fatal("source handoff fixture requires real MySQL message storage")
		}
		mysqlHandoff = &mysqlSourceRetirementFixture{instance: mysql, targetNode: security.ID(), targetInstance: security.ID()}
	}
	if queueMySQL && sourceHandoff {
		for deadline := time.Now().Add(30 * time.Second); ; {
			id, err := os.ReadFile("/queue-peers/target-mysql")
			if err == nil && saasID.Match(id) && string(id) != mysql.ID {
				mysqlHandoff = &mysqlSourceRetirementFixture{instance: mysql, targetNode: strings.Repeat("f", 32), targetInstance: string(id)}
				break
			}
			if !os.IsNotExist(err) || time.Now().After(deadline) {
				t.Fatal("isolated destination did not supply its MySQL instance identity")
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	allowPurge, allowMove, allowCleanup, allowRetire, allowReclaim, allowEdit, allowDetach, allowAlias := true, true, true, true, true, true, true, true
	allowHandoffCert, allowHandoffIngress, allowHandoffPayload, allowHandoffRelease, allowHandoffRuntime, allowHandoffAdoption := true, true, true, true, true, true
	writePolicy := func(activate bool) {
		t.Helper()
		var mysqlIDs []string
		var mysqlHandoffGrants []saasintegration.MySQLHandoffSourceGrant
		var domainChangeSuffixes []string
		scopes := []string{"node.read", "site.provision", saasintegration.ProvisionAbandonScope, "site.read", "site.health", "release.read", "release.write", "release.candidate"}
		if acme != "" && activate {
			scopes = append(scopes, "site.certificate.issue", saasintegration.RenewCertificateScope)
			if allowAlias {
				scopes = append(scopes, saasintegration.SiteAliasScope)
			}
		}
		if activate {
			scopes = append(scopes, "release.activate", saasintegration.SitePolicyReadScope, saasintegration.SitePolicyWriteScope, saasintegration.ImportCertificateScope, saasintegration.SiteDiagnosticsScope)
			if allowDetach {
				scopes = append(scopes, saasintegration.SiteDetachScope)
			}
			if allowEdit {
				scopes = append(scopes, saasintegration.SiteEditScope)
			}
			if sourceHandoff {
				scopes = append(scopes, saasintegration.SiteSourceHandoffScope, saasintegration.SiteSourceRetirementScope)
			}
			if sourceDomainSeal && allowAlias {
				scopes = append(scopes, saasintegration.SiteSourceHandoffDomainsScope, saasintegration.SiteSourceDomainRetirementScope)
			}
			if mysqlHandoff != nil && allowMySQLHandoff {
				scopes = append(scopes, saasintegration.SiteMySQLSourceHandoffScope)
				mysqlHandoffGrants = append(mysqlHandoffGrants, saasintegration.MySQLHandoffSourceGrant{
					SourceInstance: mysql.ID, TargetNode: mysqlHandoff.targetNode, TargetInstance: mysqlHandoff.targetInstance,
				})
			}
			if targetHandoff {
				scopes = append(scopes, saasintegration.SiteTargetHandoffScope)
				if domainPrepare && allowAlias {
					scopes = append(scopes, saasintegration.TargetHandoffDomainReservationScope, saasintegration.TargetHandoffDomainPreparationScope)
					if allowHandoffCert {
						scopes = append(scopes, saasintegration.TargetHandoffDomainCertificateScope)
						if allowHandoffIngress {
							scopes = append(scopes, saasintegration.TargetHandoffDomainIngressScope)
							if allowHandoffPayload {
								scopes = append(scopes, saasintegration.TargetHandoffDomainPayloadScope)
								if allowHandoffRelease {
									scopes = append(scopes, saasintegration.TargetHandoffDomainReleaseScope)
									if allowHandoffRuntime {
										scopes = append(scopes, saasintegration.TargetHandoffDomainRuntimeScope)
										if allowHandoffAdoption {
											scopes = append(scopes, saasintegration.TargetHandoffDomainAdoptionScope)
										}
									}
								}
							}
						}
					}
				}
			}
			if mysqlTarget {
				scopes = append(scopes, saasintegration.MySQLHandoffPrepareScope)
			}
			scopes = append(scopes, saasintegration.DomainPreflightScope, saasintegration.SiteRecyclePreflightScope, saasintegration.SiteRecycleScope, saasintegration.SiteRestoreScope)
			if allowReclaim {
				scopes = append(scopes, saasintegration.ReleaseReclaimScope)
			}
			if allowRetire {
				scopes = append(scopes, saasintegration.ReleaseRetireScope)
			}
			domainChangeSuffixes = []string{"opsview.invalid"}
			if apiDomainSwitch {
				scopes = append(scopes, saasintegration.DomainSwitchScope)
			}
		}
		if mysql.ID != "" {
			mysqlIDs = []string{mysql.ID}
			if foreignDatabase || fixtureNode == "two" {
				scopes = append(scopes, saasintegration.DatabaseNoteScope, saasintegration.DatabaseBackupScope)
				if !mysqlMessages {
					scopes = append(scopes, saasintegration.DatabaseRotationScope, saasintegration.DatabaseGrantScope)
				}
			}
			if mysqlMessages {
				scopes = append(scopes, saasintegration.MySQLMessagesCapability, saasintegration.DatabaseRotationScope, saasintegration.DatabaseGrantScope)
			}
			scopes = append(scopes, saasintegration.DedicatedDatabaseReadScope)
			if activate {
				scopes = append(scopes, saasintegration.DatabaseRecycleScope, saasintegration.DatabaseRestoreScope)
				if allowCleanup {
					scopes = append(scopes, saasintegration.DatabaseMigrationCleanupScope)
				}
				if allowMove {
					scopes = append(scopes, saasintegration.DatabaseMigrationScope)
				}
				if allowPurge {
					scopes = append(scopes, saasintegration.DatabasePurgeScope)
				}
			}
		}
		provisionSuffix := "opsview.invalid"
		if publicFixture {
			provisionSuffix = os.Getenv("OPSVIEW_SAAS_PUBLIC_DOMAIN_SUFFIX")
			if provisionSuffix == "" || !strings.HasSuffix(domain, "."+provisionSuffix) {
				t.Fatal("public verification requires the authorized parent domain")
			}
		}
		policy, _ := json.Marshal(map[string]any{"node_id": node, "clients": map[string]any{saasHash(clientCert.Certificate[0]): map[string]any{
			"principal": principal, "scopes": scopes, "release_owned_sites": true, "provision_auto_enroll": true,
			"provision_domain_suffixes": []string{provisionSuffix}, "domain_change_suffixes": domainChangeSuffixes, "mysql_instances": mysqlIDs, "mysql_handoff_sources": mysqlHandoffGrants,
		}}})
		if err := os.WriteFile(allow+".next", policy, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(allow+".next", allow); err != nil {
			t.Fatal(err)
		}
	}
	if mysqlHandoff != nil {
		mysqlHandoff.setGrant = func(enabled bool) { allowMySQLHandoff = enabled; writePolicy(true) }
	}
	writePolicy(true)
	runtimeQuickstart := os.Getenv("OPSVIEW_SAAS_RUNTIME_QUICKSTART") == "1"
	boundPairing := runtimeQuickstart || os.Getenv("OPSVIEW_SAAS_TEST_BOUND_PAIRING") == "1"
	var paired *saasintegration.Enrollment
	if runtimeQuickstart || os.Getenv("OPSVIEW_SAAS_TEST_PAIRED_PUBLISH") == "1" {
		if fixtureNode != "" || publicFixture || acme == "" || !runtimeQuickstart && os.Getenv("OPSVIEW_SAAS_FOREIGN_CLIENT_FIXTURE") != "1" {
			t.Fatal("paired publication requires the isolated SaaS client and test ACME")
		}
		paired, err = saasintegration.NewEnrollment(filepath.Join(p, "pairing"), allow, saasintegration.EnrollmentSettings{
			Enabled: true, Publish: true, ExactDomains: []string{domain}, Sources: []string{"127.0.0.1/32"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := paired.SetServerIdentity(cert); err != nil {
			t.Fatal(err)
		}
		if boundPairing {
			paired.EnableBoundPairing()
		}
		allow = paired.PolicyPath()
	}
	workflowExecutor := &saasWorkflowExit{Executor: executor, local: e, root: e.Root, acme: acme, report: t.Logf}
	app := &logic.App{Store: store, Executor: workflowExecutor, Root: e.Root}
	app.SetSaaSProvisionDomainCertificateOptions(allow, mysqlMessages, mysqlTarget, domainPrepare, contact, addresses...)
	app.SetSaaSActivationPolicy(allow, addresses, targetHandoff, mysqlTarget)
	if acme != "" {
		app.SetSaaSDomainSwitchPolicy(allow, contact, addresses)
		app.SetSaaSSiteAliasPolicy(allow, contact, addresses)
	}
	app.SetSaaSSitePolicy(allow, addresses, true)
	app.SetSaaSSiteLifecycle(allow, addresses)
	if sourceHandoff {
		app.SetSaaSSiteSourceHandoff(allow, addresses, mysqlHandoff != nil, sourceDomainSeal)
	}
	app.SetSaaSReleaseReclaim(allow, addresses)
	app.SetSaaSImportCertificatePolicy(allow, addresses)
	if mysql.ID != "" {
		if foreignDatabase || fixtureNode == "two" {
			app.SetSaaSDatabaseBackupPolicy(allow)
			app.SetSaaSDatabaseGrantPolicy(allow)
			app.SetSaaSDatabaseRotationPolicy(allow)
		}
		if mysqlMessages {
			app.SetSaaSDatabaseGrantPolicy(allow)
			app.SetSaaSDatabaseRotationPolicy(allow)
		}
		app.SetSaaSDatabaseRecyclePolicy(allow, addresses)
		app.SetSaaSDatabaseRestorePolicy(allow, addresses)
		app.SetSaaSDatabasePurgePolicy(allow, addresses)
		app.SetSaaSDatabaseMigrationPolicy(allow, addresses)
		app.SetSaaSDatabaseMigrationCleanupPolicy(allow, addresses)
	}
	if acme != "" {
		app.SetSaaSCertificatePolicy(allow, contact, addresses)
		app.SetSaaSRenewCertificatePolicy(allow, contact, addresses, true)
	}
	app.Start()
	t.Cleanup(app.Stop)
	if mysql.ID != "" {
		// A new node waits for its initial database inventory to release the
		// instance before preflighting a site with a dedicated database.
		for deadline := time.Now().Add(10 * time.Second); ; {
			var active int
			if err := store.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM tasks WHERE resource_id=? AND state IN ('queued','running')`, mysql.ID).Scan(&active); err != nil {
				t.Fatal(err)
			}
			if active == 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("initial MySQL inventory did not release the instance")
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	cfg := saasintegration.Config{
		Address: "127.0.0.1:0", CertFile: cert, KeyFile: key, ClientCA: ca, Allowlist: allow, InboxParent: p,
		EnableInbox: true, EnableCandidate: true, EnableProvision: true, Activation: &logic.SaaSActivation{App: app},
		EnableCertificateImport: true, ImportCertificates: &logic.SaaSPreparedCertificates{App: app, Import: true},
		EnableReleaseRetire: true, ReleaseRetire: &logic.SaaSActivation{App: app},
		EnableReleaseReclaim: true, ReleaseReclaim: &logic.SaaSActivation{App: app},
		EnableActivation: true, IngressAddresses: addresses, EnableSitePolicy: true, EnableSiteEdit: true, SitePolicy: &logic.SaaSSitePolicy{App: app},
		EnableSiteDiagnostics: true, ReadSiteOperations: store.SaaSSiteOperations,
		EnableMySQLMessages: mysqlMessages,
		EnableSiteDetach:    true, SiteDetach: &logic.SaaSSiteDetach{App: app}, IsSiteDetached: store.IsSaaSSiteDetached,
		EnableDomainPreflight: true, CheckDomainChange: (&logic.SaaSActivation{App: app}).CheckDomainChange,
		EnableSiteRecyclePreflight: true, CheckSiteRecycle: (&logic.SaaSSitePolicy{App: app}).CheckRecycle,
		EnableSiteLifecycle: true, SiteLifecycle: &logic.SaaSSiteLifecycle{App: app},
		Describe: func(ctx context.Context, permitted []string) (saasintegration.Node, error) {
			nginx, err := store.ResourceContext(ctx, inst.ID)
			if err != nil {
				return saasintegration.Node{}, err
			}
			info := saasintegration.Node{OpsViewVersion: "fixture", WebServer: nginx.Config.String("software"),
				WebServerID: nginx.ID, WebServerRevision: nginx.Revision, WebServerStatus: nginx.Status}
			if info.WebServer == "nginx" {
				info.Nginx = &saasintegration.Instance{ID: nginx.ID, Status: nginx.Status, Revision: nginx.Revision}
			}
			if (foreignDatabase || fixtureNode == "two" || queueMySQL) && mysql.ID != "" && slices.Contains(permitted, mysql.ID) {
				current, err := store.ResourceContext(ctx, mysql.ID)
				if err != nil {
					return info, err
				}
				info.MySQL = []saasintegration.Instance{{ID: mysql.ID, Status: current.Status, Revision: current.Revision}}
			}
			return info, nil
		},
		Provision: &logic.SaaSProvision{Store: store, Executor: executor, DomainAddresses: addresses, CheckLocal: func(ctx context.Context, in saasintegration.PreflightInput) (saasintegration.SitePreflight, error) {
			if publicFixture && in.Domain != domain {
				return saasintegration.SitePreflight{}, saasintegration.ErrDomainTaken
			}
			r, err := store.ResourceContext(ctx, inst.ID)
			if err != nil {
				return saasintegration.SitePreflight{}, err
			}
			out, err := executor.Execute(ctx, model.Operation{Name: "instance.saas-preflight", Resource: r, Params: model.Config{"domain": in.Domain, "requireNativeHTTPS": in.RequireNativeHTTPS}}, func(string) {})
			if err != nil {
				t.Logf("Web entry preflight probe: %v", err)
			}
			check := saasintegration.SitePreflight{WebServer: r.Config.String("software"), WebServerID: r.ID, WebServerRevision: r.Revision, Blocker: out.String("blocker")}
			if check.WebServer == "nginx" {
				check.Nginx, check.NginxRevision = r.ID, r.Revision
			}
			return check, err
		}},
		ReadManagedSite: func(ctx context.Context, id string) (*saasintegration.ManagedSite, error) {
			return logic.ReadSaaSManagedSite(ctx, store, id, true)
		},
		CheckCandidate: func(ctx context.Context, in saasintegration.CandidateInput) (saasintegration.CandidateReceipt, error) {
			return logic.CheckSaaSCandidate(ctx, store, executor, p, in)
		},
		CheckManagedSite: func(ctx context.Context, id string) (*saasintegration.ManagedSiteHealth, error) {
			return logic.CheckSaaSManagedHealth(ctx, store, executor, id)
		},
	}
	if sourceHandoff {
		cfg.EnableSiteSourceHandoff = true
		cfg.EnableSiteSourceDomainSeal = sourceDomainSeal
		cfg.EnableSiteMySQLSourceHandoff = mysqlHandoff != nil
		lifecycle := &logic.SaaSSiteLifecycle{App: app}
		cfg.SiteSourceHandoff = lifecycle
		cfg.EnableSiteSourceRetirement, cfg.SiteSourceRetirement = true, lifecycle
	}
	if targetHandoff {
		cfg.EnableSiteTargetHandoff, cfg.SiteTargetHandoff = true, &logic.SaaSTargetHandoff{App: app}
		cfg.EnableSiteMySQLTargetHandoff = mysqlTarget
	}
	if mysql.ID != "" {
		cfg.EnableDatabaseRead, cfg.ReadDedicatedDatabase = true, app.ReadSaaSDedicatedDatabase
		if mysqlMessages || foreignDatabase {
			cfg.EnableDatabaseRotation, cfg.DatabaseRotation = true, store.SaaSDedicatedDatabaseRotation
			cfg.EnableDatabaseGrants, cfg.DatabaseGrant = true, store.SaaSDedicatedDatabaseGrant
		}
		if foreignDatabase || fixtureNode == "two" {
			cfg.EnableDatabaseNotes, cfg.DatabaseNote = true, store.SaaSDedicatedDatabaseNote
			cfg.EnableDatabaseBackup, cfg.DatabaseBackup = true, store.SaaSDedicatedDatabaseBackup
		}
		cfg.EnableDatabaseRecycle = true
		cfg.DatabaseRecycle, cfg.DatabaseRecyclePreflight = store.SaaSDedicatedDatabaseRecycle, app.PreflightSaaSDatabaseRecycle
		cfg.EnableDatabaseRestore, cfg.DatabaseRestore = true, store.SaaSDedicatedDatabaseRestore
		cfg.EnableDatabasePurge, cfg.DatabasePurge, cfg.DatabasePurgePreflight = true, store.SaaSDedicatedDatabasePurge, app.PreflightSaaSDatabasePurge
		cfg.EnableDatabaseMigration, cfg.DatabaseMigration, cfg.DatabaseMigrationPreflight = true, store.SaaSDedicatedDatabaseMigration, app.PreflightSaaSDatabaseMigration
		cfg.EnableDatabaseMigrationCleanup, cfg.DatabaseMigrationCleanup, cfg.DatabaseMigrationCleanupPreflight = true, store.SaaSDedicatedDatabaseMigrationCleanup, app.PreflightSaaSDatabaseMigrationCleanup
	}
	if acme != "" {
		cfg.UsePanelACME = boundPairing
		cfg.EnablePreparedCertificates = true
		cfg.ACMEContact = contact
		cfg.ACMETermsAccepted = true
		cfg.PreparedCertificates = &logic.SaaSPreparedCertificates{App: app}
		cfg.EnableCertificateRenewal = true
		cfg.EnableAutomaticRenewal = true
		cfg.RenewCertificates = &logic.SaaSPreparedCertificates{App: app, Renew: true}
		if apiDomainSwitch {
			cfg.EnableDomainSwitch = true
			cfg.DomainSwitch = &logic.SaaSActivation{App: app}
		}
		if apiDomainAlias {
			cfg.EnableSiteAlias = true
			cfg.SiteAlias = &logic.SaaSActivation{App: app}
			if domainPrepare {
				cfg.EnableHandoffDomainPreflight = true
				cfg.CheckHandoffDomains = cfg.Provision.(*logic.SaaSProvision).CheckHandoffDomains
				cfg.EnableHandoffDomainReservation = true
				cfg.HandoffDomainReservation = cfg.Provision.(*logic.SaaSProvision)
				cfg.EnableHandoffDomainPreparation = true
				cfg.HandoffDomainPreparation = cfg.Provision.(*logic.SaaSProvision)
				cfg.EnableHandoffDomainCertificate = true
				cfg.HandoffDomainCertificate = cfg.Provision.(*logic.SaaSProvision)
			}
		}
	}
	if fixtureNode != "" {
		if acme == "" {
			t.Fatal("isolated queue node requires the test ACME service")
		}
		cfg.Address = "0.0.0.0:9443"
	}
	if paired != nil {
		cfg.Enrollment, cfg.AdditionalClientCA = paired, paired.ClientCAPath()
	}
	if runtimeQuickstart {
		if _, err := saasruntime.ReadSiteEngineKey(); err != nil {
			t.Fatal(err)
		}
		cfg.SiteEngineArchitecture = runtime.GOARCH
		cfg.SiteBuild = executor
		cfg.Environment = runtimeQuickstartEnvironment{}
		if err := store.Set("panel", model.Config{"certificateEmail": contact}); err != nil {
			t.Fatal(err)
		}
		if err := store.Set(logic.SaaSACMETermsSetting, true); err != nil {
			t.Fatal(err)
		}
	}
	srv, err := saasintegration.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Run() }()
	t.Cleanup(func() { _ = srv.Close() })
	if runtimeQuickstart {
		defer func() {
			if !t.Failed() {
				return
			}
			tasks, err := store.Tasks()
			if err != nil {
				t.Log(err)
				return
			}
			for _, task := range tasks {
				events, err := store.Events(task.ID, 0)
				t.Logf("OpsView task %s (%s): %v", task.Operation, task.State, err)
				for _, event := range events {
					t.Log(event.Message)
				}
			}
		}()
		runSaaSRuntimeQuickstart(t, ctx, paired, srv, domain, caForVerification, e.Root)
		return
	}
	if fixtureNode != "" {
		runtime := newQueueRuntimeFixture(t, ctx, e, store, node, principal)
		runtime.changeAPI = func(enabled bool) error {
			if !enabled {
				closeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()
				return srv.Shutdown(closeCtx)
			}
			next, err := saasintegration.Open(cfg)
			if err != nil {
				return err
			}
			srv = next
			go func() { _ = next.Run() }()
			return nil
		}
		serveSaaSQueueFixtureNode(t, ctx, node, p, caForVerification, runtime)
		if queueMySQL && targetHandoff {
			if tasks, err := store.Tasks(); err == nil {
				for _, task := range tasks {
					if task.Operation == "site.saas-managed-activate" && task.State == "interrupted" {
						// This error is a fixed, redacted description from the task worker.
						t.Logf("interrupted fixture activation: %s", task.Error)
					}
				}
			}
		}
		return
	}
	if os.Getenv("OPSVIEW_SAAS_FOREIGN_CLIENT_FIXTURE") == "1" {
		if acme == "" {
			t.Fatal("the SaaS client fixture requires the isolated ACME server")
		}
		cmd := exec.CommandContext(ctx, "/fixture/saas-publication.test", "-test.v", "-test.run", "^TestManagedPublicationInterop$")
		cmd.Env = append(os.Environ(), "SAAS_MANAGED_FIXTURE=isolated-container", "SAAS_MANAGED_ENDPOINT=https://"+srv.Addr().String(),
			"SAAS_MANAGED_NODE="+node, "SAAS_MANAGED_DOMAIN="+domain, "SAAS_MANAGED_CA="+ca,
			"SAAS_MANAGED_INGRESS_CA="+caForVerification, "SAAS_MANAGED_SERVER_CERT="+cert,
			"SAAS_MANAGED_MACHINE_CERT="+filepath.Join(p, "machine.crt"), "SAAS_MANAGED_MACHINE_KEY="+filepath.Join(p, "machine.key"))
		if boundPairing && paired != nil {
			dir := startSaaSBoundWorkflowFixture(t, ctx, paired, srv, store, contact)
			cmd.Env = append(cmd.Env, "SAAS_MANAGED_BOUND_DIR="+dir)
		} else if paired != nil {
			view, err := paired.View()
			if err != nil {
				t.Fatal(err)
			}
			settings := view.EnrollmentSettings
			settings.Listen, settings.Endpoint = srv.Addr().String(), "https://"+srv.Addr().String()
			if _, err := paired.Update(settings); err != nil {
				t.Fatal(err)
			}
			code, err := paired.Generate("publish", "")
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(p, "publication-pairing-code")
			if err := os.WriteFile(path, []byte(code), 0600); err != nil {
				t.Fatal(err)
			}
			cmd.Env = append(cmd.Env, "SAAS_MANAGED_PAIRING_CODE_FILE="+path)
		}
		if apiDomainSwitch {
			cmd.Env = append(cmd.Env, "SAAS_MANAGED_REPLACEMENT_DOMAIN=replacement-workflow.opsview.invalid")
		}
		if apiDomainAlias {
			cmd.Env = append(cmd.Env, "SAAS_MANAGED_ALIAS_DOMAIN=secondary-workflow.opsview.invalid")
		}
		if cfg.EnableHandoffDomainPreflight {
			cmd.Env = append(cmd.Env, "SAAS_MANAGED_HANDOFF_DOMAIN_CHECK=1")
		}
		if sourceHandoffFixtureMode() || queueHandoff && fixtureNode == "one" {
			cmd.Env = append(cmd.Env, "SAAS_MANAGED_SOURCE_HANDOFF=1")
		}
		if sourceDomainSeal {
			public, err := e.SaaSHandoffPublicKey()
			if err != nil {
				t.Fatal(err)
			}
			cmd.Env = append(cmd.Env, "SAAS_MANAGED_SOURCE_DOMAINS_PUBLIC="+public)
		}
		if os.Getenv("OPSVIEW_SAAS_FOREIGN_CLIENT_OFFLINE") == "1" {
			offline := filepath.Join(p, "offline")
			if err := os.Mkdir(offline, 0700); err != nil {
				t.Fatal(err)
			}
			cmd.Env = append(cmd.Env, "SAAS_MANAGED_OFFLINE_DIR="+offline)
			go func() {
				for ctx.Err() == nil {
					if _, err := os.Stat(filepath.Join(offline, "stop")); err == nil {
						stop, cancel := context.WithTimeout(ctx, 5*time.Second)
						err := srv.Shutdown(stop)
						cancel()
						if err == nil {
							_ = os.WriteFile(filepath.Join(offline, "stopped"), nil, 0600)
						}
						return
					}
					select {
					case <-ctx.Done():
					case <-time.After(50 * time.Millisecond):
					}
				}
			}()
		}
		if output, err := cmd.CombinedOutput(); err != nil {
			if tasks, taskErr := store.Tasks(); taskErr == nil {
				for _, task := range tasks {
					if task.Operation != "site.saas-prepared-certificate" && task.Operation != saasSourceHandoffSeal {
						continue
					}
					if events, eventErr := store.Events(task.ID, 0); eventErr == nil {
						for _, event := range events {
							t.Log(event.Message)
						}
					}
				}
			}
			t.Fatalf("SaaS client failed: %v\n%s", err, output)
		} else {
			t.Logf("SaaS client result:\n%s", output)
		}
		return
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{clientCert}, MinVersion: tls.VersionTLS13}}
	t.Cleanup(tr.CloseIdleConnections)
	machine := &http.Client{Transport: tr, Timeout: 15 * time.Second}
	send := func(method, route string, input any, expected int, nodeID ...string) []byte {
		t.Helper()
		var data []byte
		var mime string
		if raw, ok := input.([]byte); ok {
			data, mime = raw, "application/octet-stream"
		} else if input != nil {
			data, err = json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
			mime = "application/json"
		}
		req, err := http.NewRequestWithContext(ctx, method, "https://"+srv.Addr().String()+"/api/v1/integrations/saas/"+route, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		header := node
		if len(nodeID) != 0 {
			header = nodeID[0]
		}
		req.Header.Set("SaaS-Node-ID", header)
		if len(nodeID) > 1 {
			req.Header.Set("SaaS-Version-Before", nodeID[1])
		}
		if mime != "" {
			req.Header.Set("Content-Type", mime)
		}
		if mime == "application/octet-stream" {
			req.Header.Set("Upload-Offset", "0")
			req.Header.Set("Upload-SHA256", saasHash(data))
		}
		resp, err := machine.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != expected {
			t.Fatalf("%s %s: got %d %s (%v), want %d", method, route, resp.StatusCode, out, err, expected)
		}
		return out
	}
	decode := func(out []byte, dst any) {
		t.Helper()
		if err := json.Unmarshal(out, dst); err != nil {
			t.Fatalf("%s: %v", out, err)
		}
	}
	var info saasintegration.Node
	decode(send("GET", "node", nil, 200), &info)
	if !slices.Contains(info.Capabilities, "release.activate") || !slices.Contains(info.Capabilities, saasintegration.SitePolicyReadScope) ||
		!slices.Contains(info.Capabilities, saasintegration.SitePolicyWriteScope) || !slices.Contains(info.Capabilities, saasintegration.SiteEditScope) || !slices.Contains(info.Capabilities, saasintegration.SiteDiagnosticsScope) ||
		!slices.Contains(info.Capabilities, saasintegration.DomainPreflightScope) || !slices.Contains(info.Capabilities, saasintegration.SiteRecyclePreflightScope) {
		t.Fatal("managed site capabilities were not advertised")
	}
	if slices.Contains(info.Capabilities, saasintegration.SiteSourceHandoffScope) != sourceHandoff ||
		slices.Contains(info.Capabilities, saasintegration.SiteSourceRetirementScope) != sourceHandoff {
		t.Fatal("source handoff capability ignored the explicit node switch")
	}
	if slices.Contains(info.Capabilities, saasintegration.TargetHandoffDomainPreflightCapability) != cfg.EnableHandoffDomainPreflight {
		t.Fatal("domain preflight capability ignored its separate node switch")
	}
	if cfg.EnableHandoffDomainPreflight {
		domainFixture := saasintegration.HandoffDomainManifest{Schema: 1,
			Primary: "handoff-target.opsview.invalid", Generation: 2,
			Domains: []saasintegration.HandoffDomainEntry{{Domain: "secondary-workflow.opsview.invalid", Version: 2, RedirectHTTP: true}}}
		digest, ok := domainFixture.Digest()
		if !ok {
			t.Fatal("invalid handoff domain test fixture")
		}
		targetSite, request := security.ID(), security.ID()
		input := saasintegration.TargetHandoffDomainInput{SiteExpiresAt: time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339Nano), Source: security.ID(), Archive: strings.Repeat("a", 64),
			Release: strings.Repeat("b", 64), Domains: domainFixture, DomainsSHA: digest, Bytes: 1000}
		route := "sites/" + targetSite + "/target-handoffs/" + request + "/domain-preflight"
		var proof saasintegration.TargetHandoffDomainCheck
		decode(send("POST", route, input, 200), &proof)
		if proof.State != "domain_preflight_verified" || proof.Node != node || proof.Site != targetSite || proof.Request != request ||
			proof.Nginx != inst.ID || proof.NginxRevision < 1 || proof.DomainsSHA != digest || proof.Archive != input.Archive || proof.SiteExpiresAt != input.SiteExpiresAt {
			t.Fatal("target domain check did not bind the expected authority and instance", proof)
		}
		missingDeadline, badDeadline, expiredDeadline := input, input, input
		missingDeadline.SiteExpiresAt = ""
		badDeadline.SiteExpiresAt = strings.TrimSuffix(input.SiteExpiresAt, "Z") + "+00:00"
		expiredDeadline.SiteExpiresAt = time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano)
		send("POST", route, missingDeadline, 400)
		send("POST", route, badDeadline, 400)
		send("POST", route, expiredDeadline, 403)
		send("GET", route, nil, 405)
		send("POST", route, input, 412, security.ID())
		changed := input
		changed.Domains.Domains = slices.Clone(input.Domains.Domains)
		changed.Domains.Domains[0].Domain = "outside.example.invalid"
		send("POST", route, changed, 400)
		changed.DomainsSHA, _ = changed.Domains.Digest()
		send("POST", route, changed, 403)
		changed.Domains.Domains[0].Domain = "other-node.opsview.invalid"
		changed.DomainsSHA, _ = changed.Domains.Digest()
		proof = saasintegration.TargetHandoffDomainCheck{}
		decode(send("POST", route, changed, 200), &proof)
		if proof.State != "blocked" || proof.Blocker != "DNS_NOT_READY" || proof.BlockingDomain != changed.Domains.Domains[0].Domain || proof.Nginx != "" {
			t.Fatal("alias DNS drift passed the target domain check", proof)
		}
		sibling := model.Resource{Name: "preflight reserved fixture", Kind: "site", Config: model.Config{"domains": domainFixture.Domains[0].Domain}}
		if err := store.Create(&sibling); err != nil {
			t.Fatal(err)
		}
		proof = saasintegration.TargetHandoffDomainCheck{}
		decode(send("POST", route, input, 200), &proof)
		if proof.Blocker != "DOMAIN_CONFLICT" || proof.BlockingDomain != domainFixture.Domains[0].Domain || proof.Nginx != "" {
			t.Fatal("existing authority escaped the preflight", proof)
		}
		if _, err := store.DB.ExecContext(ctx, "DELETE FROM resources WHERE id=?", sibling.ID); err != nil {
			t.Fatal(err)
		}
		writePolicy(false)
		send("POST", route, input, 403)
		writePolicy(true)
		var writes int
		if err := store.DB.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM saas_provisions WHERE site_id=?)
 + (SELECT COUNT(*) FROM saas_provision_preflights WHERE site_id=?)`, targetSite, targetSite).Scan(&writes); err != nil || writes != 0 {
			t.Fatal("target domain preflight wrote provisioning state", writes, err)
		}
		t.Log("target domain preflight: protected mTLS scope, exact domains, wrong DNS, registry conflict and no provisioning writes verified")
	}
	if slices.Contains(info.Capabilities, saasintegration.TargetHandoffDomainReservationScope) != cfg.EnableHandoffDomainReservation {
		t.Fatal("domain reservation capability ignored its separate node switch")
	}
	if cfg.EnableHandoffDomainReservation {
		targetSite, request, source := security.ID(), security.ID(), security.ID()
		names := saasintegration.HandoffDomainManifest{Schema: 1, Primary: "handoff-hold.opsview.invalid", Generation: 5,
			Domains: []saasintegration.HandoffDomainEntry{{Domain: "handoff-hold-alias.opsview.invalid", Version: 3, RedirectHTTP: true}}}
		digest, _ := names.Digest()
		release := security.ID()
		runtimeBody, err := json.Marshal(saasruntime.Definition{Schema: 1, Site: targetSite, Release: release,
			Forms: map[string]saasruntime.FormDefinition{"0:17": {TypeID: 17, Language: "cn", Name: "留言",
				Fields: []saasruntime.FormField{{ID: 4, Name: "姓名", Required: true}}}},
			Counters: map[string]saasruntime.CounterBinding{"1": {URL: "/", Baseline: 24}}})
		if err != nil {
			t.Fatal(err)
		}
		pc, mobile, asset := []byte("group PC"), []byte("group mobile"), []byte("body{}")
		type releaseFile struct {
			URL    string `json:"url"`
			Device string `json:"device,omitempty"`
			SHA    string `json:"sha256"`
			Size   int64  `json:"size"`
		}
		manifest := struct {
			Schema  int                         `json:"schema"`
			Release string                      `json:"release_id"`
			Source  string                      `json:"source_sha256"`
			Files   []releaseFile               `json:"files"`
			Runtime saasintegration.RuntimeFile `json:"runtime"`
		}{2, release, strings.Repeat("f", 64), []releaseFile{
			{"/assets/site.css", "", saasHash(asset), int64(len(asset))},
			{"/", "mobile", saasHash(mobile), int64(len(mobile))},
			{"/", "pc", saasHash(pc), int64(len(pc))},
		}, saasintegration.RuntimeFile{SHA256: saasHash(runtimeBody), Size: int64(len(runtimeBody))}}
		wireManifest, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		in := saasintegration.TargetHandoffDomainInput{SiteExpiresAt: time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339Nano), Source: source, Archive: strings.Repeat("c", 64),
			Release: saasHash(wireManifest), Domains: names, DomainsSHA: digest, Bytes: 1000}
		route := "sites/" + targetSite + "/target-handoffs/" + request
		hold := route + "/domain-reservation"
		send("GET", hold, nil, 404)
		var check saasintegration.TargetHandoffDomainCheck
		decode(send("POST", route+"/domain-preflight", in, 200), &check)
		if check.State != "domain_preflight_verified" {
			t.Fatal("reservation fixture not ready", check)
		}
		pub, signer, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(signer)
		peers := filepath.Join(e.Root, saasHandoffPeerDirectory)
		if err := os.Mkdir(peers, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(peers, source+".pub"), []byte(base64.RawURLEncoding.EncodeToString(pub)), 0600); err != nil {
			t.Fatal(err)
		}
		claim := saasintegration.HandoffClaim{SourceNode: source, SourceRequest: security.ID(), Recycle: security.ID(), Release: security.ID(),
			Site: targetSite, TargetNode: node, TargetRequest: request, Archive: in.Archive, Manifest: in.Release, DomainsSHA: digest,
			Entrance: strings.Repeat("e", 64), SourceVersion: 3, SealedAt: time.Now().UTC().Format(time.RFC3339Nano),
			Payload: saasruntime.PortableSQLiteState{Format: 1, Site: targetSite, SHA256: strings.Repeat("f", 64), Bytes: 20}}
		private := t.TempDir()
		liveState, exportDir := filepath.Join(private, "live"), filepath.Join(private, "portable")
		for _, dir := range []string{liveState, exportDir} {
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
		}
		messages, err := saasruntime.OpenMessages(ctx, liveState, targetSite)
		if err != nil {
			t.Fatal(err)
		}
		if err := messages.Close(); err != nil {
			t.Fatal(err)
		}
		claim.Payload, err = saasruntime.ExportPortableSQLiteState(ctx, filepath.Join(liveState, "messages.sqlite"), exportDir, targetSite)
		if err != nil {
			t.Fatal(err)
		}
		portable, err := os.ReadFile(filepath.Join(exportDir, saasruntime.PortableSQLiteStateFilename))
		if err != nil {
			t.Fatal(err)
		}

		proof, err := claim.Sign(signer)
		if err != nil {
			t.Fatal(err)
		}
		admission := saasintegration.TargetHandoffDomainAdmission{TargetHandoffDomainInput: in, Attestation: proof}
		var mysqlPayload []byte
		if mysqlDomainPrepare {
			if mysql.ID == "" {
				t.Fatal("MySQL domain preparation needs a real fixture instance")
			}
			captured, dump := captureTargetGroupMySQLFixture(t, ctx, e, targetSite, mysql.ID)
			mysqlPayload = dump
			claim := saasintegration.MySQLHandoffClaim{HandoffClaim: claim, Format: saasintegration.MySQLHandoffFormat, Database: captured}
			admission.MySQL, err = claim.Sign(signer)
			if err != nil {
				t.Fatal(err)
			}
			admission.Attestation = saasintegration.HandoffAttestation{}
		}
		prep := route + "/domain-preparation"
		send("PUT", prep, admission, 404)
		body := struct {
			saasintegration.TargetHandoffDomainAdmission
			Nginx         string `json:"nginx_id"`
			NginxRevision int    `json:"nginx_revision"`
		}{admission, check.Nginx, check.NginxRevision}
		tampered := body
		if mysqlDomainPrepare {
			tampered.MySQL.Payload.Bytes++
		} else {
			tampered.Attestation.Payload.Bytes++
		}
		send("PUT", hold, tampered, 409)
		tampered = body
		tampered.NginxRevision++
		send("PUT", hold, tampered, 412)
		send("GET", hold, nil, 404)
		// Ignore the first response as if the caller had lost it.
		send("PUT", hold, body, 200)
		var observed, repeated saasintegration.TargetHandoffDomainReservation
		decode(send("GET", hold, nil, 200), &observed)
		decode(send("PUT", hold, body, 200), &repeated)
		expected := saasintegration.ActivationKey{Node: node, Principal: principal, Site: targetSite, Request: request}
		if observed != repeated || !observed.Valid(expected, in) {
			t.Fatal("reservation did not preserve the original proof", observed, repeated)
		}
		tampered = body
		tampered.SiteExpiresAt = time.Now().UTC().Add(48 * time.Hour).Format(time.RFC3339Nano)
		send("PUT", hold, tampered, 409)
		send("PUT", prep, tampered.TargetHandoffDomainAdmission, 409)
		tampered = body
		tampered.Bytes++
		send("PUT", hold, tampered, 409)
		send("PUT", route, saasintegration.TargetHandoffSpec{ResourceVersion: 1, Attestation: proof}, 400)
		allowAlias = false
		writePolicy(true)
		send("GET", hold, nil, 403)
		send("PUT", hold, body, 403)
		allowAlias = true
		writePolicy(true)
		decode(send("GET", hold, nil, 200), &repeated)
		if observed != repeated {
			t.Fatal("revoking the machine grant released or replaced names")
		}
		var holds, prepared int
		if err := store.DB.QueryRowContext(ctx, `SELECT
 (SELECT COUNT(*) FROM saas_target_handoff_domain_names WHERE request_id=?),
 (SELECT COUNT(*) FROM saas_provisions WHERE site_id=?)`, request, targetSite).Scan(&holds, &prepared); err != nil || holds != 2 || prepared != 0 {
			t.Fatal("reservation did not hold the exact two names without preparing a site", holds, prepared, err)
		}
		t.Log("target domain reservation: pinned proof, stale preflight, same-request replay, readback, revocation and no provision verified")
		send("GET", prep, nil, 404)
		mismatch := tampered.TargetHandoffDomainAdmission
		send("PUT", prep, mismatch, 409)
		workflowExecutor.domainPrepBlocked.Store(true)
		workflowExecutor.domainPrepSiteReply.Store(true)
		workflowExecutor.domainPrepDBReply.Store(mysqlDomainPrepare)
		var accepted saasintegration.ProvisionReceipt
		decode(send("PUT", prep, admission, 202), &accepted)
		wantDigest, _ := admission.Digest(expected)
		if accepted.DomainAdmission != wantDigest || accepted.Task == "" {
			t.Fatal("preparation receipt did not bind its signed admission", accepted)
		}
		waitFor := func(accept func(saasintegration.ProvisionReceipt) bool) saasintegration.ProvisionReceipt {
			t.Helper()
			var found saasintegration.ProvisionReceipt
			for deadline := time.Now().Add(16 * time.Second); ; {
				decode(send("GET", prep, nil, 200), &found)
				if found.Task != accepted.Task || found.DomainAdmission != wantDigest {
					t.Fatal("preparation switched request or task", found)
				}
				if accept(found) {
					return found
				}
				if time.Now().After(deadline) || ctx.Err() != nil {
					events, _ := store.Events(accepted.Task, 0)
					t.Fatal("preparation fixture did not reach expected phase", found, events)
				}
				time.Sleep(90 * time.Millisecond)
			}
		}
		waitFor(func(r saasintegration.ProvisionReceipt) bool { return r.CanResume && !r.CanReconcile })
		allowAlias = false
		writePolicy(true)
		send("GET", prep, nil, 403)
		send("POST", prep+"/resume", admission, 403)
		allowAlias = true
		writePolicy(true)
		send("POST", prep+"/reconcile", admission, 409)
		workflowExecutor.domainPrepBlocked.Store(false)
		send("POST", prep+"/resume", admission, 202)
		waitFor(func(r saasintegration.ProvisionReceipt) bool { return r.CanReconcile && !r.CanResume })
		send("POST", prep+"/resume", admission, 409)
		if mysqlDomainPrepare {
			send("POST", prep+"/reconcile", admission, 202)
			waitFor(func(r saasintegration.ProvisionReceipt) bool { return r.CanResume && !r.CanReconcile })
			send("POST", prep+"/resume", admission, 202)
			waitFor(func(r saasintegration.ProvisionReceipt) bool { return r.CanReconcile && !r.CanResume })
		}
		send("POST", prep+"/reconcile", admission, 202)
		done := waitFor(func(r saasintegration.ProvisionReceipt) bool { return r.State == "succeeded" && !r.Reconcile })
		var again saasintegration.ProvisionReceipt
		decode(send("PUT", prep, admission, 202), &again)
		if again != done {
			t.Fatal("repeated preparation did not return the original receipt", done, again)
		}
		ordinary := "sites/" + targetSite + "/provisions/" + request
		send("GET", ordinary, nil, 404)
		send("POST", ordinary+"/reconcile", nil, 409)
		send("GET", "sites/"+targetSite+"/certificates/"+security.ID(), nil, 404)
		var resourceID, dbID string
		if err := store.DB.QueryRowContext(ctx, `SELECT resource_id,database_id FROM saas_target_handoff_domain_preparations WHERE task_id=?`, done.Task).Scan(&resourceID, &dbID); err != nil {
			t.Fatal(err)
		}
		if resolved, err := store.ResolveSaaSProvision(ctx, saasintegration.ProvisionKey{Node: node, Principal: principal, Site: targetSite}); err != nil || resolved != "" {
			t.Fatal("ordinary provision resolved a held preparation", resolved, err)
		}
		if err := store.Delete(resourceID); !errors.Is(err, saasintegration.ErrActivationBusy) {
			t.Fatal("ordinary panel delete did not fence the held resource", err)
		}
		site, err := store.ResourceContext(ctx, resourceID)
		if err != nil || site.Status != "stopped" || !site.Config.Bool("disabled") || site.Config.Bool("tls") || site.Config.String("expiresAt") != in.SiteExpiresAt {
			t.Fatal("target primary was not kept stopped with its original deadline", err)
		}
		if dbID != "" {
			db, err := store.ResourceContext(ctx, dbID)
			if err != nil || db.Status != "ready" || db.Revision != 2 {
				t.Fatal("the exact target database was not recorded once", err, db.Status, db.Revision)
			}
			if err := store.Delete(dbID); !errors.Is(err, saasintegration.ErrActivationBusy) {
				t.Fatal("ordinary panel delete did not fence the held database", err)
			}
		}
		for i, name := range names.Names() {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1/", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = name
			res, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			want := http.StatusNotFound
			if i == 0 {
				want = http.StatusForbidden
			}
			if res.StatusCode != want {
				t.Fatalf("unexpected live entry for %s: got %d, want %d", name, res.StatusCode, want)
			}
		}
		decode(send("GET", hold, nil, 200), &repeated)
		if observed != repeated {
			t.Fatal("preparation released or replaced the signed domain hold")
		}
		t.Logf("target disabled preparation: exact proof, dropped replies, original task, held names, Nginx 403/404 and MySQL=%v verified", mysqlDomainPrepare)

		certParams := model.Config{"saasNode": node, "saasPrincipal": principal, "saasSite": targetSite, "saasRequest": request,
			"saasAdmission": admission, "saasNodeAddresses": addresses, "acmeContact": contact, "saasDomainCertTask": security.ID()}
		certOp := model.Operation{Name: saasTargetHandoffDomainCertificateStage, Resource: site, Params: certParams}
		certParams["domain"] = "replacement-workflow.opsview.invalid"
		if _, err := executor.Execute(ctx, certOp, func(string) {}); err == nil {
			t.Fatal("outside authority received a handoff certificate")
		}
		certParams["domain"] = names.Primary
		certParams["saasAdmission"] = mismatch
		if _, err := executor.Execute(ctx, certOp, func(string) {}); err == nil {
			t.Fatal("replacement proof reached domain certificate issuing")
		}
		certParams["saasAdmission"] = admission
		spec := saasintegration.TargetHandoffDomainCertificateSpec{TargetHandoffDomainAdmission: admission, ResourceVersion: done.Revision}
		certBase := route + "/domain-certificates/"
		send("PUT", certBase+"replacement-workflow.opsview.invalid", spec, 400)
		bad := spec
		bad.ResourceVersion++
		send("PUT", certBase+names.Primary, bad, 409)
		allowHandoffCert = false
		writePolicy(true)
		send("PUT", certBase+names.Primary, spec, 403)
		send("GET", prep, nil, 200)
		allowHandoffCert = true
		writePolicy(true)
		authFixture := func(saasintegration.TargetHandoffDomainInput, saasintegration.ProvisionSpec) bool { return true }
		if _, err := store.AssembleSaaSTargetDomainCertificates(ctx, expected, spec, authFixture); !errors.Is(err, saasintegration.ErrActivationMissing) {
			t.Fatal("certificate group assembled without any leaves", err)
		}
		seen := make(map[string]string)
		for _, name := range names.Names() {
			path := certBase + name
			fname := "saas-target-challenge-" + resourceID + ".conf"
			isAlias := name != names.Primary
			if isAlias {
				workflowExecutor.domainCertificateExit.Store(true)
			}
			send("GET", path, nil, 404)
			var first saasintegration.TargetHandoffDomainCertificateReceipt
			decode(send("PUT", path, spec, 202), &first)
			waitCertificate := func(expectedState string) saasintegration.TargetHandoffDomainCertificateReceipt {
				t.Helper()
				for deadline := time.Now().Add(18 * time.Second); ; {
					var read saasintegration.TargetHandoffDomainCertificateReceipt
					decode(send("GET", path, nil, 200), &read)
					if read.Task != first.Task || read.Domain != name || read.Admission != wantDigest || read.Version != done.Revision {
						t.Fatal("domain certificate task changed identity", read)
					}
					if read.State == expectedState {
						return read
					}
					if time.Now().After(deadline) || ctx.Err() != nil || read.State == "interrupted" {
						events, _ := store.Events(first.Task, 0)
						t.Fatal("certificate staging failed to settle", read, events)
					}
					time.Sleep(90 * time.Millisecond)
				}
			}
			if isAlias {
				lost := waitCertificate("interrupted")
				var repeated saasintegration.TargetHandoffDomainCertificateReceipt
				decode(send("PUT", path, spec, 202), &repeated)
				if repeated != lost {
					t.Fatal("duplicate PUT implicitly restarted lost order", repeated)
				}
				allowHandoffCert = false
				writePolicy(true)
				send("POST", path+"/continue", spec, 403)
				allowHandoffCert = true
				writePolicy(true)
				send("POST", path+"/continue", spec, 202)
			}
			issued := waitCertificate("certificate_staged")
			seen[name] = issued.Leaf
			privateKey := filepath.Join(e.Root, saasTargetDomainCertificateRoot, resourceID, request, saasHash([]byte(name)), "cert", "key.pem")
			if f, err := os.Lstat(privateKey); err != nil || !f.Mode().IsRegular() || f.Mode().Perm()&0077 != 0 || e.checkFilePath(privateKey, false) == nil {
				t.Fatal("staged key was not isolated from general file access", err)
			}
			var retry saasintegration.TargetHandoffDomainCertificateReceipt
			decode(send("PUT", path, spec, 202), &retry)
			if retry != issued || !saasDigest.MatchString(retry.Leaf) {
				t.Fatal("same-domain order replay did not preserve original leaf", retry)
			}
			if _, err := os.Lstat(filepath.Join(e.Root, "instances", inst.ID, "conf", "sites", fname)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("temporary listener remained after staging", err)
			}
		}
		if seen[names.Primary] == seen[names.Domains[0].Domain] {
			t.Fatal("independent authorities shared one certificate fingerprint")
		}
		if _, err := os.Lstat(filepath.Join(e.Root, "sites", resourceID, "cert", "fullchain.pem")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("staged certificate was installed on the prepared live site", err)
		}
		if current, err := e.load(resourceID); err != nil || current.Config.String("configHash") != site.Config.String("configHash") ||
			!current.Config.Bool("disabled") || current.Config.Bool("tls") {
			t.Fatal("certificate staging changed the disabled entrance", err)
		}
		t.Log("target certificate API: primary plus alias HTTP-01, separate permission, private leaves, abrupt exit/reconcile, no installation")

		set, err := store.AssembleSaaSTargetDomainCertificates(ctx, expected, spec, authFixture)
		setSHA, valid := set.Digest(expected, admission, time.Now())
		if err != nil || !valid || len(set.Members) != 2 || set.Members[0].Domain != names.Primary || set.Members[1].Domain != names.Domains[0].Domain {
			t.Fatal("valid staged certificates did not form a canonical set", err, set)
		}
		setOp := model.Operation{Name: saasTargetHandoffDomainCertificateSetCheck, Resource: site, Params: certParams}
		certParams["saasDomainCertificates"] = set
		out, err := executor.Execute(ctx, setOp, func(string) {})
		if err != nil || out.String("verified_certificate_set_sha256") != setSHA {
			t.Fatal("executor did not verify the full private certificate set", err, out)
		}
		modified := set
		modified.Members = slices.Clone(set.Members)
		modified.Members[1].Task = security.ID()
		certParams["saasDomainCertificates"] = modified
		if _, err := executor.Execute(ctx, setOp, func(string) {}); err == nil {
			t.Fatal("executor accepted a substitute certificate task")
		}
		certParams["saasDomainCertificates"] = set
		aliasCert := filepath.Join(e.Root, saasTargetDomainCertificateRoot, resourceID, request,
			saasHash([]byte(names.Domains[0].Domain)), "cert", "fullchain.pem")
		if err := os.Rename(aliasCert, aliasCert+".test-move"); err != nil {
			t.Fatal(err)
		}
		_, err = executor.Execute(ctx, setOp, func(string) {})
		if restoreErr := os.Rename(aliasCert+".test-move", aliasCert); restoreErr != nil || err == nil {
			t.Fatal("certificate set accepted a missing leaf or fixture could not restore it", err, restoreErr)
		}
		t.Log("target certificate set: all authorities and current private files verified together; missing leaf and substituted task rejected")

		install := model.Operation{Name: saasTargetHandoffDomainIngressInstall, Resource: site, Params: certParams}
		observe := install
		observe.Name = saasTargetHandoffDomainIngressObserve
		if _, err := executor.Execute(ctx, observe, func(string) {}); err == nil {
			t.Fatal("uninstalled group was accepted as stopped HTTPS")
		}
		cfg := filepath.Join(e.Root, "instances", inst.ID, "conf", "sites", site.ID+".conf")
		original, err := os.ReadFile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		revoked, revoke := context.WithCancel(ctx)
		var reached bool
		_, err = e.Execute(revoked, install, func(line string) {
			if line == saasTargetDomainIngressProbed {
				reached = true
				revoke()
			}
		})
		revoke()
		restored, readErr := os.ReadFile(cfg)
		if !reached || err == nil || readErr != nil || !bytes.Equal(restored, original) ||
			probeSaaSDisabled(ctx, inst, names.Primary) != nil {
			t.Fatal("revoked switch did not restore the original stopped config", reached, err, readErr)
		}
		binary, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		installBody, err := json.Marshal(install)
		if err != nil {
			t.Fatal(err)
		}
		proc := exec.CommandContext(ctx, binary, "-test.run=^TestSaaSManagedWorkflowExecutorExit$")
		proc.Env = append(os.Environ(), "OPSVIEW_SAAS_WORKFLOW_EXIT_ROOT="+e.Root, "OPSVIEW_SAAS_WORKFLOW_EXIT_ACME="+acme)
		proc.Stdin = bytes.NewReader(installBody)
		procOut, err := proc.CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 83 {
			t.Fatalf("group switch did not interrupt at the expected boundary: %v (%s)", err, procOut)
		}
		if _, err := executor.Execute(ctx, observe, func(string) {}); err == nil {
			t.Fatal("read-only observation committed a pending switch")
		}
		candidate, err := os.ReadFile(cfg)
		if err != nil || bytes.Equal(candidate, original) {
			t.Fatal("fixture did not leave new stopped HTTPS loaded", err)
		}
		changed := append(slices.Clone(candidate), []byte("\n# independent change\n")...)
		if err := os.WriteFile(cfg, changed, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := executor.Execute(ctx, install, func(string) {}); err == nil {
			t.Fatal("continuation overwrote an independent ingress edit")
		}
		file, err := os.ReadFile(cfg)
		if err != nil || !bytes.Equal(file, changed) {
			t.Fatal("independent ingress edit was altered", err)
		}
		if err := os.WriteFile(cfg, candidate, 0644); err != nil {
			t.Fatal(err)
		}
		out, err = executor.Execute(ctx, install, func(string) {})
		if err != nil || out.String("state") != "ingress_stopped" ||
			out.String("certificate_set_sha256") != setSHA || out.String("ingress_sha256") != saasHash(candidate) {
			t.Fatal("same request could not reconcile the stopped HTTPS switch", err, out)
		}
		for _, op := range []model.Operation{observe, install} {
			observed, err := executor.Execute(ctx, op, func(string) {})
			if err != nil || !maps.Equal(observed, out) {
				t.Fatal("completed readback changed original stopped HTTPS proof", err, observed)
			}
		}
		if err := os.Rename(aliasCert, aliasCert+".test-move"); err != nil {
			t.Fatal(err)
		}
		_, err = executor.Execute(ctx, observe, func(string) {})
		if restoreErr := os.Rename(aliasCert+".test-move", aliasCert); restoreErr != nil || err == nil {
			t.Fatal("observation accepted a missing on-disk leaf", err, restoreErr)
		}
		held, err := store.ResourceContext(ctx, resourceID)
		if err != nil || held.Revision != site.Revision || held.Status != "stopped" ||
			held.Config.String("saasManagedRevision") != "" || held.Config.Bool("tls") {
			t.Fatal("install incorrectly promoted the prepared resource", err, held.Revision)
		}
		t.Log("stopped target HTTPS: all authorities pinned and closed; cancellation restores baseline; abrupt exit resumes without changing revision; ingress and leaf drift rejected")

		ingressPath := route + "/domain-ingress"
		ingressSpec := saasintegration.TargetHandoffDomainIngressSpec{TargetHandoffDomainCertificateSpec: spec, CertificateSet: setSHA}
		allowHandoffIngress = false
		writePolicy(true)
		send("PUT", ingressPath, ingressSpec, 403)
		allowHandoffIngress = true
		writePolicy(true)
		send("GET", ingressPath, nil, 404)
		send("POST", ingressPath+"/continue", ingressSpec, 404)
		conflict := ingressSpec
		conflict.CertificateSet = strings.Repeat("f", 64)
		send("PUT", ingressPath, conflict, 409)
		workflowExecutor.domainIngressReply.Store(true)
		var admitted saasintegration.TargetHandoffDomainIngressReceipt
		decode(send("PUT", ingressPath, ingressSpec, 202), &admitted)
		waitIngress := func(state string) saasintegration.TargetHandoffDomainIngressReceipt {
			t.Helper()
			for deadline := time.Now().Add(16 * time.Second); ; {
				var receipt saasintegration.TargetHandoffDomainIngressReceipt
				decode(send("GET", ingressPath, nil, 200), &receipt)
				if receipt.Task != admitted.Task || receipt.Version != site.Revision || receipt.Verified || receipt.CertificateSet != setSHA {
					t.Fatal("ingress task changed identity or returned a historical receipt as live", receipt)
				}
				if receipt.State == state {
					return receipt
				}
				if time.Now().After(deadline) || ctx.Err() != nil {
					events, _ := store.Events(admitted.Task, 0)
					t.Fatal("stopped ingress did not settle", receipt, events)
				}
				time.Sleep(90 * time.Millisecond)
			}
		}
		lost := waitIngress("interrupted")
		var replay saasintegration.TargetHandoffDomainIngressReceipt
		decode(send("PUT", ingressPath, ingressSpec, 202), &replay)
		if replay != lost {
			t.Fatal("duplicate queue request restarted an unresolved task", replay)
		}
		send("POST", ingressPath+"/verify", ingressSpec, 409)
		allowHandoffIngress = false
		writePolicy(true)
		send("POST", ingressPath+"/continue", ingressSpec, 403)
		allowHandoffIngress = true
		writePolicy(true)
		send("POST", ingressPath+"/continue", ingressSpec, 202)
		installed := waitIngress("ingress_stopped")
		send("PUT", ingressPath, conflict, 409)
		var live saasintegration.TargetHandoffDomainIngressReceipt
		decode(send("POST", ingressPath+"/verify", ingressSpec, 200), &live)
		if !live.Verified {
			t.Fatal("machine verification did not prove a real ingress")
		}
		live.Verified = false
		if live != installed || live.Ingress != out.String("ingress_sha256") {
			t.Fatal("verified ingress differs from original stopped switch", live, installed)
		}
		if err := os.Rename(aliasCert, aliasCert+".test-move"); err != nil {
			t.Fatal(err)
		}
		send("GET", ingressPath, nil, 200)
		send("POST", ingressPath+"/verify", ingressSpec, 409)
		if err := os.Rename(aliasCert+".test-move", aliasCert); err != nil {
			t.Fatal(err)
		}
		t.Log("stopped target HTTPS machine API: scoped queue, changed digest denied, lost reply requires explicit continue, historical receipt distinct from live verification")

		payloadRoute := route + "/domain-payload"
		ingressProof := saasintegration.TargetHandoffGroupProof{Task: installed.Task, Admission: installed.Admission,
			Set: installed.CertificateSet, Ingress: installed.Ingress}
		allowHandoffPayload = false
		writePolicy(true)
		send("PUT", payloadRoute, ingressProof, 403)
		allowHandoffPayload = true
		writePolicy(true)
		send("GET", payloadRoute, nil, 404)
		wrongProof := ingressProof
		wrongProof.Task = security.ID()
		send("PUT", payloadRoute, wrongProof, 409)
		var payload saasintegration.TargetHandoffReceipt
		decode(send("PUT", payloadRoute, ingressProof, 202), &payload)
		if payload.State != "reserved" || payload.SHA256 != claim.Payload.SHA256 || payload.ResourceVersion != site.Revision ||
			payload.Bytes != claim.Payload.Bytes+admission.MySQL.Database.DumpBytes {
			t.Fatal("payload was not reserved under the original stopped revision", payload)
		}
		send("PUT", route+"/domain-release", manifest, 409)
		send("GET", route, nil, 404)
		stream := append(slices.Clone(portable), mysqlPayload...)
		corrupt := slices.Clone(stream)
		corrupt[0] ^= 0x01
		send("PUT", payloadRoute+"/payload", corrupt, 409)
		var payloadRead saasintegration.TargetHandoffReceipt
		decode(send("GET", payloadRoute, nil, 200), &payloadRead)
		if payloadRead.Receipt != payload.Receipt || payloadRead.State != "reserved" {
			t.Fatal("bad payload replaced original reservation", payloadRead)
		}
		workflowExecutor.domainPayloadReply.Store(true)
		send("PUT", payloadRoute+"/payload", stream, 503)
		decode(send("GET", payloadRoute, nil, 200), &payloadRead)
		if payloadRead.State != "reconcile" || payloadRead.Receipt != payload.Receipt {
			t.Fatal("lost reply did not expose the original staged files as needing reconciliation", payloadRead)
		}
		var reconciled saasintegration.TargetHandoffReceipt
		decode(send("POST", payloadRoute+"/reconcile", nil, 200), &reconciled)
		if reconciled.State != "staged" || reconciled.Receipt != payload.Receipt ||
			reconciled.SHA256 != payload.SHA256 || reconciled.Bytes != payload.Bytes {
			t.Fatal("reconcile replaced or could not verify the staged payload", reconciled)
		}
		verified, err := store.TargetDomainPayload(ctx, expected, authFixture)
		if err != nil || verified.Binding.ForActivation(expected, site.ID, saasintegration.ActivationSpec{
			ResourceVersion: site.Revision, Manifest: in.Release, TargetHandoff: payload.Receipt, KeepDisabled: true}) {
			t.Fatal("group payload leaked into ordinary activation", err)
		}
		stopped := saasintegration.TargetHandoffDomainIngressReceipt{}
		decode(send("POST", ingressPath+"/verify", ingressSpec, 200), &stopped)
		if !stopped.Verified || stopped.Ingress != installed.Ingress || stopped.Task != installed.Task {
			t.Fatal("private data staging changed the stopped group", stopped)
		}
		t.Logf("domain payload: grant, original receipt, isolation from legacy route, corrupt stream rejection, lost transfer response reconciliation and TLS readback verified; real MySQL=%v", mysqlDomainPrepare)

		releaseRoute, candidateRoute := route+"/domain-release", route+"/domain-candidate"
		if !slices.Contains(info.Capabilities, saasintegration.TargetHandoffDomainReleaseScope) {
			t.Fatal("approved domain release capability not advertised")
		}
		allowHandoffRelease = false
		writePolicy(true)
		send("PUT", releaseRoute, manifest, 403)
		send("GET", candidateRoute, nil, 403)
		allowHandoffRelease = true
		writePolicy(true)
		send("GET", releaseRoute, nil, 404)
		send("GET", candidateRoute, nil, 404)
		changedManifest := manifest
		changedManifest.Source = strings.Repeat("e", 64)
		send("PUT", releaseRoute, changedManifest, 409)
		send("PUT", releaseRoute, manifest, 200)
		send("GET", "sites/"+targetSite+"/uploads/"+request, nil, 403)
		send("POST", releaseRoute+"/verify", nil, 409)
		for _, b := range [][]byte{pc, mobile, asset, runtimeBody} {
			blob := releaseRoute + "/blobs/" + saasHash(b)
			send("PUT", blob, b, 200)
			var offset struct{ Offset int }
			decode(send("GET", blob, nil, 200), &offset)
			if offset.Offset != len(b) {
				t.Fatal("staged release did not preserve upload progress", offset)
			}
		}
		var releaseReceipt struct {
			Request  string `json:"request_id"`
			Manifest string `json:"manifest_sha256"`
			State    string `json:"state"`
		}
		decode(send("POST", releaseRoute+"/verify", nil, 200), &releaseReceipt)
		if releaseReceipt.Request != request || releaseReceipt.Manifest != claim.Manifest || releaseReceipt.State != "verified" {
			t.Fatal("upload did not prove the original signed release", releaseReceipt)
		}
		var candidateRead saasintegration.CandidateReceipt
		wrong := map[string]any{"resource_version": site.Revision, "upload_request_id": security.ID(), "manifest_sha256": claim.Manifest}
		send("PUT", candidateRoute, wrong, 409)
		candidateInput := map[string]any{"resource_version": site.Revision, "upload_request_id": request, "manifest_sha256": claim.Manifest}
		var candidateProof saasintegration.CandidateReceipt
		decode(send("PUT", candidateRoute, candidateInput, 200), &candidateProof)
		decode(send("GET", candidateRoute, nil, 200), &candidateRead)
		if candidateProof != candidateRead || candidateProof.State != "runtime_verified" || candidateProof.ResourceVersion != site.Revision ||
			candidateProof.Request != request || candidateProof.Manifest != claim.Manifest {
			t.Fatal("isolated runtime candidate proof did not bind the original signed release", candidateProof, candidateRead)
		}
		loader := saasintegration.TargetDomainReleaseBinding{Target: verified.Binding, Receipt: reconciled.Receipt}
		packageRoot, layout, err := e.saasLoadTargetDomainCandidate(ctx, site, expected, loader)
		if err != nil || layout.Runtime == nil {
			t.Fatal("runtime installer could not open exact verified candidate", err)
		}
		packageRoot.Close()
		loader.Receipt = security.ID()
		if root, _, err := e.saasLoadTargetDomainCandidate(ctx, site, expected, loader); err == nil {
			root.Close()
			t.Fatal("runtime installer opened candidate for a different staged payload receipt")
		}
		owner := saasCandidateOwner{Node: node, Principal: principal, Site: targetSite, Resource: site.ID}
		if root, _, err := e.saasLoadManagedCandidate(ctx, site, owner, request, claim.Manifest); err == nil {
			root.Close()
			t.Fatal("ordinary runtime installer opened group candidate proof")
		}
		send("GET", "sites/"+targetSite+"/candidates/"+request, nil, 404)
		if err := os.Rename(aliasCert, aliasCert+".test-move"); err != nil {
			t.Fatal(err)
		}
		decode(send("GET", candidateRoute, nil, 200), &candidateRead)
		if candidateRead.State != "drift" {
			t.Fatal("candidate reported ready after stopped ingress drift", candidateRead)
		}
		send("POST", releaseRoute+"/verify", nil, 409)
		if err := os.Rename(aliasCert+".test-move", aliasCert); err != nil {
			t.Fatal(err)
		}
		decode(send("POST", ingressPath+"/verify", ingressSpec, 200), &stopped)
		if !stopped.Verified || stopped.Ingress != installed.Ingress {
			t.Fatal("candidate stage changed the stopped entrance", stopped)
		}
		t.Log("domain release: isolated inbox, original signed manifest, resumable bytes, runtime candidate, revoked scope and stopped TLS drift verified")

		loader.Receipt = reconciled.Receipt
		runtimeInstall := model.Operation{Name: saasintegration.TargetHandoffDomainRuntimeInstall, Resource: site,
			Params: model.Config{"saasNode": node, "saasPrincipal": principal, "saasSite": targetSite, "saasRequest": request,
				"saasNodeAddresses": addresses, "saasDomainRelease": loader}}
		runtimeObserve := runtimeInstall
		runtimeObserve.Name = saasintegration.TargetHandoffDomainRuntimeObserve
		report := func(line string) { t.Log(line) }
		if _, err := executor.Execute(ctx, runtimeObserve, report); err == nil {
			t.Fatal("uninstalled runtime was reported as installed")
		}
		original, err = os.ReadFile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		runtimeRoute := route + "/domain-runtime"
		runtimeSpec := loader.RuntimeSpec()
		if !slices.Contains(info.Capabilities, saasintegration.TargetHandoffDomainRuntimeScope) {
			t.Fatal("approved stopped installation capability not advertised")
		}
		allowHandoffRuntime = false
		writePolicy(true)
		send("PUT", runtimeRoute, runtimeSpec, 403)
		allowHandoffRuntime = true
		writePolicy(true)
		send("GET", runtimeRoute, nil, 404)
		wrongRuntime := runtimeSpec
		wrongRuntime.Payload = security.ID()
		send("PUT", runtimeRoute, wrongRuntime, 409)
		workflowExecutor.domainRuntimeExit.Store(true)
		var runtimeQueued, runtimeRead saasintegration.TargetDomainRuntimeReceipt
		decode(send("PUT", runtimeRoute, runtimeSpec, 202), &runtimeQueued)
		waitRuntime := func(want string) saasintegration.TargetDomainRuntimeReceipt {
			t.Helper()
			end := time.Now().Add(16 * time.Second)
			for {
				var row saasintegration.TargetDomainRuntimeReceipt
				decode(send("GET", runtimeRoute, nil, 200), &row)
				if row.Task != runtimeQueued.Task || row.TargetDomainRuntimeSpec != runtimeSpec || row.Verified {
					t.Fatal("runtime install changed its original task", row)
				}
				if row.State == want {
					return row
				}
				if time.Now().After(end) || (row.State != "running" && row.State != "queued") {
					events, _ := store.Events(row.Task, 0)
					t.Fatal("runtime install did not reach the expected state", want, row, events)
				}
				time.Sleep(80 * time.Millisecond)
			}
		}
		waitRuntime("interrupted")
		send("POST", runtimeRoute+"/verify", runtimeSpec, 409)
		decode(send("PUT", runtimeRoute, runtimeSpec, 202), &runtimeRead)
		if runtimeRead.State != "interrupted" || runtimeRead.Task != runtimeQueued.Task {
			t.Fatal("repeated submission retried an uncertain install", runtimeRead)
		}
		if _, err := executor.Execute(ctx, runtimeObserve, report); err == nil {
			t.Fatal("read-only observation committed the interrupted runtime install")
		}
		candidate, err = os.ReadFile(cfg)
		if err != nil || bytes.Equal(original, candidate) {
			t.Fatal("interrupted install did not leave the replacement ingress", err)
		}
		changed = append(slices.Clone(candidate), []byte("\n# unknown runtime edit\n")...)
		if err := os.WriteFile(cfg, changed, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := executor.Execute(ctx, runtimeInstall, report); err == nil {
			t.Fatal("runtime resume overwrote an unrecognized ingress")
		}
		if read, err := os.ReadFile(cfg); err != nil || !bytes.Equal(read, changed) {
			t.Fatal("drifted runtime ingress was altered", err)
		}
		if err := os.WriteFile(cfg, candidate, 0644); err != nil {
			t.Fatal(err)
		}
		decode(send("POST", runtimeRoute+"/continue", runtimeSpec, 202), &runtimeRead)
		if runtimeRead.State != "queued" || runtimeRead.Task != runtimeQueued.Task {
			t.Fatal("continuation did not queue the original task", runtimeRead)
		}
		persistedRuntime := waitRuntime("installed_disabled")
		publicKey, err := e.SaaSHandoffPublicKey()
		if err != nil {
			t.Fatal(err)
		}
		pinnedPublic, err := base64.RawURLEncoding.DecodeString(publicKey)
		if err != nil {
			t.Fatal(err)
		}
		var verifiedRuntime saasintegration.TargetDomainRuntimeReceipt
		decode(send("POST", runtimeRoute+"/verify", runtimeSpec, 200), &verifiedRuntime)
		if !verifiedRuntime.Verified || verifiedRuntime.Task != runtimeQueued.Task || verifiedRuntime.Proof == nil ||
			verifiedRuntime.Live == nil || verifiedRuntime.Live.Source != claim ||
			!verifiedRuntime.Live.Verify(pinnedPublic, time.Now()) || persistedRuntime.Live != nil ||
			persistedRuntime.Proof == nil || *persistedRuntime.Proof != *verifiedRuntime.Proof ||
			verifiedRuntime.Proof.Ingress != saasHash(candidate) || verifiedRuntime.Proof.MySQLContent != admission.MySQL.Database.Content {
			t.Fatal("real observation did not match the durable stopped proof", persistedRuntime, verifiedRuntime)
		}
		primaryLeaf := filepath.Join(e.Root, "sites", site.ID, "domain-tls", request, "cert", "fullchain.pem")
		if err := os.Rename(primaryLeaf, primaryLeaf+".test-move"); err != nil {
			t.Fatal(err)
		}
		send("POST", runtimeRoute+"/verify", runtimeSpec, 409)
		waitRuntime("installed_disabled") // History remains separate from live verification.
		if err := os.Rename(primaryLeaf+".test-move", primaryLeaf); err != nil {
			t.Fatal(err)
		}
		adoption := runtimeObserve
		adoption.Name, adoption.Params = saasintegration.TargetHandoffDomainAdoptionVerify, maps.Clone(runtimeObserve.Params)
		adoption.Params["saasRuntimeTask"] = verifiedRuntime.Task
		if _, err := executor.Execute(ctx, adoption, report); err == nil {
			t.Fatal("absence of signed source retirement passed the target adoption check")
		}
		at := time.Now()
		evidence := verifiedRuntime.Live.TargetDomainRuntimeEvidence
		retired, err := evidence.SignSourceRetired(signer, at, at)
		if err != nil {
			t.Fatal(err)
		}
		changedEvidence := evidence
		changedEvidence.Proof.PolicyVersion++
		wrongRetirement, err := changedEvidence.SignSourceRetired(signer, at, at)
		if err != nil {
			t.Fatal(err)
		}
		adoption.Params["saasSourceDomainRetirement"] = wrongRetirement
		if _, err := executor.Execute(ctx, adoption, report); err == nil {
			t.Fatal("valid source signature for another policy version passed")
		}
		adoption.Params["saasSourceDomainRetirement"] = retired
		adoptable, err := executor.Execute(ctx, adoption, report)
		adoptionKey := saasintegration.ActivationKey{Node: node, Principal: principal, Site: targetSite, Request: request}
		baseline, valid := saasintegration.TargetDomainAdoptionFromConfig(adoptable, adoptionKey, loader, names.Primary, verifiedRuntime.Task, retired, time.Now())
		if err != nil || !valid || baseline.Aliases.Generation != names.Generation || len(baseline.Aliases.Bindings) != len(names.Domains) ||
			baseline.Aliases.Bindings[0].Domain != names.Domains[0].Domain {
			t.Fatal("exact signed source evidence did not yield the full live stopped target registry", err, adoptable)
		}
		allowHandoffRuntime = false
		writePolicy(true)
		send("POST", runtimeRoute+"/verify", runtimeSpec, 403)
		allowHandoffRuntime = true
		writePolicy(true)
		send("GET", "sites/"+targetSite, nil, 404)
		send("GET", "sites/"+targetSite+"/versions", nil, 404)
		installedRuntime, err := executor.Execute(ctx, runtimeInstall, report)
		if err != nil || installedRuntime.String("state") != "installed_disabled" ||
			installedRuntime.String("active_revision") != request || installedRuntime.String("manifest_sha256") != claim.Manifest ||
			installedRuntime.String("target_handoff_receipt_id") != reconciled.Receipt || installedRuntime.String("ingress_sha256") != saasHash(candidate) {
			t.Fatal("runtime continuation did not prove the exact stopped installation", err, installedRuntime)
		}
		wantRuntime, err := json.Marshal(installedRuntime)
		if err != nil {
			t.Fatal(err)
		}
		for _, op := range []model.Operation{runtimeObserve, runtimeInstall} {
			observed, err := executor.Execute(ctx, op, report)
			got, encodeErr := json.Marshal(observed)
			if err != nil || encodeErr != nil || !bytes.Equal(got, wantRuntime) {
				t.Fatal("runtime replay changed the stopped installation", err, encodeErr, observed)
			}
		}
		panel, err := store.ResourceContext(ctx, site.ID)
		if err != nil || panel.Revision != site.Revision || panel.Config.String("saasManagedRevision") != "" || panel.Config.Bool("tls") {
			t.Fatal("private runtime install released the held panel resource", err, panel)
		}
		t.Logf("domain runtime: actual all-domain disabled HTTPS, interrupted ingress reconciliation and site data readback verified; real MySQL=%v", mysqlDomainPrepare)
		adoptPath := "sites/" + targetSite + "/target-handoffs/" + request + "/domain-adoption"
		targetBase := "sites/" + targetSite + "/"
		if !slices.Contains(info.Capabilities, saasintegration.TargetHandoffDomainAdoptionScope) {
			t.Fatal("domain adoption capability missing for its authorized caller")
		}
		send("GET", adoptPath, nil, 404)
		send("POST", adoptPath+"/verify", nil, 404)
		send("PUT", adoptPath, wrongRetirement, 409)
		_, wrongSigner, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		forged, err := evidence.SignSourceRetired(wrongSigner, at, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		send("PUT", adoptPath, forged, 409)
		send("GET", "sites/"+targetSite, nil, 404)
		allowHandoffAdoption = false
		writePolicy(true)
		send("PUT", adoptPath, retired, 403)
		allowHandoffAdoption = true
		writePolicy(true)
		var committed, adoptionReplay, adoptionObserved saasintegration.TargetDomainAdoptionReceipt
		decode(send("PUT", adoptPath, retired, 200), &committed)
		decode(send("PUT", adoptPath, retired, 200), &adoptionReplay)
		decode(send("GET", adoptPath, nil, 200), &adoptionObserved)
		if committed != adoptionReplay || committed != adoptionObserved || committed.Verified || committed.Installation != evidence ||
			committed.Version != site.Revision+1 {
			t.Fatal("adoption did not return the original durable receipt", committed, adoptionObserved)
		}
		send("GET", "sites/"+principal+"/target-handoffs/"+request+"/domain-adoption", nil, 404)
		var registeredView saasintegration.ManagedSite
		decode(send("GET", "sites/"+targetSite, nil, 200), &registeredView)
		registeredSite, err := store.ResourceContext(ctx, resourceID)
		if err != nil || registeredSite.Config.String("expiresAt") != in.SiteExpiresAt {
			t.Fatal("registration changed the original site deadline", err)
		}
		deadline, _ := time.Parse(time.RFC3339Nano, in.SiteExpiresAt)
		if registeredView.EditBaseline == nil || registeredView.EditBaseline.ExpiresAt != deadline.UTC().Format(time.RFC3339) {
			t.Fatal("managed site did not preserve the publication API's whole-second deadline baseline")
		}
		var versions saasintegration.ManagedVersions
		decode(send("GET", targetBase+"versions", nil, 200), &versions)
		if len(versions.Versions) != 1 || versions.Versions[0].Revision != request || versions.Versions[0].Manifest != claim.Manifest {
			t.Fatal("adopted runtime version missing from the registered site", versions)
		}
		var reserved, provenance int
		if err := store.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM saas_target_handoff_domain_names WHERE request_id=?", request).Scan(&reserved); err != nil || reserved != 0 {
			t.Fatal("committed domains still hold reservations", err, reserved)
		}
		if err := store.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM saas_site_alias_bindings a JOIN saas_target_handoff_domain_certificates c
 ON c.task_id=a.certificate_task_id AND c.domain=a.domain WHERE a.adoption_request_id=? AND a.request_id IS NULL`, request).Scan(&provenance); err != nil || provenance != len(names.Domains) {
			t.Fatal("adopted aliases lost the original certificate task references", err, provenance)
		}
		if err := os.Rename(primaryLeaf, primaryLeaf+".test-move"); err != nil {
			t.Fatal(err)
		}
		send("POST", adoptPath+"/verify", nil, 409)
		send("GET", adoptPath, nil, 200)
		if err := os.Rename(primaryLeaf+".test-move", primaryLeaf); err != nil {
			t.Fatal(err)
		}
		decode(send("POST", adoptPath+"/verify", nil, 200), &adoptionObserved)
		if !adoptionObserved.Verified {
			t.Fatal("registered disabled version was not independently verified", adoptionObserved)
		}
		adoptionObserved.Verified = false
		if adoptionObserved != committed {
			t.Fatal("live verification changed the registered receipt")
		}
		enableKey := security.ID()
		enablePath := targetBase + "policy-requests/" + enableKey
		enable := saasintegration.SitePolicySpec{ResourceVersion: committed.Version, Installed: request, PolicyVersion: baseline.Proof.PolicyVersion, Mode: "enabled"}
		var enabled saasintegration.SitePolicyReceipt
		decode(send("PUT", enablePath, enable, 202), &enabled)
		for end := time.Now().Add(15 * time.Second); ; {
			decode(send("GET", enablePath, nil, 200), &enabled)
			if enabled.State == "applied" {
				break
			}
			if time.Now().After(end) || enabled.State == "failed" || enabled.State == "reconcile" || enabled.State == "interrupted" {
				events, _ := store.Events(enabled.Task, 0)
				t.Fatalf("adopted site's independent enable failed: %+v %+v", enabled, events)
			}
			time.Sleep(100 * time.Millisecond)
		}
		send("POST", adoptPath+"/verify", nil, 409)
		decode(send("GET", adoptPath, nil, 200), &adoptionObserved)
		var list saasintegration.SiteAliasList
		decode(send("GET", targetBase+"domain-aliases", nil, 200), &list)
		if adoptionObserved != committed || list.State != "verified" || list.Canonical != names.Primary || len(list.Aliases) != len(names.Domains) ||
			list.Aliases[0].Version != baseline.Aliases.Bindings[0].Version {
			t.Fatal("registered adoption or alias history changed after enabling", adoptionObserved, list)
		}
		var adoptedHealth saasintegration.ManagedSiteHealth
		decode(send("GET", targetBase+"health", nil, 200), &adoptedHealth)
		if adoptedHealth.Revision != committed.Version || adoptedHealth.InstalledRevision != request || adoptedHealth.Ingress != "observed" ||
			adoptedHealth.Certificate == nil || adoptedHealth.Certificate.SHA256 != baseline.PrimaryCertificate {
			t.Fatalf("adopted site did not expose the ordinary publish baseline: ingress=%s revision_match=%t installed_match=%t certificate=%t",
				adoptedHealth.Ingress, adoptedHealth.Revision == committed.Version, adoptedHealth.InstalledRevision == request, adoptedHealth.Certificate != nil)
		}
		t.Log("domain adoption: signed retirement verified, original registration replayed, actual stopped domains checked before independent enable")
		// The ordinary queue must accept an update and rollback after the
		// special handoff request. Keep both authorities and their versions.
		nextRequest, nextRelease := security.ID(), security.ID()
		nextPC := []byte("updated group PC")
		nextManifest := manifest
		nextManifest.Release = nextRelease
		nextManifest.Files = slices.Clone(manifest.Files)
		nextManifest.Files[2].SHA, nextManifest.Files[2].Size = saasHash(nextPC), int64(len(nextPC))
		var nextDefinition saasruntime.Definition
		if err := json.Unmarshal(runtimeBody, &nextDefinition); err != nil {
			t.Fatal(err)
		}
		nextDefinition.Release = nextRelease
		nextRuntime, err := json.Marshal(nextDefinition)
		if err != nil {
			t.Fatal(err)
		}
		nextManifest.Runtime = saasintegration.RuntimeFile{SHA256: saasHash(nextRuntime), Size: int64(len(nextRuntime))}
		uploadPath := targetBase + "uploads/" + nextRelease
		var uploaded struct {
			Manifest string `json:"manifest_sha256"`
		}
		decode(send("PUT", uploadPath, nextManifest, 200), &uploaded)
		for _, blob := range [][]byte{asset, mobile, nextPC, nextRuntime} {
			path := uploadPath + "/blobs/" + saasHash(blob)
			var head struct{ Offset int }
			decode(send("GET", path, nil, 200), &head)
			if head.Offset == 0 {
				send("PUT", path, blob, 200)
			} else if head.Offset != len(blob) {
				t.Fatal("unexpected upload offset", head)
			}
		}
		send("POST", uploadPath+"/verify", nil, 200)
		send("PUT", targetBase+"candidates/"+nextRequest, map[string]any{
			"resource_version": committed.Version, "upload_request_id": nextRelease, "manifest_sha256": uploaded.Manifest,
		}, 200)
		activateAdopted := func(request string, spec saasintegration.ActivationSpec) saasintegration.ActivationRecord {
			t.Helper()
			var out saasintegration.ActivationRecord
			path := targetBase + "activations/" + request
			decode(send("PUT", path, spec, 202), &out)
			for end := time.Now().Add(20 * time.Second); ; {
				decode(send("GET", path, nil, 200), &out)
				if out.State == "active" {
					return out
				}
				if time.Now().After(end) || out.State == "failed" || out.State == "reconcile" || out.State == "interrupted" {
					events, _ := store.Events(out.Task, 0)
					t.Fatalf("adopted site release did not activate: %+v %+v", out, events)
				}
				time.Sleep(100 * time.Millisecond)
			}
		}
		updated := activateAdopted(nextRequest, saasintegration.ActivationSpec{ResourceVersion: committed.Version,
			Expected: request, Candidate: nextRequest, Manifest: uploaded.Manifest})
		reverted := activateAdopted(security.ID(), saasintegration.ActivationSpec{ResourceVersion: updated.ResourceVersion,
			Expected: nextRequest, Rollback: request})
		if reverted.Manifest != claim.Manifest {
			t.Fatal("adopted release was not a usable rollback baseline", reverted)
		}
		aliasChange := saasintegration.SiteAliasChange{Version: reverted.ResourceVersion, Active: reverted.Request, Manifest: reverted.Manifest,
			Previous: list.Aliases[0].Domain, BindingVersion: list.Aliases[0].Version}
		aliasPath := targetBase + "alias-requests/" + security.ID()
		send("POST", aliasPath+"/preflight", aliasChange, 200)
		var removal saasintegration.SiteAliasReservation
		decode(send("PUT", aliasPath, aliasChange, 202), &removal)
		for end := time.Now().Add(15 * time.Second); ; {
			decode(send("GET", aliasPath, nil, 200), &removal)
			if removal.State == "active" {
				break
			}
			if time.Now().After(end) || removal.State == "failed" || removal.State == "reconcile" || removal.State == "interrupted" {
				events, _ := store.Events(removal.Task, 0)
				t.Fatalf("adopted alias removal failed: %+v %+v", removal, events)
			}
			time.Sleep(100 * time.Millisecond)
		}
		plan, err := store.SaaSSiteAliasRegistry(ctx, adoptionKey, site.ID)
		if err != nil || plan.Generation != names.Generation+1 || len(plan.Bindings) != 0 {
			t.Fatal("ordinary alias change did not advance the imported generation", err, plan)
		}
		t.Log("adopted site: ordinary update, original-version rollback, and imported alias generation verified")

	}
	if cdn != nil && !slices.Contains(info.Capabilities, "release.cdn_assets") {
		t.Fatal("managed CDN capability was not advertised")
	}
	base := "sites/" + site + "/"
	var preflight saasintegration.ProvisionCheck
	provision := map[string]any{"domain": domain, "name": "isolated production workflow", "estimated_bytes": 4096}
	if mysql.ID != "" {
		provision["mysql_instance_id"] = mysql.ID
		if !slices.Contains(info.Capabilities, saasintegration.DatabaseRecycleScope) || !slices.Contains(info.Capabilities, saasintegration.DatabaseRestoreScope) || !slices.Contains(info.Capabilities, saasintegration.DatabaseMigrationScope) || !slices.Contains(info.Capabilities, saasintegration.DatabaseMigrationCleanupScope) {
			t.Fatal("database recovery backends are not advertised to their authorized client")
		}
	}
	if mysqlMessages {
		if !slices.Contains(info.Capabilities, saasintegration.MySQLMessagesCapability) {
			t.Fatal("missing managed MySQL message capability")
		}
		provision["message_storage"] = "mysql"
		send("POST", base+"provision-preflight", map[string]any{"domain": domain, "name": "missing database", "estimated_bytes": 2048, "message_storage": "mysql"}, 400)
	}
	preflightRoute := base + "provision-preflight"
	if acme != "" {
		if !slices.Contains(info.Capabilities, "site.deployment_preflight") {
			t.Fatal("fresh deployment preflight capability is missing")
		}
		preflightRoute = base + "deployment-preflight"
		var blocked saasintegration.ProvisionCheck
		decode(send("POST", preflightRoute, map[string]any{"domain": "other-node.opsview.invalid", "name": "wrong node", "estimated_bytes": 4096}, 200), &blocked)
		if blocked.DNS != "blocked" || blocked.Blocker != "DNS_NOT_READY" || blocked.Token != "" || blocked.Expires != "" {
			t.Fatalf("wrong node returned a valid deployment preflight: %+v", blocked)
		}
	}
	decode(send("POST", preflightRoute, provision, 200), &preflight)
	if preflight.Blocker != "" || preflight.Token == "" || acme != "" && preflight.DNS != "confirmed" {
		t.Fatalf("qualified fresh deployment did not receive a preparation token: %+v", preflight)
	}
	provision["preflight_token"] = preflight.Token
	decode(send("PUT", base+"provisions/"+provisionReq, provision, 202), new(saasintegration.ProvisionReceipt))
	poll := func(f func() bool) {
		t.Helper()
		until := time.Now().Add(16 * time.Second)
		for !f() {
			if time.Now().After(until) || ctx.Err() != nil {
				t.Fatal("operation did not settle")
			}
			time.Sleep(90 * time.Millisecond)
		}
	}
	var prepared saasintegration.ProvisionReceipt
	poll(func() bool {
		decode(send("GET", base+"provisions/"+provisionReq, nil, 200), &prepared)
		if prepared.State == "failed" || prepared.State == "interrupted" {
			task, _ := store.Task(prepared.Task)
			events, _ := store.Events(prepared.Task, 0)
			t.Fatalf("prepare did not succeed: %+v %+v %+v", prepared, task, events)
		}
		return prepared.State == "succeeded"
	})
	res, err := store.ResolveSaaSProvision(ctx, saasintegration.ProvisionKey{Node: node, Principal: principal, Site: site})
	if err != nil || res == "" {
		t.Fatal("missing prepared site", err)
	}
	r, err := store.ResourceContext(ctx, res)
	if err != nil {
		t.Fatal(err)
	}
	waitSiteEdit := func(path string, submitted saasintegration.SitePolicyReceipt) saasintegration.SitePolicyReceipt {
		t.Helper()
		var result saasintegration.SitePolicyReceipt
		poll(func() bool {
			decode(send("GET", path, nil, 200), &result)
			if result.State == "failed" || result.State == "interrupted" || result.State == "reconcile" {
				events, _ := store.Events(submitted.Task, 0)
				t.Fatalf("site edit verification did not settle: %+v %+v", result, events)
			}
			return result.State == "applied"
		})
		if result.Task != submitted.Task || result.ResultVersion != submitted.PolicyVersion+1 ||
			result.SitePolicySpec != submitted.SitePolicySpec {
			t.Fatalf("site edit changed its original request: %+v", result)
		}
		return result
	}
	preparedFields := saasintegration.SiteEditFields{Name: "fixture-site", Note: "原站备注"}
	preparedEdit := saasintegration.SitePolicySpec{ResourceVersion: r.Revision, PolicyVersion: 1, Mode: "prepared", Settings: preparedFields}
	preparedEditID := security.ID()
	preparedEditPath := base + "edit-requests/" + preparedEditID
	var preparedEditTask saasintegration.SitePolicyReceipt
	send("PUT", base+"policy-requests/"+preparedEditID, preparedEdit, 400)
	decode(send("PUT", preparedEditPath, preparedEdit, 202), &preparedEditTask)
	waitSiteEdit(preparedEditPath, preparedEditTask)
	var inventory saasintegration.ManagedSite
	decode(send("GET", strings.TrimSuffix(base, "/"), nil, 200), &inventory)
	if inventory.EditBaseline == nil || inventory.EditBaseline.PolicyVersion != 2 || inventory.EditBaseline.Note != preparedFields.Note ||
		inventory.Revision != r.Revision || !inventory.Disabled || inventory.Name != preparedFields.Name {
		t.Fatalf("prepared site edit changed the release baseline: %+v", inventory)
	}
	r, err = store.ResourceContext(ctx, res)
	if err != nil {
		t.Fatal(err)
	}
	if acme != "" {
		const certificateScope = "site.certificate.issue"
		if !slices.Contains(info.Capabilities, certificateScope) || !slices.Contains(info.Capabilities, saasintegration.RenewCertificateScope) {
			t.Fatal("machine certificate backend was not advertised")
		}
		route := base + "certificates/" + managedWorkflowCertificateRequest
		var accepted, again, observed saasintegration.CertificateReceipt
		spec := saasintegration.CertificateSpec{Version: r.Revision}
		send("PUT", route, map[string]any{"resource_version": r.Revision, "private_key": "other"}, 400)
		send("PUT", "sites/"+principal+"/certificates/"+managedWorkflowCertificateRequest, spec, 404)
		send("PUT", route, saasintegration.CertificateSpec{Version: r.Revision + 1}, 409)
		challengeDir := filepath.Join(e.Root, "sites", res, "acme", ".well-known", "acme-challenge")
		original, err := os.Stat(challengeDir)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(challengeDir, 0700); err != nil {
			t.Fatal(err)
		}
		workflowExecutor.blockedCertificateProbe.Store(true)
		decode(send("PUT", route, spec, 202), &accepted)
		poll(func() bool {
			decode(send("GET", route, nil, 200), &observed)
			return observed.State == "failed"
		})
		order := filepath.Join(e.Root, "saas-certificates", res, managedWorkflowCertificateRequest, "order.json")
		if _, err := os.Stat(order); !errors.Is(err, os.ErrNotExist) || observed.Task != accepted.Task ||
			observed.Blocker != "HTTP_CHALLENGE_NOT_READY" || !observed.CanContinue || observed.Reconcile {
			t.Fatalf("an unready challenge did not leave the original certificate task retryable: %+v (%v)", observed, err)
		}
		if err := os.Chmod(challengeDir, original.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
		workflowExecutor.blockedCertificateProbe.Store(false)
		decode(send("POST", route+"/continue", nil, 202), &again)
		if again.Task != accepted.Task {
			t.Fatal("repairing HTTP-01 did not continue the original request")
		}
		poll(func() bool {
			decode(send("GET", route, nil, 200), &observed)
			if observed.State == "failed" || observed.Blocker == "CERTIFICATE_REQUEST_UNCONFIRMED" {
				events, _ := store.Events(accepted.Task, 0)
				t.Fatalf("ACME fixture could not install the certificate: %+v %+v", observed, events)
			}
			return observed.State == "interrupted"
		})
		decode(send("PUT", route, spec, 202), &again)
		if observed.Task != accepted.Task || again.Task != accepted.Task || again.State != "interrupted" || !again.CanContinue {
			t.Fatalf("duplicate request did not preserve the interrupted certificate task: %+v", again)
		}
		send("PUT", base+"certificates/"+strings.Repeat("9", 32), spec, 409)
		send("POST", route+"/cancel", nil, 409)
		writePolicy(false)
		send("POST", route+"/continue", nil, 403)
		writePolicy(true)
		decode(send("POST", route+"/continue", nil, 202), &again)
		if again.Task != accepted.Task || again.State != "queued" {
			t.Fatalf("continuation did not requeue original certificate task: %+v", again)
		}
		poll(func() bool {
			decode(send("GET", route, nil, 200), &observed)
			if observed.State == "interrupted" || observed.State == "failed" || observed.State == "reconcile" {
				events, _ := store.Events(accepted.Task, 0)
				t.Fatalf("certificate recovery failed: %+v %+v", observed, events)
			}
			return observed.State == "ready"
		})
		if observed.Version != r.Revision+1 || observed.Expires == "" || observed.Task != accepted.Task || observed.Reconcile {
			t.Fatalf("invalid certificate receipt after recovery: %+v", observed)
		}
		t.Log("HTTP-01 failure before ordering and executor interruption after install both continued the original certificate request")
	} else {
		// Install a test CA certificate through the same durable certificate task
		// available to the node operator. The site's preparation fence must move
		// without exposing the candidate or making the site unowned.
		crt, err := os.ReadFile(cert)
		if err != nil {
			t.Fatal(err)
		}
		private, err := os.ReadFile(key)
		if err != nil {
			t.Fatal(err)
		}
		certTask, err := store.Enqueue(model.Operation{Name: "site.certificate", Resource: r, Params: model.Config{"certificate": string(crt), "privateKey": string(private)}})
		if err != nil {
			t.Fatal(err)
		}
		poll(func() bool {
			current, err := store.Task(certTask.ID)
			if err != nil || current.State == "failed" || current.State == "interrupted" {
				events, _ := store.Events(certTask.ID, 0)
				t.Fatalf("certificate task did not succeed: %+v %+v %v", current, events, err)
			}
			return current.State == "succeeded"
		})
	}
	r, err = store.ResourceContext(ctx, res)
	if err != nil || r.Revision != prepared.Revision+1 || !r.Config.Bool("tls") || !r.Config.Bool("disabled") || r.Status != "stopped" {
		t.Fatal("certificate task did not advance the prepared HTTPS baseline", err)
	}
	crt, err := os.ReadFile(filepath.Join(e.Root, "sites", res, "cert", "fullchain.pem"))
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := pem.Decode(crt)
	if leaf == nil {
		t.Fatal("invalid fixture certificate")
	}
	visitor, closeProbe, err := saasPinnedTLSProbe(domain, addresses[0], 443, saasHash(leaf.Bytes), roots)
	if err != nil {
		t.Fatal(err)
	}
	defer closeProbe()
	visit := func(path string, want int, mobile bool) string {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for {
			req, err := http.NewRequestWithContext(ctx, "GET", "https://"+domain+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			if mobile {
				req.Header.Set("User-Agent", "iPhone Mobile")
			}
			resp, err := visitor.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			// Recycle and restore leave serving workers in flight briefly.
			// Retry only the other known closed response; content, wrong
			// host or any unrelated response fails immediately.
			oldClosed := want == 410 && resp.StatusCode == 403 && string(data) == "SITE_DISABLED\n" ||
				want == 403 && resp.StatusCode == 410 && resp.Header.Get("X-OpsView-Revision") == "" && bytes.Contains(data, []byte("<title>410 Gone</title>"))
			if err == nil && oldClosed && time.Now().Before(deadline) {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			if err != nil || resp.StatusCode != want {
				t.Fatalf("visit %s: got %d %q (%v), want %d", path, resp.StatusCode, data, err, want)
			}
			return string(data)
		}
	}
	visit("/", 403, false)
	var health saasintegration.ManagedSiteHealth
	decode(send("GET", base+"health", nil, 200), &health)
	if health.Ingress != "disabled" || health.PendingMessages != nil || health.InstalledRevision != "" {
		t.Fatalf("prepared site health reports an active runtime: %+v", health)
	}
	cssForHost := func(host string) string { return "/* https://" + host + "/ */\nbody{}" }
	upload := func(release, request, version string, revision int, targetDomain ...string) saasintegration.ActivationSpec {
		t.Helper()
		host := domain
		if len(targetDomain) == 1 {
			host = targetDomain[0]
		}
		def := saasruntime.Definition{Schema: 1, Site: site, Release: release,
			Forms:    map[string]saasruntime.FormDefinition{"0:17": {TypeID: 17, Language: "cn", Name: "留言", Fields: []saasruntime.FormField{{ID: 4, Name: "姓名", Required: true}}}},
			Counters: map[string]saasruntime.CounterBinding{"1": {URL: "/", Baseline: 24}},
		}
		body, _ := json.Marshal(def)
		pc, mobile, asset := []byte(version+" pc"), []byte(version+" mobile"), []byte(cssForHost(host))
		files := []saasintegration.StaticFile{
			{URL: "/assets/site.css", Size: int64(len(asset)), SHA256: saasHash(asset)},
			{URL: "/", Device: "mobile", Size: int64(len(mobile)), SHA256: saasHash(mobile)},
			{URL: "/", Device: "pc", Size: int64(len(pc)), SHA256: saasHash(pc)},
		}
		localImage := []byte("image from old local storage")
		localPath := "/uploads/img/20261203/" + strings.Repeat("e", 32) + ".png"
		bodies := [][]byte{pc, mobile, asset, body}
		if cdn != nil {
			files = append(files[:1], append([]saasintegration.StaticFile{{URL: localPath, Size: int64(len(localImage)), SHA256: saasHash(localImage)}}, files[1:]...)...)
			bodies = append(bodies, localImage)
		}
		schema, cdnVersion := 2, cdn != nil && version == "v2"
		if cdnVersion {
			schema = 4
			files = append(files, cdn.file, ossCDN.file)
			slices.SortFunc(files, func(a, b saasintegration.StaticFile) int {
				return cmp.Compare(a.Device+":"+a.URL, b.Device+":"+b.URL)
			})
		}
		manifest := map[string]any{"schema": schema, "release_id": release, "source_sha256": strings.Repeat("f", 64),
			"files": files, "runtime": saasintegration.RuntimeFile{Size: int64(len(body)), SHA256: saasHash(body)}}
		up := base + "uploads/" + release
		var receipt struct {
			Manifest string `json:"manifest_sha256"`
		}
		decode(send("PUT", up, manifest, 200), &receipt)
		for _, b := range bodies {
			blob := up + "/blobs/" + saasHash(b)
			var received struct{ Offset int }
			decode(send("GET", blob, nil, 200), &received)
			if received.Offset != len(b) {
				if received.Offset != 0 || version == "v2" && bytes.Equal(b, asset) {
					t.Fatalf("unexpected incremental upload offset for %s: %d", blob, received.Offset)
				}
				send("PUT", blob, b, 200)
			}
		}
		if cdnVersion {
			send("GET", up+"/blobs/"+cdn.file.SHA256, nil, 404)
			send("GET", up+"/blobs/"+ossCDN.file.SHA256, nil, 404)
		}
		send("POST", up+"/verify", nil, 200)
		var proof saasintegration.CandidateReceipt
		candidate := base + "candidates/" + request
		input := map[string]any{"resource_version": revision, "upload_request_id": release, "manifest_sha256": receipt.Manifest}
		if cdnVersion {
			if err := os.Rename(ossCDN.credential, ossCDN.credential+".held"); err != nil {
				t.Fatal(err)
			}
			decode(send("PUT", candidate, input, 200), &proof)
			if proof.State != "cdn_unavailable" || visit("/", 200, false) != "v1 pc" {
				t.Fatalf("missing version was accepted: %+v", proof)
			}
			if err := os.Rename(ossCDN.credential+".held", ossCDN.credential); err != nil {
				t.Fatal(err)
			}
			cdn.broken.Store(true)
			decode(send("PUT", candidate, input, 200), &proof)
			if proof.State != "cdn_unavailable" || visit("/", 200, false) != "v1 pc" {
				t.Fatalf("a corrupt CDN file was accepted or disturbed the active release: %+v", proof)
			}
			cdn.broken.Store(false)
		}
		decode(send("PUT", candidate, input, 200), &proof)
		if proof.State != "runtime_verified" || proof.Manifest != receipt.Manifest {
			t.Fatalf("wrong candidate receipt: %+v", proof)
		}
		return saasintegration.ActivationSpec{ResourceVersion: revision, Candidate: request, Manifest: receipt.Manifest}
	}
	activate := func(request string, spec saasintegration.ActivationSpec) saasintegration.ActivationRecord {
		t.Helper()
		path := base + "activations/" + request
		var submitted, repeat, active saasintegration.ActivationRecord
		decode(send("PUT", path, spec, 202), &submitted)
		decode(send("PUT", path, spec, 202), &repeat)
		if submitted.Task == "" || submitted.Task != repeat.Task || repeat.State == "active" {
			t.Fatalf("acceptance declared active or duplicated: %+v %+v", submitted, repeat)
		}
		changed := spec
		changed.ResourceVersion++
		send("PUT", path, changed, 409)
		if request == managedWorkflowInterruptedRequest {
			poll(func() bool {
				decode(send("GET", path, nil, 200), &active)
				return active.State == "interrupted"
			})
			send("POST", path+"/cancel", nil, 409)
			if visit("/", 200, false) != "v2 pc" {
				t.Fatal("interrupted executor did not leave a live revision to reconcile")
			}
			var again saasintegration.ActivationRecord
			decode(send("PUT", path, spec, 202), &again)
			if again.State != "interrupted" || again.Task != submitted.Task {
				t.Fatal("repeating submission restarted an uncertain request")
			}
			decode(send("POST", path+"/continue", nil, 202), &again)
			if again.State != "queued" || again.Task != submitted.Task {
				t.Fatal("continuation did not requeue the original request")
			}
		}
		poll(func() bool {
			decode(send("GET", path, nil, 200), &active)
			if active.State == "failed" || active.State == "interrupted" {
				task, _ := store.Task(submitted.Task)
				events, _ := store.Events(submitted.Task, 0)
				journal, _ := output(ctx, "journalctl", "--no-pager", "-n", "30", "-u", "opsview-saas-"+res+"-"+spec.Manifest+".service")
				t.Fatalf("verification failed: %+v %+v %+v\n%s", active, task, events, journal)
			}
			return active.State == "active"
		})
		if active.Task != submitted.Task || active.ResourceVersion != spec.ResourceVersion+1 || active.Request != request {
			t.Fatalf("wrong active receipt: %+v", active)
		}
		return active
	}

	firstReq := strings.Repeat("3", 32)
	firstPath := base + "activations/" + firstReq
	send("GET", firstPath, nil, 412, principal)
	send("GET", "sites/"+principal+"/activations/"+firstReq, nil, 404)
	send("GET", firstPath, nil, 404)
	spec := upload(strings.Repeat("1", 32), strings.Repeat("2", 32), "v1", r.Revision)
	visit("/", 403, false)
	first := activate(firstReq, spec)
	if first.Manifest != spec.Manifest || visit("/", 200, false) != "v1 pc" || visit("/", 200, true) != "v1 mobile" ||
		visit("/assets/site.css", 200, false) != cssForHost(domain) {
		t.Fatalf("first HTTPS deployment does not match receipt: %+v", first)
	}
	visit("/__opsview/diagnostics", 404, false)
	if acme != "" {
		var previous saasintegration.CertificateReceipt
		decode(send("GET", base+"certificates/"+managedWorkflowCertificateRequest, nil, 200), &previous)
		if previous.State != "superseded" {
			t.Fatalf("historical certificate receipt reported a stopped site: %+v", previous)
		}
	}
	decode(send("GET", base+"health", nil, 200), &health)
	if health.Revision != first.ResourceVersion || health.Ingress != "observed" || health.InstalledRevision != firstReq ||
		health.PendingMessages == nil || *health.PendingMessages != 0 || health.Certificate == nil || health.Certificate.SHA256 != saasHash(leaf.Bytes) {
		t.Fatalf("actual runtime not observed: %+v", health)
	}
	if cdn != nil {
		cdn.configure(t, site, filepath.Join(e.Root, "saas-managed", res))
		ossCDN.configure(t, site, filepath.Join(e.Root, "saas-managed", res))
		visit(cdn.file.URL, 404, false)
	}

	secondReq := managedWorkflowInterruptedRequest
	next := upload(strings.Repeat("4", 32), strings.Repeat("5", 32), "v2", first.ResourceVersion)
	next.Expected = firstReq
	second := activate(secondReq, next)
	if second.Manifest != next.Manifest || visit("/", 200, false) != "v2 pc" {
		t.Fatalf("second deployment does not match receipt: %+v", second)
	}
	if cdn != nil {
		cdn.visit(t, ctx, visitor, domain, site)
		ossCDN.visit(t, ctx, visitor, domain, site)
		if visit("/uploads/img/20261203/"+strings.Repeat("e", 32)+".png", 200, false) != "image from old local storage" {
			t.Fatal("local asset changed")
		}
		rolled := activate(security.ID(), saasintegration.ActivationSpec{ResourceVersion: second.ResourceVersion, Expected: secondReq, Rollback: firstReq})
		if rolled.Manifest != first.Manifest || visit("/", 200, true) != "v1 mobile" {
			t.Fatalf("CDN release did not roll back to the original publication: %+v", rolled)
		}
		visit(cdn.file.URL, 404, false)
		reactivated := activate(security.ID(), saasintegration.ActivationSpec{ResourceVersion: rolled.ResourceVersion, Expected: rolled.Request, Rollback: secondReq})
		if reactivated.Manifest != second.Manifest {
			t.Fatalf("CDN revision was not restored: %+v", reactivated)
		}
		cdn.visit(t, ctx, visitor, domain, site)
		ossCDN.visit(t, ctx, visitor, domain, site)
		if visit("/uploads/img/20261203/"+strings.Repeat("e", 32)+".png", 200, false) != "image from old local storage" {
			t.Fatal("local asset changed")
		}
		var current saasintegration.SitePolicy
		decode(send("GET", base+"policy", nil, 200), &current)
		policy := saasintegration.SitePolicySpec{ResourceVersion: reactivated.ResourceVersion, Installed: reactivated.Request, PolicyVersion: current.PolicyVersion, Mode: "disabled"}
		policyPath := base + "policy-requests/" + security.ID()
		send("PUT", policyPath, policy, 202)
		var observed saasintegration.SitePolicyReceipt
		poll(func() bool {
			decode(send("GET", policyPath, nil, 200), &observed)
			return observed.State == "applied"
		})
		policy.Mode, policy.PolicyVersion = "enabled", observed.ResultVersion
		policyPath = base + "policy-requests/" + security.ID()
		cdn.broken.Store(true)
		var pending saasintegration.SitePolicyReceipt
		decode(send("PUT", policyPath, policy, 202), &pending)
		poll(func() bool {
			decode(send("GET", policyPath, nil, 200), &observed)
			return observed.State == "interrupted"
		})
		visit("/", 403, false)
		cdn.broken.Store(false)
		decode(send("POST", policyPath+"/continue", nil, 202), &observed)
		if observed.Task != pending.Task {
			t.Fatal("enable after CDN repair did not continue the original request")
		}
		poll(func() bool {
			decode(send("GET", policyPath, nil, 200), &observed)
			return observed.State == "applied"
		})
		cdn.visit(t, ctx, visitor, domain, site)
		ossCDN.visit(t, ctx, visitor, domain, site)
		if visit("/uploads/img/20261203/"+strings.Repeat("e", 32)+".png", 200, false) != "image from old local storage" {
			t.Fatal("local asset changed")
		}
		t.Log("mTLS versioned OSS/Qiniu CDN manifest and local image, missing binding and mismatch rejection, original candidate retry, live HTTPS resource, both rollback directions and guarded re-enable verified")
		return
	}
	expired := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	editSpec := saasintegration.SitePolicySpec{ResourceVersion: second.ResourceVersion, PolicyVersion: 2, Installed: secondReq, Mode: "enabled",
		Settings: saasintegration.SiteEditFields{Name: "fixture-site-updated", Note: "批准的备注", ExpiresAt: expired}}
	editPath := base + "edit-requests/" + managedWorkflowSiteEditRequest
	var editedTask, editResult saasintegration.SitePolicyReceipt
	send("PUT", editPath, map[string]any{"settings": map[string]any{"name": "invalid", "directory": "/not-allowed"}}, 400)
	send("GET", "sites/"+principal+"/edit-requests/"+managedWorkflowSiteEditRequest, nil, 404)
	decode(send("PUT", editPath, editSpec, 202), &editedTask)
	poll(func() bool {
		decode(send("GET", editPath, nil, 200), &editResult)
		return editResult.State == "interrupted"
	})
	visit("/", 301, false)
	visit("/", 301, true)
	if editResult.Task != editedTask.Task || !editResult.CanContinue {
		t.Fatalf("unsettled edit lost its original request: %+v", editResult)
	}
	send("POST", base+"detach-requests/"+security.ID()+"/preflight", saasintegration.SiteDetachSpec{
		Version: editSpec.ResourceVersion, PolicyVersion: editSpec.PolicyVersion, Installed: editSpec.Installed}, 409)
	send("GET", base+"policy-requests/"+managedWorkflowSiteEditRequest, nil, 404)
	send("POST", base+"policy-requests/"+managedWorkflowSiteEditRequest+"/continue", nil, 404)
	send("PUT", base+"activations/"+security.ID(), saasintegration.ActivationSpec{ResourceVersion: second.ResourceVersion, Expected: secondReq, Rollback: firstReq}, 409)
	reserved := model.Resource{ID: security.ID(), Kind: "site", Name: editSpec.Settings.Name, Status: "pending", Config: model.Config{}}
	if store.Create(&reserved) == nil {
		t.Fatal("another site acquired the name of an unresolved edit")
	}
	alteredEdit := editSpec
	alteredEdit.Settings.Note = "different request fields"
	send("PUT", editPath, alteredEdit, 409)
	allowEdit = false
	writePolicy(true)
	send("POST", editPath+"/continue", nil, 403)
	send("GET", editPath, nil, 403)
	inventory = saasintegration.ManagedSite{}
	decode(send("GET", strings.TrimSuffix(base, "/"), nil, 200), &inventory)
	if inventory.EditBaseline != nil {
		t.Fatal("site edit fields showed without site.edit")
	}
	allowEdit = true
	writePolicy(true)
	decode(send("PUT", editPath, editSpec, 202), &editResult)
	if editResult.State != "interrupted" || editResult.Task != editedTask.Task {
		t.Fatal("repeated PUT resumed or replaced an interrupted edit")
	}
	send("POST", editPath+"/continue", nil, 202)
	editResult = waitSiteEdit(editPath, editedTask)
	decode(send("GET", strings.TrimSuffix(base, "/"), nil, 200), &inventory)
	if inventory.EditBaseline == nil || inventory.EditBaseline.ExpiresAt != expired || inventory.EditBaseline.Note != editSpec.Settings.Note ||
		inventory.EditBaseline.Installed != secondReq || inventory.Revision != second.ResourceVersion || inventory.Name != editSpec.Settings.Name || !inventory.TLS {
		t.Fatalf("site edit did not preserve the deployment and TLS: %+v", inventory)
	}
	send("PUT", base+"edit-requests/"+security.ID(), editSpec, 409)
	editSpec.PolicyVersion = editResult.ResultVersion
	editSpec.Settings.ExpiresAt = ""
	renewEditPath := base + "edit-requests/" + security.ID()
	decode(send("PUT", renewEditPath, editSpec, 202), &editedTask)
	renewedEdit := waitSiteEdit(renewEditPath, editedTask)
	if visit("/", 200, false) != "v2 pc" || visit("/", 200, true) != "v2 mobile" {
		t.Fatal("renewing the deadline did not restore the unchanged PC and mobile release")
	}
	decode(send("GET", editPath, nil, 200), &editResult)
	if editResult.State != "superseded" || editResult.Settings.ExpiresAt != expired {
		t.Fatalf("a later edit overwrote the earlier result: %+v", editResult)
	}
	if os.Getenv("OPSVIEW_SAAS_TEST_LIVE_MYSQL_SITE") == "1" {
		database, err := store.ResourceContext(ctx, r.Config.String("databaseId"))
		if err != nil || database.Kind != "database" || !r.Config.Bool("saasMySQLMessages") {
			t.Fatal("dedicated database not bound")
		}
		challenge := func() {
			t.Helper()
			request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+domain+"/__site/forms/0/17/challenge", strings.NewReader("{}"))
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Origin", "https://"+domain)
			request.Header.Set("Content-Type", "application/json")
			response, err := visitor.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			var got struct {
				Code string
				Data saasruntime.FormChallenge
			}
			if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&got); err != nil ||
				response.StatusCode != 200 || got.Code != "OK" || got.Data.Token == "" {
				t.Fatalf("managed form challenge failed: %d %q (%v)", response.StatusCode, got.Code, err)
			}
		}
		challenge()
		if n, err := e.scalar(ctx, mysql, database.Name, "SELECT COUNT(*) FROM challenges;"); err != nil || n != 1 {
			t.Fatalf("visitor challenge did not use the dedicated MySQL store: %d %v", n, err)
		}
		rolled := activate(security.ID(), saasintegration.ActivationSpec{ResourceVersion: second.ResourceVersion, Expected: secondReq, Rollback: firstReq})
		if visit("/", 200, false) != "v1 pc" || visit("/", 200, true) != "v1 mobile" || rolled.Manifest != first.Manifest {
			t.Fatal("MySQL message-backed site did not roll back both devices")
		}
		challenge()
		if n, err := e.scalar(ctx, mysql, database.Name, "SELECT COUNT(*) FROM challenges;"); err != nil || n != 2 {
			t.Fatalf("rollback dropped or replaced MySQL challenge state: %d %v", n, err)
		}
		var status saasintegration.DedicatedDatabase
		decode(send("GET", base+"database/health", nil, 200), &status)
		if status.Privilege != "readwrite" || status.Connection != "verified" {
			t.Fatalf("managed forms did not retain their minimum grant: %+v", status)
		}
		send("PUT", base+"database/grant-requests/"+security.ID(),
			saasintegration.DatabaseGrantSpec{Version: status.Version, Level: "admin", Expected: "readwrite"}, 409)
		rotation := base + "database/rotation-requests/" + security.ID()
		var rotate, original saasintegration.DatabaseTaskReceipt
		decode(send("PUT", rotation, map[string]int{"resource_version": status.Version}, 202), &original)
		poll(func() bool {
			decode(send("GET", rotation, nil, 200), &rotate)
			if rotate.State == "failed" || rotate.State == "interrupted" {
				events, _ := store.Events(rotate.Task, 0)
				t.Fatalf("message database rotation failed: %+v %+v", rotate, events)
			}
			return rotate.State == "succeeded"
		})
		if rotate.Task != original.Task || rotate.Version != status.Version+1 ||
			e.saasProbeMySQLAccount(ctx, mysql, database.Name, database.Config.String("username"), database.Config.String("password")) != "denied" {
			t.Fatal("rotation did not update the original dedicated account")
		}
		challenge()
		if n, err := e.scalar(ctx, mysql, database.Name, "SELECT COUNT(*) FROM challenges;"); err != nil || n != 3 {
			t.Fatalf("live service did not pick up the rotated credential: %d %v", n, err)
		}
		t.Log("managed MySQL forms retained their outbox database across rollback and live credential rotation")
		return
	}

	if os.Getenv("OPSVIEW_SAAS_TEST_DETACH") == "1" {
		spec := saasintegration.SiteDetachSpec{Version: second.ResourceVersion, PolicyVersion: renewedEdit.ResultVersion, Installed: secondReq}
		requestID := security.ID()
		path := base + "detach-requests/" + requestID
		body := func(token string, spec saasintegration.SiteDetachSpec) any {
			return struct {
				saasintegration.SiteDetachSpec
				Token string `json:"confirmation"`
			}{spec, token}
		}
		send("GET", path, nil, 404)
		send("POST", path+"/preflight", spec, 412, security.ID())
		bad := spec
		bad.PolicyVersion--
		send("POST", path+"/preflight", bad, 409)
		var preview saasintegration.SiteDetachPreview
		decode(send("POST", path+"/preflight", spec, 200), &preview)
		if preview.Node != node || preview.Site != site || preview.Request != requestID || preview.Domain != domain ||
			preview.Mode != "enabled" || !preview.Retained || preview.SiteDetachSpec != spec || preview.Token == "" {
			t.Fatalf("wrong preview: %+v", preview)
		}
		send("PUT", base+"detach-requests/"+security.ID(), body(preview.Token, spec), 409)
		send("PUT", "sites/"+security.ID()+"/detach-requests/"+requestID, body(preview.Token, spec), 404)
		// Expire the fixture confirmation without delaying the Linux suite.
		if _, err := store.DB.ExecContext(ctx, "UPDATE saas_site_detach_confirmations SET expires=0 WHERE request_id=?", requestID); err != nil {
			t.Fatal(err)
		}
		send("PUT", path, body(preview.Token, spec), 409)
		decode(send("POST", path+"/preflight", spec, 200), &preview)
		allowDetach = false
		writePolicy(true)
		send("PUT", path, body(preview.Token, spec), 403)
		send("GET", base+"health", nil, 200)
		allowDetach = true
		writePolicy(true)
		var database saasintegration.DedicatedDatabase
		if mysql.ID != "" {
			decode(send("GET", base+"database/health", nil, 200), &database)
		}
		registeredBefore, err := store.ResourceContext(ctx, res)
		if err != nil {
			t.Fatal(err)
		}
		var dedicated model.Resource
		if mysql.ID != "" {
			dedicated, err = store.ResourceContext(ctx, registeredBefore.Config.String("databaseId"))
			if err != nil || dedicated.Kind != "database" || database.Connection != "verified" {
				t.Fatalf("missing healthy dedicated database: %+v (%v)", database, err)
			}
		}
		var detached, repeated saasintegration.SiteDetachReceipt
		decode(send("PUT", path, body(preview.Token, spec), 200), &detached)
		decode(send("PUT", path, body(preview.Token, spec), 200), &repeated)
		if detached != repeated || detached.State != "detached" || !detached.Retained || detached.Installed != secondReq || detached.DetachedAt == "" {
			t.Fatalf("wrong detach receipt: %+v / %+v", detached, repeated)
		}
		send("PUT", path, body(preview.Token, bad), 409)
		send("POST", path+"/preflight", spec, 409)
		send("GET", strings.TrimSuffix(base, "/"), nil, 404)
		send("GET", base+"health", nil, 404)
		send("GET", base+"provisions/"+provisionReq, nil, 404)
		send("GET", base+"uploads/"+strings.Repeat("4", 32), nil, 404)
		send("PUT", base+"activations/"+security.ID(), next, 404)
		send("GET", base+"database/health", nil, 404)
		var list struct{ Sites []saasintegration.ManagedSite }
		decode(send("GET", "sites", nil, 200), &list)
		if slices.ContainsFunc(list.Sites, func(row saasintegration.ManagedSite) bool { return row.Site == site }) {
			t.Fatal("detached site remains in machine inventory")
		}
		allowDetach = false
		writePolicy(true)
		send("GET", path, nil, 403)
		allowDetach = true
		writePolicy(true)
		decode(send("GET", path, nil, 200), &repeated)
		if detached != repeated {
			t.Fatal("receipt changed when scope was restored")
		}
		if visit("/", 200, false) != "v2 pc" || visit("/", 200, true) != "v2 mobile" ||
			visit("/assets/site.css", 200, false) != cssForHost(domain) {
			t.Fatal("detach changed the served release")
		}
		challenge, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+domain+"/__site/forms/0/17/challenge", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		challenge.Header.Set("Origin", "https://"+domain)
		challenge.Header.Set("Content-Type", "application/json")
		resp, err := visitor.Do(challenge)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("detach stopped the site's dynamic service: %d", resp.StatusCode)
		}
		registeredAfter, err := store.ResourceContext(ctx, res)
		if err != nil || registeredBefore.Revision != registeredAfter.Revision ||
			registeredBefore.UpdatedAt != registeredAfter.UpdatedAt ||
			registeredBefore.Config.String("configHash") != registeredAfter.Config.String("configHash") {
			t.Fatal("detach changed the persisted web registration", err)
		}
		if mysql.ID != "" && e.saasProbeMySQLAccount(ctx, mysql, dedicated.Name,
			dedicated.Config.String("username"), dedicated.Config.String("password")) != "verified" {
			t.Fatal("detach revoked the real dedicated MySQL account")
		}
		if available, err := store.IsAvailableSaaSManualBinding(ctx, security.ID(), res); err != nil || available {
			t.Fatal("detached resource could be reassigned under a fresh site ID", err)
		}
		var rows int
		if err := store.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit WHERE action=?", "saas.site.detach:"+principal).Scan(&rows); err != nil || rows != 1 {
			t.Fatalf("repeated detach changed the audit: %d %v", rows, err)
		}
		t.Log("detach verified: no machine writes, original HTTPS and dynamic service retained")
		return
	}

	policyRequest := func(id, mode string, version int, interrupted bool) saasintegration.SitePolicyReceipt {
		t.Helper()
		path := base + "policy-requests/" + id
		spec := saasintegration.SitePolicySpec{ResourceVersion: second.ResourceVersion, PolicyVersion: version, Installed: secondReq, Mode: mode}
		var submitted, repeat, result saasintegration.SitePolicyReceipt
		decode(send("PUT", path, spec, 202), &submitted)
		decode(send("PUT", path, spec, 202), &repeat)
		if submitted.Task != repeat.Task || submitted.Task == "" || repeat.State == "applied" {
			t.Fatalf("policy request duplicated or declared applied before lookup: %+v %+v", submitted, repeat)
		}
		changed := spec
		changed.PolicyVersion++
		send("PUT", path, changed, 409)
		send("GET", "sites/"+principal+"/policy-requests/"+id, nil, 404)
		if interrupted {
			poll(func() bool {
				decode(send("GET", path, nil, 200), &result)
				return result.State == "interrupted"
			})
			if visit("/", 403, false) != "SITE_DISABLED\n" || visit("/assets/site.css", 403, true) != "SITE_DISABLED\n" {
				t.Fatal("policy was not enforced after the executor exited")
			}
			send("GET", base+"policy", nil, 409)
			alternate := spec
			alternate.Mode = "enabled"
			send("PUT", base+"policy-requests/"+strings.Repeat("e", 32), alternate, 409)
			send("PUT", base+"activations/"+strings.Repeat("e", 32),
				saasintegration.ActivationSpec{ResourceVersion: second.ResourceVersion, Expected: secondReq, Rollback: firstReq}, 409)
			writePolicy(false)
			send("POST", path+"/continue", nil, 403)
			send("GET", path, nil, 403)
			writePolicy(true)
			decode(send("PUT", path, spec, 202), &repeat)
			if repeat.Task != submitted.Task || repeat.State != "interrupted" {
				t.Fatalf("repeated PUT silently resumed a policy task: %+v", repeat)
			}
			decode(send("POST", path+"/continue", nil, 202), &repeat)
			if repeat.Task != submitted.Task || repeat.State != "queued" {
				t.Fatalf("continuation did not retain the original policy task: %+v", repeat)
			}
		}
		poll(func() bool {
			decode(send("GET", path, nil, 200), &result)
			if result.State == "failed" || result.State == "interrupted" || result.State == "reconcile" {
				task, _ := store.Task(submitted.Task)
				events, _ := store.Events(submitted.Task, 0)
				t.Fatalf("policy verification failed: %+v %+v %+v", result, task, events)
			}
			return result.State == "applied"
		})
		if result.Task != submitted.Task || result.ResultVersion != version+1 || result.ResourceVersion != second.ResourceVersion || result.Installed != secondReq {
			t.Fatalf("policy request changed the installed revision or advanced twice: %+v", result)
		}
		return result
	}
	var observedPolicy saasintegration.SitePolicy
	decode(send("GET", base+"policy", nil, 200), &observedPolicy)
	if observedPolicy.Mode != "enabled" || observedPolicy.PolicyVersion != renewedEdit.ResultVersion || observedPolicy.Installed != secondReq {
		t.Fatalf("incorrect initial installed policy: %+v", observedPolicy)
	}
	recycleBaseline := saasintegration.SiteRecycleBaseline{
		Stopped:  saasintegration.SitePolicySpec{ResourceVersion: second.ResourceVersion, PolicyVersion: renewedEdit.ResultVersion, Installed: secondReq, Mode: "disabled"},
		Manifest: second.Manifest,
	}
	send("POST", base+"recycle-preflight", recycleBaseline, 409)
	disable := policyRequest(managedWorkflowSitePolicyRequest, "disabled", renewedEdit.ResultVersion, true)
	disabledEdit := editSpec
	disabledEdit.PolicyVersion, disabledEdit.Mode = disable.ResultVersion, "disabled"
	disabledEdit.Settings.Note = "停用期间的备注"
	disabledEditPath := base + "edit-requests/" + security.ID()
	invalidMode := disabledEdit
	invalidMode.Mode = "enabled"
	send("PUT", disabledEditPath, invalidMode, 409)
	decode(send("PUT", disabledEditPath, disabledEdit, 202), &editedTask)
	disabledEditResult := waitSiteEdit(disabledEditPath, editedTask)
	visit("/", 403, false)
	visit("/", 403, true)
	recycleBaseline.Stopped.PolicyVersion = disabledEditResult.ResultVersion
	send("POST", "sites/"+principal+"/recycle-preflight", recycleBaseline, 404)
	wrongRecycle := recycleBaseline
	wrongRecycle.Manifest = strings.Repeat("a", 64)
	send("POST", base+"recycle-preflight", wrongRecycle, 409)
	writePolicy(false)
	send("POST", base+"recycle-preflight", recycleBaseline, 403)
	writePolicy(true)
	var recycleCheck saasintegration.SiteRecycleCheck
	decode(send("POST", base+"recycle-preflight", recycleBaseline, 200), &recycleCheck)
	databaseImpact := "none"
	if mysql.ID != "" {
		databaseImpact = "retained"
	}
	if recycleCheck.Node != node || recycleCheck.Site != site || recycleCheck.State != "baseline_verified" ||
		recycleCheck.SiteRecycleBaseline != recycleBaseline || !recycleCheck.BackupRequired || recycleCheck.Database != databaseImpact {
		t.Fatalf("site lifecycle impact did not match the live baseline: %+v", recycleCheck)
	}
	var stopped saasintegration.ActivationRecord
	decode(send("GET", base+"activations/"+secondReq, nil, 200), &stopped)
	if stopped.State != "reconcile" {
		t.Fatalf("disabled release reported as live: %+v", stopped)
	}
	decode(send("GET", base+"health", nil, 200), &health)
	if health.Ingress != "disabled" || health.InstalledRevision != secondReq || health.Certificate == nil || health.Certificate.SHA256 != saasHash(leaf.Bytes) {
		t.Fatalf("health did not distinguish stopped site from an absent release: %+v", health)
	}
	backupSite, err := store.ResourceContext(ctx, res)
	if err != nil {
		t.Fatal(err)
	}
	if !apiDomainAlias {
		seedSaaSLifecycleState(t, ctx, e, backupSite.ID)
		backupRequest := managedWorkflowSiteRecycle
		backup := model.Operation{Name: saasSiteBackupSeal, Resource: backupSite, Params: model.Config{
			"saasNode": node, "saasPrincipal": principal, "saasSite": site, "saasNodeAddresses": addresses,
			"saasRequest": backupRequest, "saasManifest": second.Manifest,
		}}
		archive, err := executor.Execute(ctx, backup, func(line string) { t.Log(line) })
		if err != nil || archive.String("state") != "sealed" || !saasDigest.MatchString(archive.String("sha256")) || archive.String("request_id") != backupRequest {
			t.Fatalf("could not seal the real stopped site: %+v (%v)", archive, err)
		}
		again, err := executor.Execute(ctx, backup, func(line string) { t.Log(line) })
		if err != nil || again.String("sha256") != archive.String("sha256") {
			t.Fatalf("original backup request did not retain its archive: %+v (%v)", again, err)
		}
		decode(send("GET", base+"health", nil, 200), &health)
		if health.Ingress != "disabled" || health.InstalledRevision != secondReq {
			t.Fatalf("sealing the backup changed the live site state: %+v", health)
		}
		checkSaaSSiteLifecycleFixture(t, ctx, e, inst, store, backup, archive, address, visit, base, principal, recycleBaseline, send, writePolicy, mysqlHandoff)
	} else {
		seedSaaSLifecycleState(t, ctx, e, backupSite.ID)
		installSaaSLifecycleNeighbor(t, ctx, e, inst)
	}
	if sourceHandoffFixtureMode() && !sourceDomainSeal {
		return
	}
	maintenance := policyRequest(strings.Repeat("a", 32), "maintenance", disabledEditResult.ResultVersion, false)
	for _, mobile := range []bool{false, true} {
		body := visit("/", 200, mobile)
		if !strings.Contains(body, "网站暂时关闭") || strings.Contains(body, "v2 ") {
			t.Fatal("maintenance served the archived page", body)
		}
	}
	enable := policyRequest(strings.Repeat("b", 32), "enabled", maintenance.ResultVersion, false)
	decode(send("GET", base+"policy", nil, 200), &observedPolicy)
	if observedPolicy.PolicyVersion != enable.ResultVersion || observedPolicy.ResourceVersion != second.ResourceVersion ||
		observedPolicy.Mode != "enabled" || observedPolicy.Effective != "enabled" || visit("/", 200, true) != "v2 mobile" {
		t.Fatalf("re-enabling did not restore the same publication: %+v", observedPolicy)
	}
	if !mysqlMessages && !apiDomainAlias {
		verifySaaSMessageRelayService(t, ctx, &Engine{Root: e.Root}, res, node, site)
	}
	decode(send("GET", base+"policy-requests/"+disable.ID, nil, 200), &disable)
	if disable.State != "superseded" {
		t.Fatalf("older policy reported as current: %+v", disable)
	}

	var diff saasintegration.VersionDifference
	send("GET", base+"activations/"+secondReq+"/diff/"+principal, nil, 404)
	decode(send("GET", base+"activations/"+secondReq+"/diff/"+firstReq, nil, 200), &diff)
	if diff.Base != firstReq || diff.Target != secondReq || diff.Pages != (saasintegration.VersionChanges{Changed: 2}) ||
		diff.Assets != (saasintegration.VersionChanges{Unchanged: 1}) || !diff.RuntimeChange {
		t.Fatalf("version differences do not match published bytes: %+v", diff)
	}
	nginxConfig := filepath.Join(e.Root, "instances", inst.ID, "conf", "sites", res+".conf")
	current, err := os.ReadFile(nginxConfig)
	if err != nil {
		t.Fatal(err)
	}
	modified := append(bytes.Clone(current), []byte("\n# operator changed the live ingress configuration\n")...)
	if err := os.WriteFile(nginxConfig, modified, 0644); err != nil {
		t.Fatal(err)
	}
	var drift saasintegration.ActivationRecord
	decode(send("GET", base+"activations/"+secondReq, nil, 200), &drift)
	if drift.State != "reconcile" {
		t.Fatalf("configuration drift was accepted as active: %+v", drift)
	}
	health = saasintegration.ManagedSiteHealth{}
	decode(send("GET", base+"health", nil, 200), &health)
	if health.Ingress != "drift" || health.InstalledRevision != "" || health.PendingMessages != nil || health.Certificate != nil {
		t.Fatalf("health query trusted drifted config: %+v", health)
	}
	if actual, err := os.ReadFile(nginxConfig); err != nil || !bytes.Equal(actual, modified) {
		t.Fatal("read-only receipt check modified operator changes", err)
	}
	if err := os.WriteFile(nginxConfig, current, 0644); err != nil {
		t.Fatal(err)
	}
	rolled := activate(strings.Repeat("7", 32), saasintegration.ActivationSpec{ResourceVersion: second.ResourceVersion, Expected: secondReq, Rollback: firstReq})
	if rolled.Manifest != first.Manifest || visit("/", 200, true) != "v1 mobile" {
		t.Fatalf("rollback did not restore the original release: %+v", rolled)
	}
	decode(send("GET", base+"policy", nil, 200), &observedPolicy)
	if observedPolicy.PolicyVersion != enable.ResultVersion || observedPolicy.Installed != rolled.Request {
		t.Fatalf("rollback unexpectedly changed the access policy: %+v", observedPolicy)
	}
	changeRoute := base + "domain-change-preflight"
	if apiDomainSwitch {
		retirementID := security.ID()
		retirementPath := base + "release-retirements/" + retirementID
		spec := saasintegration.ReleaseRetireSpec{Version: rolled.ResourceVersion, Active: rolled.Request, Target: firstReq}
		var preview saasintegration.ReleaseRetirePreview
		input := struct {
			saasintegration.ReleaseRetireSpec
			Confirmation string `json:"confirmation"`
		}{ReleaseRetireSpec: spec}
		send("GET", retirementPath, nil, 404)
		send("POST", "sites/"+principal+"/release-retirements/"+retirementID+"/preflight", spec, 404)
		decode(send("POST", retirementPath+"/preflight", spec, 200), &preview)
		// The rollback aliased the first manifest. Retiring that old receipt
		// must never mutate the live tree or detach its running service.
		if preview.Manifest != rolled.Manifest || preview.Request != retirementID {
			t.Fatalf("wrong release retirement preview: %+v", preview)
		}
		input.Confirmation = preview.Confirmation
		if _, err := store.DB.ExecContext(ctx, `UPDATE saas_release_retirement_confirmations SET expires=1 WHERE token_hash=?`, security.Hash(input.Confirmation)); err != nil {
			t.Fatal(err)
		}
		send("PUT", retirementPath, input, 409)
		decode(send("POST", retirementPath+"/preflight", spec, 200), &preview)
		input.Confirmation = preview.Confirmation
		staleSite := spec
		staleSite.Version--
		send("POST", retirementPath+"/preflight", staleSite, 409)
		ingress, err := os.ReadFile(nginxConfig)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(nginxConfig, append(bytes.Clone(ingress), []byte("\n# local operator drift\n")...), 0644); err != nil {
			t.Fatal(err)
		}
		send("PUT", retirementPath, input, 409)
		if err := os.WriteFile(nginxConfig, ingress, 0644); err != nil {
			t.Fatal(err)
		}
		allowRetire = false
		writePolicy(true)
		send("PUT", retirementPath, input, 403)
		allowRetire = true
		writePolicy(true)
		var committed, retried, checked saasintegration.ReleaseRetireReceipt
		decode(send("PUT", retirementPath, input, 200), &committed)
		decode(send("PUT", retirementPath, input, 200), &retried)
		decode(send("GET", retirementPath, nil, 200), &checked)
		if committed != retried || committed != checked || committed.RetiredAt == "" || committed.ReleaseRetireSpec != spec {
			t.Fatalf("retirement did not preserve original receipt: %+v %+v %+v", committed, retried, checked)
		}
		send("PUT", base+"activations/"+security.ID(), saasintegration.ActivationSpec{ResourceVersion: rolled.ResourceVersion, Expected: rolled.Request, Rollback: firstReq}, 409)
		var inventory saasintegration.ManagedVersions
		decode(send("GET", base+"versions", nil, 200), &inventory)
		if len(inventory.Versions) != 3 || inventory.Versions[0].RetiredAt != "" ||
			inventory.Versions[2].Revision != firstReq || inventory.Versions[2].RetiredAt != committed.RetiredAt ||
			visit("/", 200, false) != "v1 pc" || visit("/", 200, true) != "v1 mobile" {
			t.Fatalf("retirement affected active bytes or lost history: %+v", inventory)
		}
		reclaimable := saasintegration.ReleaseRetireSpec{Version: rolled.ResourceVersion, Active: rolled.Request, Target: second.Request}
		oldPath := base + "release-retirements/" + security.ID()
		decode(send("POST", oldPath+"/preflight", reclaimable, 200), &preview)
		input.ReleaseRetireSpec, input.Confirmation = reclaimable, preview.Confirmation
		send("PUT", oldPath, input, 200)
		siteResource, err := store.ResourceContext(ctx, res)
		if err != nil {
			t.Fatal(err)
		}
		checkSaaSPhysicalReclaim(t, ctx, e, inst, siteResource, store, base, principal, address, rolled, first, second, visit, send, func(enabled bool) {
			allowReclaim = enabled
			writePolicy(true)
		})
	}

	change := saasintegration.DomainChangeSpec{Version: rolled.ResourceVersion, Active: rolled.Request, Manifest: rolled.Manifest, Domain: "replacement-workflow.opsview.invalid"}
	const aliasHost = "secondary-workflow.opsview.invalid"
	var aliasPin string
	checkAliasRevision := func(revision, content string) {
		t.Helper()
		if !apiDomainAlias {
			return
		}
		client, closeProbe, err := saasPinnedTLSProbe(aliasHost, addresses[0], 443, aliasPin, roots)
		if err != nil {
			t.Fatal(err)
		}
		defer closeProbe()
		for agent, suffix := range map[string]string{"desktop": "pc", "iPhone Mobile": "mobile"} {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+aliasHost+"/", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("User-Agent", agent)
			res, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(res.Body)
			res.Body.Close()
			if err != nil || res.StatusCode != 200 || res.Header.Get("X-OpsView-Revision") != revision || string(body) != content+" "+suffix {
				t.Fatalf("domain switch did not preserve alias: %d %q %v", res.StatusCode, body, err)
			}
		}
	}
	if apiDomainAlias {
		id := security.ID()
		path := base + "alias-requests/" + id
		listPath := base + "domain-aliases"
		alias := saasintegration.SiteAliasChange{Version: change.Version, Active: change.Active, Manifest: change.Manifest, Domain: aliasHost, RedirectHTTP: true}
		var list saasintegration.SiteAliasList
		decode(send("GET", listPath, nil, 200), &list)
		if list.State != "verified" || list.Canonical != domain || list.Version != alias.Version || list.Active != alias.Active ||
			list.Manifest != alias.Manifest || len(list.Aliases) != 0 || list.Partial || !slices.Contains(info.Capabilities, saasintegration.SiteAliasScope) {
			t.Fatal("missing or invalid live alias list", list)
		}
		bad := alias
		bad.Domain = "other-node.opsview.invalid"
		send("POST", path+"/preflight", bad, 409)
		bad.Domain = "secondary.not-approved.invalid"
		send("POST", path+"/preflight", bad, 403)
		send("GET", path, nil, 404)
		var preflight saasintegration.SiteAliasBaseline
		decode(send("POST", path+"/preflight", alias, 200), &preflight)
		if preflight.State != "baseline_verified" || preflight.Request != id || preflight.SiteAliasChange != alias || preflight.Canonical != domain {
			t.Fatal("bad alias preflight", preflight)
		}
		send("GET", path, nil, 404)
		var queued, observed, replay saasintegration.SiteAliasReservation
		decode(send("PUT", path, alias, 202), &queued)
		bad = alias
		bad.RedirectHTTP = false
		send("PUT", path, bad, 409)
		send("GET", "sites/"+principal+"/alias-requests/"+id, nil, 404)
		poll(func() bool {
			decode(send("GET", path, nil, 200), &observed)
			if observed.Task != queued.Task || observed.State == "interrupted" || observed.State == "failed" {
				events, _ := store.Events(queued.Task, 0)
				t.Fatalf("source alias did not settle: %+v %+v", observed, events)
			}
			return observed.State == "active"
		})
		decode(send("PUT", path, alias, 202), &replay)
		decode(send("GET", listPath, nil, 200), &list)
		if replay.Task != queued.Task || replay.State != "recorded" || list.State != "verified" || len(list.Aliases) != 1 ||
			list.Aliases[0].Domain != aliasHost || list.Aliases[0].Version != observed.ResultVersion || !list.Aliases[0].RedirectHTTP {
			t.Fatal("alias request did not replay or list its verified binding", replay, list)
		}
		aliasPin = list.Aliases[0].CertificateHash
		allowAlias = false
		writePolicy(true)
		send("GET", path, nil, 403)
		send("GET", listPath, nil, 403)
		allowAlias = true
		writePolicy(true)
		// A persisted success is not sufficient when the live config has
		// drifted. Change only this private fixture file, then restore it.
		liveConfig, err := os.ReadFile(nginxConfig)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(nginxConfig, append(bytes.Clone(liveConfig), []byte("\n# alias fixture drift\n")...), 0644); err != nil {
			t.Fatal(err)
		}
		decode(send("GET", path, nil, 200), &observed)
		if observed.State != "reconcile" {
			t.Fatal("alias registration was mistaken for a live result", observed)
		}
		if err := os.WriteFile(nginxConfig, liveConfig, 0644); err != nil {
			t.Fatal(err)
		}
		checkAliasRevision(change.Active, "v1")
		// Keep the actual Nginx/certificate unchanged while the published
		// name resolves away from this node. A pinned TCP probe alone still
		// sees v1 here but cannot attest to the public alias.
		const fixtureHosts = "/etc/hosts"
		hosts, err := os.ReadFile(fixtureHosts)
		if err != nil {
			t.Fatal(err)
		}
		driftedHosts := make([]string, 0)
		aliasEntries := 0
		for _, line := range strings.Split(string(hosts), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 2 && fields[1] == aliasHost {
				aliasEntries++
				continue
			}
			driftedHosts = append(driftedHosts, line)
		}
		if aliasEntries != 2 {
			t.Fatal("isolated DNS fixture did not have both approved alias entries")
		}
		t.Cleanup(func() {
			if err := os.WriteFile(fixtureHosts, hosts, 0644); err != nil {
				t.Error(err)
			}
		})
		driftedHosts = append(driftedHosts, "192.0.2.41\t"+aliasHost, "")
		if err := os.WriteFile(fixtureHosts, []byte(strings.Join(driftedHosts, "\n")), 0644); err != nil {
			t.Fatal(err)
		}
		poll(func() bool {
			decode(send("GET", listPath, nil, 200), &list)
			return list.State == "reconcile" && len(list.Aliases) == 1 && list.Aliases[0].Domain == aliasHost
		})
		checkAliasRevision(change.Active, "v1")
		remove := saasintegration.SiteAliasChange{Version: list.Version, Active: list.Active, Manifest: list.Manifest,
			Previous: aliasHost, BindingVersion: list.Aliases[0].Version}
		removePath := base + "alias-requests/" + security.ID()
		var removalBaseline saasintegration.SiteAliasBaseline
		decode(send("POST", removePath+"/preflight", remove, 200), &removalBaseline)
		if removalBaseline.State != "baseline_verified" || removalBaseline.SiteAliasChange != remove {
			t.Fatal("could not verify the owned old vhost for removal after DNS moved", removalBaseline)
		}
		send("GET", removePath, nil, 404)
		if err := os.WriteFile(fixtureHosts, hosts, 0644); err != nil {
			t.Fatal(err)
		}
		poll(func() bool {
			decode(send("GET", listPath, nil, 200), &list)
			return list.State == "verified"
		})
		t.Log("alias DNS drift did not certify a pinned old ingress; restoring DNS recovered the existing binding")
		t.Log("alias machine API verified preflight, scope, cross-site denial, request replay, live list and drift")
		taken := change
		taken.Domain = aliasHost
		send("POST", changeRoute, taken, 409)
	}
	currentConf, err := os.ReadFile(nginxConfig)
	if err != nil {
		t.Fatal(err)
	}
	var checked struct {
		saasintegration.DomainChangeSpec
		Current string `json:"current_domain"`
		State   string `json:"state"`
		Node    string `json:"node_id"`
		Site    string `json:"site_id"`
	}
	decode(send("POST", changeRoute, change, 200), &checked)
	if checked.DomainChangeSpec != change || checked.Current != domain || checked.State != "baseline_verified" || checked.Node != node || checked.Site != site {
		t.Fatalf("domain preflight did not confirm the exact live baseline: %+v", checked)
	}
	conflicting := model.Resource{Name: "domain conflict fixture", Kind: "site", Status: "ready", Config: model.Config{"domains": change.Domain}}
	if err := store.Create(&conflicting); err != nil {
		t.Fatal(err)
	}
	if raw := send("POST", changeRoute, change, 409); !bytes.Contains(raw, []byte("DOMAIN_CONFLICT")) {
		t.Fatalf("site domain collision was not detected: %s", raw)
	}
	if _, err := store.DB.Exec("DELETE FROM resources WHERE id=?", conflicting.ID); err != nil {
		t.Fatal(err)
	}
	wrongTarget := change
	wrongTarget.Domain = "other-node.opsview.invalid"
	if raw := send("POST", changeRoute, wrongTarget, 409); !bytes.Contains(raw, []byte("DNS_NOT_READY")) {
		t.Fatalf("foreign DNS target was not identified: %s", raw)
	}
	wrongTarget.Domain = "opsview.invalid"
	send("POST", changeRoute, wrongTarget, 403)
	staleBaseline := change
	staleBaseline.Manifest = second.Manifest
	send("POST", changeRoute, staleBaseline, 409)
	send("POST", "sites/"+principal+"/domain-change-preflight", change, 404)
	if err := os.WriteFile(nginxConfig, append(bytes.Clone(currentConf), []byte("# local config drift\n")...), 0644); err != nil {
		t.Fatal(err)
	}
	send("POST", changeRoute, change, 409)
	if err := os.WriteFile(nginxConfig, currentConf, 0644); err != nil {
		t.Fatal(err)
	}
	writePolicy(false)
	send("POST", changeRoute, change, 403)
	writePolicy(true)
	if visit("/", 200, false) != "v1 pc" || visit("/", 200, true) != "v1 mobile" {
		t.Fatal("domain preflight changed the live site")
	}
	if apiDomainSwitch {
		published := upload(security.ID(), security.ID(), "v1", change.Version, change.Domain)
		spec := saasintegration.DomainSwitchSpec{DomainChangeSpec: change, Candidate: published.Candidate, NewManifest: published.Manifest}
		draft := upload(security.ID(), security.ID(), "draft content", change.Version, change.Domain)
		draftSpec := spec
		draftSpec.Candidate, draftSpec.NewManifest = draft.Candidate, draft.Manifest
		draftID := security.ID()
		draftPath := base + "domain-requests/" + draftID
		var receipt, rejected saasintegration.DomainSwitchRecord
		decode(send("PUT", draftPath, draftSpec, 202), &receipt)
		poll(func() bool {
			decode(send("GET", draftPath, nil, 200), &rejected)
			if rejected.State == "interrupted" {
				t.Fatalf("draft should be blocked before requesting the certificate: %+v", rejected)
			}
			return rejected.State == "failed"
		})
		if rejected.Task != receipt.Task || rejected.Phase != "certificate" || rejected.Blocker != "DOMAIN_CONTENT_CHANGED" || rejected.Certificate != "" {
			t.Fatalf("draft returned the wrong receipt: %+v", rejected)
		}
		if _, err := os.Lstat(filepath.Join(e.Root, "saas-domain-changes", res, draftID)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("unpublished content reached the certificate stage", err)
		}
		const counter = "/index.php?m=api&c=Ajax&a=arcclick&_ajax=1&aid=1&type="
		if visit(counter+"view", 200, false) != "25" {
			t.Fatal("the old runtime did not persist the initial counter change")
		}
		path := base + "domain-requests/" + managedWorkflowDomainCertificateRequest
		var queued, status saasintegration.DomainSwitchRecord
		var dbBefore saasintegration.DedicatedDatabase
		if mysql.ID != "" {
			decode(send("GET", base+"database/health", nil, 200), &dbBefore)
			if dbBefore.Connection != "verified" {
				t.Fatal("expected the original site's dedicated database to be ready")
			}
			if err := e.dbRun(ctx, mysql, dbBefore.Name, "CREATE TABLE scoped_authority (id INT PRIMARY KEY); INSERT INTO scoped_authority VALUES (3051);"); err != nil {
				t.Fatal(err)
			}
		}
		writePolicy(false)
		send("PUT", path, spec, 403)
		writePolicy(true)
		send("PUT", "sites/"+principal+"/domain-requests/"+managedWorkflowDomainCertificateRequest, spec, 404)
		decode(send("PUT", path, spec, 202), &queued)
		waitInterruption := func(phase string) {
			t.Helper()
			poll(func() bool {
				decode(send("GET", path, nil, 200), &status)
				if status.State == "failed" || status.State == "active" || status.State == "interrupted" && status.Phase != phase {
					events, _ := store.Events(queued.Task, 0)
					t.Fatalf("expected interruption during %s: %+v %+v", phase, status, events)
				}
				return status.State == "interrupted"
			})
			if !status.CanContinue || status.CanCancel || status.Task != queued.Task {
				t.Fatalf("interrupted task lost its execution lock: %+v", status)
			}
		}
		waitInterruption("certificate")
		checkAliasRevision(change.Active, "v1")
		if visit("/", 200, true) != "v1 mobile" {
			t.Fatal("interrupted certificate phase changed the live site")
		}
		decode(send("PUT", path, spec, 202), &status)
		if status.Task != queued.Task || status.State != "interrupted" {
			t.Fatal("replay changed the original request", status)
		}
		send("PUT", path, draftSpec, 409)
		send("PUT", base+"domain-requests/"+security.ID(), spec, 409)
		send("POST", path+"/cancel", nil, 409)
		send("POST", base+"activations/"+managedWorkflowDomainCertificateRequest+"/continue", nil, 409)
		operator := model.Resource{Name: "distinct site with a reserved domain", Kind: "site", Status: "ready", Config: model.Config{"domains": "*.opsview.invalid"}}
		if err := store.Create(&operator); !errors.Is(err, saasintegration.ErrDomainTaken) {
			t.Fatal("panel site registration was able to claim the reserved target", err)
		}
		writePolicy(false)
		send("POST", path+"/continue", nil, 403)
		writePolicy(true)
		send("POST", path+"/continue", nil, 202)
		waitInterruption("switch")
		checkAliasRevision(managedWorkflowDomainCertificateRequest, "v1")
		send("POST", path+"/continue", nil, 202)
		poll(func() bool {
			decode(send("GET", path, nil, 200), &status)
			if status.State == "failed" || status.State == "interrupted" {
				events, _ := store.Events(queued.Task, 0)
				t.Fatalf("could not verify the original switch: %+v %+v", status, events)
			}
			return status.State == "active"
		})
		if status.Task != queued.Task || status.ResultVersion != change.Version+1 || status.Phase != "complete" {
			t.Fatalf("incorrect live domain receipt: %+v", status)
		}
		checkAliasRevision(status.Request, "v1")
		var prior saasintegration.ActivationRecord
		decode(send("GET", base+"activations/"+rolled.Request, nil, 200), &prior)
		if prior.State != "superseded" {
			t.Fatal("original domain activation still reported live", prior)
		}
		old, err := visitor.Get("https://" + domain + "/")
		if old != nil {
			old.Body.Close()
		}
		if err == nil && old.StatusCode == 200 {
			t.Fatal("retired authority still serves the original release")
		}
		newVisitor, closeNew, err := saasPinnedTLSProbe(change.Domain, addresses[0], 443, status.Certificate, roots)
		if err != nil {
			t.Fatal(err)
		}
		defer closeNew()
		for _, probe := range []struct{ path, agent, content string }{
			{"/", "desktop", "v1 pc"}, {"/", "iPhone Mobile", "v1 mobile"},
			{"/assets/site.css", "desktop", cssForHost(change.Domain)}, {counter + "lists", "desktop", "25"},
		} {
			req, err := http.NewRequestWithContext(ctx, "GET", "https://"+change.Domain+probe.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("User-Agent", probe.agent)
			resp, err := newVisitor.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || resp.StatusCode != 200 || string(body) != probe.content || resp.Header.Get("X-OpsView-Revision") != status.Request {
				t.Fatalf("changed ingress did not retain published content for %s: %d %q %v", probe.path, resp.StatusCode, body, err)
			}
		}
		origin := "https://" + change.Domain
		challenge, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/__site/forms/0/17/challenge", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		challenge.Header.Set("Origin", origin)
		challenge.Header.Set("Content-Type", "application/json")
		response, err := newVisitor.Do(challenge)
		if err != nil {
			t.Fatal(err)
		}
		var captcha struct {
			Code string
			Data saasruntime.FormChallenge
		}
		err = json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&captcha)
		response.Body.Close()
		if err != nil || response.StatusCode != 200 || captcha.Code != "OK" || !strings.HasPrefix(captcha.Data.Captcha, "data:image/png;base64,") {
			t.Fatalf("captcha could not run under the new authority: %d %q %v", response.StatusCode, captcha.Code, err)
		}
		// A rollback cannot accidentally reintroduce a previous domain's URLs.
		send("PUT", base+"activations/"+security.ID(), saasintegration.ActivationSpec{ResourceVersion: status.ResultVersion, Expected: status.Request, Rollback: rolled.Request}, 409)
		updated := upload(security.ID(), security.ID(), "v3", status.ResultVersion, change.Domain)
		updated.Expected = status.Request
		v3 := activate(security.ID(), updated)
		rollback := activate(security.ID(), saasintegration.ActivationSpec{ResourceVersion: v3.ResourceVersion, Expected: v3.Request, Rollback: status.Request})
		if rollback.Manifest != status.NewManifest {
			t.Fatal("normal rollback no longer works on the new authority", rollback)
		}
		decode(send("GET", path, nil, 200), &status)
		if status.State != "superseded" || status.Phase != "complete" {
			t.Fatal("historical change lost its original result", status)
		}
		var operations struct {
			Operations []saasintegration.SiteOperation
		}
		decode(send("GET", base+"diagnostics/operations", nil, 200), &operations)
		if !slices.ContainsFunc(operations.Operations, func(o saasintegration.SiteOperation) bool {
			return o.Request == status.Request && o.Task == status.Task && o.Action == "domain_change" && o.State == "succeeded"
		}) {
			t.Fatal("missing domain change in scoped diagnostics", operations)
		}
		renewPath := base + "certificate-renewals/" + security.ID()
		renewSpec := saasintegration.CertificateSpec{Version: rollback.ResourceVersion, Installed: rollback.Request, PreviousSHA: status.Certificate}
		send("PUT", renewPath, renewSpec, 202)
		var renewed saasintegration.CertificateReceipt
		poll(func() bool {
			decode(send("GET", renewPath, nil, 200), &renewed)
			if renewed.State == "failed" || renewed.State == "interrupted" {
				events, _ := store.Events(renewed.Task, 0)
				t.Fatalf("renewal on the switched authority did not settle: %+v %+v", renewed, events)
			}
			return renewed.State == "ready"
		})
		if renewed.Installed != rollback.Request || renewed.LeafSHA == status.Certificate || renewed.Version != rollback.ResourceVersion {
			t.Fatal("renewal did not preserve the current installed release", renewed)
		}
		if apiDomainAlias {
			checkAliasRevision(rollback.Request, "v1")
			var oldLeaf string
			var aliasVersion int
			if err := store.DB.QueryRowContext(ctx, "SELECT certificate_sha256,version FROM saas_site_alias_bindings WHERE domain=?", aliasHost).
				Scan(&oldLeaf, &aliasVersion); err != nil || oldLeaf != aliasPin || aliasVersion != 1 {
				t.Fatal("canonical change rewrote alias registration", err)
			}
			t.Log("canonical domain API: alias worked during cutover interruption, after continuation, rollback and primary renewal; certificate and binding version retained")
			var policy saasintegration.SitePolicy
			decode(send("GET", base+"policy", nil, 200), &policy)
			stopRoute := base + "policy-requests/" + security.ID()
			stopSpec := saasintegration.SitePolicySpec{ResourceVersion: policy.ResourceVersion, PolicyVersion: policy.PolicyVersion,
				Installed: policy.Installed, Mode: "disabled"}
			send("PUT", stopRoute, stopSpec, 202)
			poll(func() bool {
				var result saasintegration.SitePolicyReceipt
				decode(send("GET", stopRoute, nil, 200), &result)
				if result.State == "failed" || result.State == "interrupted" {
					t.Fatal("could not stop both entrances", result)
				}
				return result.State == "applied"
			})
			stopped, err := store.ResourceContext(ctx, res)
			if err != nil {
				t.Fatal(err)
			}
			backupID := managedWorkflowSiteRecycle
			backup := model.Operation{Name: saasSiteBackupSeal, Resource: stopped, Params: model.Config{
				"saasNode": node, "saasPrincipal": principal, "saasSite": site, "saasNodeAddresses": addresses,
				"saasRequest": backupID, "saasManifest": rollback.Manifest,
			}}
			first, err := executor.Execute(ctx, backup, func(line string) { t.Log(line) })
			if err != nil || first.String("state") != "sealed" || !saasDigest.MatchString(first.String("sha256")) {
				t.Fatal("could not seal the stopped site with its alias", first, err)
			}
			replayed, err := executor.Execute(ctx, backup, func(string) {})
			if err != nil || replayed.String("sha256") != first.String("sha256") {
				t.Fatal("site alias backup changed on replay", replayed, err)
			}
			var saved saasSiteBackupReceipt
			receiptPath := filepath.Join(e.Root, "saas-site-backups", res, backupID)
			savedRoot, err := os.OpenRoot(receiptPath)
			if err != nil {
				t.Fatal(err)
			}
			if err := saasLoad(savedRoot, "receipt.json", &saved); err != nil || !saved.Binding.valid() ||
				saved.Binding.SecondaryConf == "" || saved.Binding.SecondaryGrant == "" || saved.Binding.SecondaryRegistry == "" {
				savedRoot.Close()
				t.Fatal("alias backup did not pin private ingress, grant and registry bytes", err)
			}
			savedRoot.Close()
			seal := readFixture(nginxConfig)
			canonical, secondary, err := saasSplitIngress(seal)
			if err != nil {
				t.Fatal(err)
			}
			drift, err := saasCombineIngress(canonical, bytes.Replace(secondary, []byte("server_name "+aliasHost+";"), []byte("server_name drift.opsview.invalid;"), 1))
			if err != nil || bytes.Equal(drift, seal) {
				t.Fatal("fixture could not reproduce secondary config drift", err)
			}
			if err := os.WriteFile(nginxConfig, drift, 0644); err != nil {
				t.Fatal(err)
			}
			backup.Params["saasRequest"] = security.ID()
			if _, err := executor.Execute(ctx, backup, func(string) {}); err == nil {
				t.Fatal("backup trusted drifted alias ingress")
			}
			if err := os.WriteFile(nginxConfig, seal, 0644); err != nil {
				t.Fatal(err)
			}
			t.Log("local encrypted backup: verified both ingress segments and protected alias grant/registry; replay retained original archive; drift rejected")
			backup.Params["saasRequest"] = backupID
			decode(send("GET", base+"policy", nil, 200), &policy)
			baseline := saasintegration.SiteRecycleBaseline{Stopped: saasintegration.SitePolicySpec{
				ResourceVersion: policy.ResourceVersion, PolicyVersion: policy.PolicyVersion, Installed: policy.Installed, Mode: "disabled",
			}, Manifest: rollback.Manifest}
			aliasVisitor, closeAlias, err := saasPinnedTLSProbe(aliasHost, addresses[0], 443, aliasPin, roots)
			if err != nil {
				t.Fatal(err)
			}
			defer closeAlias()
			canonicalVisitor, closeCanonical, err := saasPinnedTLSProbe(change.Domain, addresses[0], 443, renewed.LeafSHA, roots)
			if err != nil {
				t.Fatal(err)
			}
			defer closeCanonical()
			httpVisitor := &http.Client{Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			}, Transport: &http.Transport{DisableKeepAlives: true}}
			requestEntry := func(client *http.Client, url, host string, want int, mobile bool) string {
				t.Helper()
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Host = host
				if mobile {
					req.Header.Set("User-Agent", "iPhone Mobile")
				}
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				got, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
				if err != nil || resp.StatusCode != want ||
					want == http.StatusGone && resp.Header.Get("Cache-Control") != "no-store" {
					t.Fatalf("unexpected lifecycle ingress for %s: %d (want %d), %v", host, resp.StatusCode, want, err)
				}
				return string(got)
			}
			visitBoth := func(path string, want int, mobile bool) string {
				t.Helper()
				requestEntry(aliasVisitor, "https://"+aliasHost+path, aliasHost, want, mobile)
				if want == http.StatusGone {
					requestEntry(httpVisitor, "http://"+address+path, aliasHost, want, mobile)
					if err := store.Create(&model.Resource{Name: "conflicting alias", Kind: "site", Config: model.Config{"domains": aliasHost}}); !errors.Is(err, saasintegration.ErrDomainTaken) {
						t.Fatal("recycled site allowed another site to claim its alias", err)
					}
				}
				return requestEntry(canonicalVisitor, "https://"+change.Domain+path, change.Domain, want, mobile)
			}
			var sealMySQL *mysqlSourceRetirementFixture
			if sourceDomainSeal {
				sealMySQL = mysqlHandoff
			}
			checkSaaSSiteLifecycleFixture(t, ctx, e, inst, store, backup, first, address, visitBoth, base, principal, baseline, send, writePolicy, sealMySQL)
			if sealMySQL != nil || sourceHandoffFixtureMode() {
				return
			}
			reopen := base + "policy-requests/" + security.ID()
			openSpec := baseline.Stopped
			openSpec.Mode = "enabled"
			send("PUT", reopen, openSpec, 202)
			poll(func() bool {
				var result saasintegration.SitePolicyReceipt
				decode(send("GET", reopen, nil, 200), &result)
				if result.State == "failed" || result.State == "interrupted" {
					t.Fatal("could not reopen both restored entrances", result)
				}
				return result.State == "applied"
			})
			checkAliasRevision(rollback.Request, "v1")
			requestEntry(aliasVisitor, "https://"+aliasHost+"/assets/site.css", aliasHost, 200, false)
			requestEntry(httpVisitor, "http://"+address+"/", aliasHost, http.StatusPermanentRedirect, false)
			t.Log("alias lifecycle: both protocols returned 410, domain remained reserved, restore stayed disabled and reopening recovered the same release and resource")
			var list saasintegration.SiteAliasList
			decode(send("GET", base+"domain-aliases", nil, 200), &list)
			if list.State != "verified" || list.Active != rollback.Request || len(list.Aliases) != 1 {
				t.Fatal("recovered alias was not visible as verified", list)
			}
			removePath := base + "alias-requests/" + security.ID()
			remove := saasintegration.SiteAliasChange{Version: list.Version, Active: list.Active, Manifest: list.Manifest,
				Previous: aliasHost, BindingVersion: list.Aliases[0].Version}
			send("POST", removePath+"/preflight", remove, 200)
			send("PUT", removePath, remove, 202)
			poll(func() bool {
				var result saasintegration.SiteAliasReservation
				decode(send("GET", removePath, nil, 200), &result)
				if result.State == "failed" || result.State == "interrupted" {
					t.Fatal("alias removal did not settle", result)
				}
				return result.State == "active"
			})
			decode(send("GET", base+"domain-aliases", nil, 200), &list)
			if list.State != "verified" || len(list.Aliases) != 0 {
				t.Fatal("removed alias is still in the verified list", list)
			}
			t.Log("alias machine API verified removal without changing the live publication")
		}
		if mysql.ID != "" {
			var dbAfter saasintegration.DedicatedDatabase
			decode(send("GET", base+"database/health", nil, 200), &dbAfter)
			if dbAfter.Connection != "verified" || dbAfter.Name != dbBefore.Name || dbAfter.Version != dbBefore.Version || dbAfter.Instance != dbBefore.Instance {
				t.Fatalf("domain switch lost the dedicated database binding: %+v", dbAfter)
			}
			if n, err := e.scalar(ctx, mysql, dbAfter.Name, "SELECT COUNT(*) FROM scoped_authority WHERE id=3051;"); err != nil || n != 1 {
				t.Fatal("domain switch changed the dedicated database")
			}
		}
		return
	}

	if acme != "" {
		ref, err := store.ResourceContext(ctx, res)
		if err != nil {
			t.Fatal(err)
		}
		testSecondaryCertificateStaging(t, ctx, e, app.Executor, executor, ref,
			saasintegration.ActivationKey{Node: node, Principal: principal, Site: site, Request: managedWorkflowSecondaryCertificateRequest},
			change, addresses, roots, nginxConfig, func() {
				if visit("/", 200, true) != "v1 mobile" {
					t.Fatal("primary runtime changed while staging secondary certificate")
				}
			})
		var publishWithAlias func(string) model.Resource
		if os.Getenv("OPSVIEW_SAAS_TEST_DOMAIN_SWITCH") == "alias" {
			publishWithAlias = func(cert string) model.Resource {
				const host = "secondary-workflow.opsview.invalid"
				verify := func(release saasintegration.ActivationRecord, want string) {
					t.Helper()
					client, closeProbe, err := saasPinnedTLSProbe(host, addresses[0], 443, cert, roots)
					if err != nil {
						t.Fatal(err)
					}
					defer closeProbe()
					for agent, suffix := range map[string]string{"desktop": "pc", "iPhone Mobile": "mobile"} {
						req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/", nil)
						if err != nil {
							t.Fatal(err)
						}
						req.Header.Set("User-Agent", agent)
						resp, err := client.Do(req)
						if err != nil {
							t.Fatal(err)
						}
						content, err := io.ReadAll(resp.Body)
						resp.Body.Close()
						if err != nil || resp.StatusCode != 200 || string(content) != want+" "+suffix ||
							resp.Header.Get("X-OpsView-Revision") != release.Request {
							t.Fatalf("secondary entry returned a stale revision: %d %q %v", resp.StatusCode, content, err)
						}
					}
					if visit("/", 200, false) != want+" pc" {
						t.Fatal("canonical and secondary entries diverged")
					}
				}
				verify(rolled, "v1")
				oldConfig := readFixture(nginxConfig)
				if err := os.WriteFile(nginxConfig, append(bytes.Clone(oldConfig), []byte("# alias config drift\n")...), 0644); err != nil {
					t.Fatal(err)
				}
				var drift saasintegration.ActivationRecord
				decode(send("GET", base+"activations/"+rolled.Request, nil, 200), &drift)
				if drift.State != "reconcile" {
					t.Fatal("secondary ingress drift was reported healthy", drift)
				}
				if err := os.WriteFile(nginxConfig, oldConfig, 0644); err != nil {
					t.Fatal(err)
				}
				newRelease := upload(security.ID(), security.ID(), "alias release", rolled.ResourceVersion)
				newRelease.Expected = rolled.Request
				published := activate(security.ID(), newRelease)
				verify(published, "alias release")
				prior := activate(security.ID(), saasintegration.ActivationSpec{ResourceVersion: published.ResourceVersion,
					Expected: published.Request, Rollback: rolled.Request})
				if prior.Manifest != rolled.Manifest {
					t.Fatal("alias rollback changed the sealed content", prior)
				}
				verify(prior, "v1")
				var access saasintegration.SitePolicy
				decode(send("GET", base+"policy", nil, 200), &access)
				for _, mode := range []string{"disabled", "maintenance", "enabled"} {
					path := base + "policy-requests/" + security.ID()
					spec := saasintegration.SitePolicySpec{ResourceVersion: prior.ResourceVersion, Installed: prior.Request,
						PolicyVersion: access.PolicyVersion, Mode: mode}
					var requested saasintegration.SitePolicyReceipt
					decode(send("PUT", path, spec, 202), &requested)
					poll(func() bool {
						var current saasintegration.SitePolicyReceipt
						decode(send("GET", path, nil, 200), &current)
						if current.State == "failed" || current.State == "interrupted" {
							events, _ := store.Events(requested.Task, 0)
							t.Fatalf("shared access policy did not settle: %+v %+v", current, events)
						}
						return current.State == "applied"
					})
					decode(send("GET", base+"policy", nil, 200), &access)
					if access.Effective != mode {
						t.Fatal("wrong effective policy", access)
					}
					var live saasintegration.ManagedSiteHealth
					decode(send("GET", base+"health", nil, 200), &live)
					if live.InstalledRevision != prior.Request || mode != "enabled" && live.Ingress != mode || mode == "enabled" && live.Ingress != "observed" {
						t.Fatal("health did not confirm both entrances after access change", live)
					}
				}
				verify(prior, "v1")
				var beforeRenew saasintegration.ManagedSiteHealth
				decode(send("GET", base+"health", nil, 200), &beforeRenew)
				if beforeRenew.Certificate == nil {
					t.Fatal("primary leaf missing before renewal", beforeRenew)
				}
				renewPath := base + "certificate-renewals/" + security.ID()
				send("PUT", renewPath, saasintegration.CertificateSpec{Version: prior.ResourceVersion, Installed: prior.Request,
					PreviousSHA: beforeRenew.Certificate.SHA256}, 202)
				var renewed saasintegration.CertificateReceipt
				poll(func() bool {
					decode(send("GET", renewPath, nil, 200), &renewed)
					if renewed.State == "failed" || renewed.State == "interrupted" {
						events, _ := store.Events(renewed.Task, 0)
						t.Fatalf("primary renewal with a secondary entrance did not settle: %+v %+v", renewed, events)
					}
					return renewed.State == "ready"
				})
				var afterRenew saasintegration.ManagedSiteHealth
				decode(send("GET", base+"health", nil, 200), &afterRenew)
				var aliasCert string
				if err := store.DB.QueryRowContext(ctx, "SELECT certificate_sha256 FROM saas_site_alias_bindings WHERE domain=?", host).Scan(&aliasCert); err != nil ||
					afterRenew.Ingress != "observed" || afterRenew.Certificate == nil || afterRenew.Certificate.SHA256 == beforeRenew.Certificate.SHA256 ||
					afterRenew.Certificate.SHA256 != renewed.LeafSHA || aliasCert != cert {
					t.Fatal("primary renewal did not preserve the independently pinned secondary entrance", afterRenew, err)
				}
				resource, err := store.ResourceContext(ctx, res)
				if err != nil {
					t.Fatal(err)
				}
				t.Log("secondary publication: canonical and alias switched to new PC/mobile bytes, detected drift, rolled back, followed the same access policy and retained the independent alias certificate during primary renewal")
				return resource
			}
		}
		testSecondaryAliasQueue(t, ctx, app, ref, change, addresses,
			saasintegration.ActivationKey{Node: node, Principal: principal, Site: site, Request: managedWorkflowSecondaryQueueRequest},
			saasintegration.ProvisionGrant{Fingerprint: saasHash(clientCert.Certificate[0]), Expires: time.Now().Add(time.Hour).Unix()}, allow, publishWithAlias)
		if publishWithAlias != nil {
			return
		}
		oldCertPath := filepath.Join(e.Root, "sites", res, "cert", "fullchain.pem")
		oldCertificate := readFixture(oldCertPath)
		stage := model.Operation{Name: saasDomainCertificateStage, Resource: ref, Params: model.Config{
			"saasNode": node, "saasPrincipal": principal, "saasSite": site, "saasRequest": managedWorkflowDomainCertificateRequest,
			"saasExpected": change.Active, "saasManifest": change.Manifest, "newDomain": change.Domain,
			"saasNodeAddresses": addresses, "acmeContact": "test@opsview.invalid",
		}}
		report := func(line string) { t.Log(line) }
		if _, err := app.Executor.Execute(ctx, stage, report); err == nil || err.Error() != "executor reply interrupted" {
			t.Fatal("staged certificate crash boundary not reached", err)
		}
		temporary := filepath.Join(filepath.Dir(nginxConfig), "saas-domain-challenge-"+res+".conf")
		if _, err := os.Stat(temporary); err != nil {
			t.Fatal("interrupted request did not leave its own recoverable challenge", err)
		}
		// The staged certificate is private, and the temporary virtual host
		// only serves ACME. The old HTTPS virtual host is still serving content.
		target, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+change.Domain+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		check := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 3 * time.Second}
		resp, err := check.Do(target)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound || resp.Header.Get("X-OpsView-Revision") != "" ||
			visit("/", 200, true) != "v1 mobile" || !bytes.Equal(readFixture(nginxConfig), currentConf) || !bytes.Equal(oldCertificate, readFixture(oldCertPath)) {
			t.Fatal("certificate staging exposed the candidate or modified the live entry")
		}
		fresh := stage
		fresh.Params = maps.Clone(stage.Params)
		fresh.Params["saasRequest"] = security.ID()
		if _, err := executor.Execute(ctx, fresh, report); err == nil {
			t.Fatal("a different request took over the original HTTP-01 listener")
		}
		result, err := executor.Execute(ctx, stage, report)
		if err != nil || result.String("state") != "certificate_staged" || result.String("active_revision") != rolled.Request || result.String("new_domain") != change.Domain ||
			!saasDigest.MatchString(result.String("certificate_sha256")) {
			t.Fatalf("original domain request did not recover its staged certificate: %+v (%v)", result, err)
		}
		if _, err := os.Stat(temporary); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("domain staging left a temporary ingress file", err)
		}
		again, err := executor.Execute(ctx, stage, report)
		if err != nil || !maps.Equal(again, result) || !bytes.Equal(readFixture(nginxConfig), currentConf) || !bytes.Equal(oldCertificate, readFixture(oldCertPath)) ||
			visit("/", 200, false) != "v1 pc" {
			t.Fatalf("retry did not preserve the original staging proof and publication: %+v (%v)", again, err)
		}

		draft := upload(security.ID(), security.ID(), "draft content", ref.Revision, change.Domain)
		candidate := stage
		candidate.Name = "site.saas-domain-candidate"
		candidate.Params = maps.Clone(stage.Params)
		candidate.Params["stagedCertificate"] = result.String("certificate_sha256")
		candidate.Params["saasCandidate"], candidate.Params["newManifest"] = draft.Candidate, draft.Manifest
		if proof, err := executor.Execute(ctx, candidate, report); err != nil || proof.String("state") != "blocked" || proof.String("blocker") != "DOMAIN_CONTENT_CHANGED" {
			t.Fatal("a valid package with unpublished content was accepted as a domain candidate")
		}
		published := upload(security.ID(), security.ID(), "v1", ref.Revision, change.Domain)
		candidate.Params["saasCandidate"], candidate.Params["newManifest"] = published.Candidate, published.Manifest
		proof, err := executor.Execute(ctx, candidate, report)
		if err != nil || proof.String("state") != "domain_candidate_verified" || proof.String("manifest_sha256") != published.Manifest ||
			proof.String("certificate_sha256") != result.String("certificate_sha256") || proof.String("active_revision") != rolled.Request {
			t.Fatalf("private HTTPS candidate did not verify the derived content: %+v (%v)", proof, err)
		}
		if !bytes.Equal(readFixture(nginxConfig), currentConf) || !bytes.Equal(oldCertificate, readFixture(oldCertPath)) ||
			visit("/", 200, false) != "v1 pc" || visit("/", 200, true) != "v1 mobile" {
			t.Fatal("private HTTPS check modified the currently active site")
		}
		mode := os.Getenv("OPSVIEW_SAAS_TEST_DOMAIN_SWITCH")
		if mode == "1" || mode == "rollback" {
			const counter = "/index.php?m=api&c=Ajax&a=arcclick&_ajax=1&aid=1&type="
			if got := visit(counter+"view", 200, false); got != "25" {
				t.Fatal("the old runtime did not persist the original counter increment", got)
			}
			candidate.Name = saasDomainSwitch
			if mode == "rollback" {
				attempt, cancel := context.WithCancel(ctx)
				defer cancel()
				result, err := e.Execute(attempt, candidate, func(line string) {
					if line == saasManagedProbeComplete {
						cancel()
					}
				})
				if err != nil || result.String("state") != "rolled_back" || !bytes.Equal(readFixture(nginxConfig), currentConf) ||
					!bytes.Equal(oldCertificate, readFixture(oldCertPath)) || visit("/", 200, true) != "v1 mobile" || visit(counter+"lists", 200, false) != "25" {
					t.Fatalf("attempt cancelled at the verified boundary did not restore the same previous site: %+v (%v)", result, err)
				}
				result, err = executor.Execute(ctx, candidate, report)
				if err != nil || result.String("state") != "rolled_back" || !bytes.Equal(readFixture(nginxConfig), currentConf) {
					t.Fatalf("retry reactivated a rolled back request: %+v (%v)", result, err)
				}
				return
			}
			if _, err := app.Executor.Execute(ctx, candidate, report); err == nil || err.Error() != "executor reply interrupted" {
				t.Fatal("domain switch crash boundary not reached", err)
			}
			newVisitor, closeNew, err := saasPinnedTLSProbe(change.Domain, addresses[0], 443, result.String("certificate_sha256"), roots)
			if err != nil {
				t.Fatal(err)
			}
			defer closeNew()
			old, err := visitor.Get("https://" + domain + "/")
			if old != nil {
				old.Body.Close()
			}
			if err == nil && old.StatusCode == 200 {
				t.Fatal("old domain still serves the prior version after the switch")
			}
			blocked := candidate
			blocked.Params = maps.Clone(candidate.Params)
			blocked.Params["newManifest"] = draft.Manifest
			if _, err := executor.Execute(ctx, blocked, report); err == nil {
				t.Fatal("an interrupted switch accepted a different manifest")
			}
			switched, err := executor.Execute(ctx, candidate, report)
			if err != nil || switched.String("state") != "active" || switched.String("active_revision") != managedWorkflowDomainCertificateRequest ||
				switched.String("manifest_sha256") != published.Manifest || switched.Int("policy_version") != enable.ResultVersion+1 ||
				!bytes.Equal(oldCertificate, readFixture(oldCertPath)) {
				t.Fatalf("domain switch did not reconcile the original request: %+v (%v)", switched, err)
			}
			for _, probe := range []struct{ path, agent, content string }{
				{"/", "desktop", "v1 pc"}, {"/", "iPhone Mobile", "v1 mobile"},
				{"/assets/site.css", "desktop", cssForHost(change.Domain)}, {counter + "lists", "desktop", "25"},
			} {
				req, err := http.NewRequestWithContext(ctx, "GET", "https://"+change.Domain+probe.path, nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("User-Agent", probe.agent)
				resp, err := newVisitor.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil || resp.StatusCode != 200 || string(body) != probe.content || resp.Header.Get("X-OpsView-Revision") != managedWorkflowDomainCertificateRequest {
					t.Fatalf("changed ingress did not retain published content for %s: %d %q %v", probe.path, resp.StatusCode, body, err)
				}
			}
			current, err := e.load(ref.ID)
			if err != nil || current.Config.String("domains") != change.Domain || current.Config.String("saasDomainCertificateRequest") != managedWorkflowDomainCertificateRequest {
				t.Fatal("executor did not save the confirmed new domain", err)
			}
			current.Revision = ref.Revision + 1
			activeKey := saasintegration.ActivationKey{Node: node, Principal: principal, Site: site, Request: managedWorkflowDomainCertificateRequest}
			baseline, err := store.SaaSSiteAliasRegistry(ctx, activeKey, res)
			if err != nil {
				t.Fatal(err)
			}
			observed, err := e.saasObserveManagedRelease(ctx, current, activeKey, published.Manifest, addresses, baseline)
			if err != nil || observed.String("state") != "active" {
				t.Fatalf("normal release observation failed after domain switch: %+v (%v)", observed, err)
			}
			return
		}
	}

	decode(send("GET", base+"activations/"+rolled.Request+"/diff/"+firstReq, nil, 200), &diff)
	if diff.Pages != (saasintegration.VersionChanges{Unchanged: 2}) || diff.RuntimeChange {
		t.Fatalf("rollback changed the archived version: %+v", diff)
	}
	var stale saasintegration.ActivationRecord
	decode(send("GET", firstPath, nil, 200), &stale)
	if stale.State != "superseded" {
		t.Fatal("historical receipt was reported as current")
	}
	var versions saasintegration.ManagedVersions
	send("GET", "sites/"+principal+"/versions", nil, 404)
	send("GET", base+"versions", nil, 400, node, "0")
	decode(send("GET", base+"versions", nil, 200), &versions)
	wantVersions := []saasintegration.ManagedVersion{
		{Revision: rolled.Request, Manifest: rolled.Manifest, ResourceVersion: rolled.ResourceVersion},
		{Revision: second.Request, Manifest: second.Manifest, ResourceVersion: second.ResourceVersion},
		{Revision: first.Request, Manifest: first.Manifest, ResourceVersion: first.ResourceVersion},
	}
	if versions.Site != site || versions.Node != node || !slices.Equal(versions.Versions, wantVersions) || versions.NextBefore != 0 {
		t.Fatalf("incorrect managed version history: %+v", versions)
	}
	decode(send("GET", base+"versions", nil, 200, node, strconv.Itoa(rolled.ResourceVersion)), &versions)
	if !slices.Equal(versions.Versions, wantVersions[1:]) {
		t.Fatalf("version cursor did not exclude newer records: %+v", versions)
	}
	if acme != "" {
		route := base + "certificate-renewals/" + managedWorkflowRenewalRequest
		send("GET", route, nil, 404)
		invalid := saasintegration.CertificateSpec{Version: rolled.ResourceVersion, Installed: rolled.Request}
		send("PUT", route, invalid, 400)
		spec := invalid
		spec.PreviousSHA = saasHash(leaf.Bytes)
		send("PUT", "sites/"+principal+"/certificate-renewals/"+managedWorkflowRenewalRequest, spec, 404)
		wrongRelease := spec
		wrongRelease.Installed = secondReq
		send("PUT", route, wrongRelease, 409)
		legacyRoute := base + "certificates/" + managedWorkflowCertificateRequest
		staleCertificate := spec
		staleCertificate.PreviousSHA = strings.Repeat("a", 64)
		staleRoute := base + "certificate-renewals/" + strings.Repeat("b", 32)
		var rejected saasintegration.CertificateReceipt
		decode(send("PUT", staleRoute, staleCertificate, 202), &rejected)
		poll(func() bool {
			decode(send("GET", staleRoute, nil, 200), &rejected)
			return rejected.State == "failed" && rejected.Blocker == "CERTIFICATE_BASELINE_CHANGED"
		})
		currentSite, err := store.ResourceContext(ctx, res)
		if err != nil {
			t.Fatal(err)
		}
		expires, err := time.Parse(time.RFC3339, currentSite.Config.String("certificateExpires"))
		if err != nil {
			t.Fatal(err)
		}
		if receipt, err := app.QueueSaaSScheduledRenewal(ctx, currentSite, time.Now()); err != nil || receipt.Task != "" {
			t.Fatalf("scheduler attempted to renew a new certificate: %+v %v", receipt, err)
		}
		scheduled, err := app.QueueSaaSScheduledRenewal(ctx, currentSite, expires.Add(-time.Hour))
		if err != nil || scheduled.Task == "" || scheduled.State != "queued" {
			t.Fatalf("the due certificate was not scheduled: %+v %v", scheduled, err)
		}
		var auto saasintegration.CertificateReceipt
		poll(func() bool {
			decode(send("GET", base+"certificate-renewals", nil, 200), &auto)
			if auto.State == "interrupted" || auto.State == "failed" || auto.State == "reconcile" {
				events, _ := store.Events(scheduled.Task, 0)
				t.Fatalf("scheduled renewal failed: %+v %+v", auto, events)
			}
			return auto.State == "ready"
		})
		if auto.Request != scheduled.Request || auto.Task != scheduled.Task || auto.LeafSHA == spec.PreviousSHA || auto.Version != rolled.ResourceVersion {
			t.Fatalf("unexpected scheduled renewal: %+v", auto)
		}
		libraryID := security.Hash("saas:" + res)[:32]
		if _, err := app.QueueLibrarySaaSRenewal(ctx, libraryID, res, currentSite.Revision, spec.PreviousSHA); err == nil {
			t.Fatal("library renewal accepted the superseded leaf")
		}
		select {
		case <-time.After(time.Second):
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		manual, err := app.QueueLibrarySaaSRenewal(ctx, libraryID, res, currentSite.Revision, auto.LeafSHA)
		if err != nil || manual.ID == "" {
			t.Fatalf("library renewal did not queue: %+v %v", manual, err)
		}
		var libraryRenewal saasintegration.CertificateReceipt
		poll(func() bool {
			decode(send("GET", base+"certificate-renewals", nil, 200), &libraryRenewal)
			if libraryRenewal.State == "interrupted" || libraryRenewal.State == "failed" || libraryRenewal.State == "reconcile" {
				events, _ := store.Events(manual.ID, 0)
				t.Fatalf("library renewal failed: %+v %+v", libraryRenewal, events)
			}
			return libraryRenewal.State == "ready"
		})
		if libraryRenewal.Task != manual.ID || libraryRenewal.LeafSHA == auto.LeafSHA || libraryRenewal.Version != rolled.ResourceVersion {
			t.Fatalf("unexpected library renewal: %+v", libraryRenewal)
		}
		spec.PreviousSHA = libraryRenewal.LeafSHA
		// Pebble timestamps are second-granular, so the immediate manual
		// issuance must start in a later second to extend the expiry.
		select {
		case <-time.After(time.Second):
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		beforeRenewal, err := os.ReadFile(nginxConfig)
		if err != nil {
			t.Fatal(err)
		}
		var accepted, result, again saasintegration.CertificateReceipt
		decode(send("PUT", route, spec, 202), &accepted)
		poll(func() bool {
			decode(send("GET", route, nil, 200), &result)
			if result.State == "failed" || result.Blocker == "CERTIFICATE_REQUEST_UNCONFIRMED" {
				task, _ := store.Task(accepted.Task)
				events, _ := store.Events(accepted.Task, 0)
				t.Fatalf("real live renewal failed: %+v %+v %+v", result, task, events)
			}
			return result.State == "interrupted"
		})
		certPath := filepath.Join(e.Root, "sites", res, "cert", "fullchain.pem")
		newBytes, err := os.ReadFile(certPath)
		newLeaf, _ := pem.Decode(newBytes)
		if err != nil || newLeaf == nil || saasHash(newLeaf.Bytes) == spec.PreviousSHA {
			events, _ := store.Events(accepted.Task, 0)
			t.Fatalf("worker did not reach the verified certificate switch boundary: %v %+v", err, events)
		}
		newPin := saasHash(newLeaf.Bytes)
		newVisitor, closeNewVisitor, err := saasPinnedTLSProbe(domain, addresses[0], 443, newPin, roots)
		if err != nil {
			t.Fatal(err)
		}
		defer closeNewVisitor()
		visitor = newVisitor
		if visit("/", 200, false) != "v1 pc" || visit("/", 200, true) != "v1 mobile" {
			t.Fatal("renewal switched a published page")
		}
		beforeResume, err := store.ResourceContext(ctx, res)
		if err != nil || beforeResume.Config.String("saasTLSFingerprint") != spec.PreviousSHA || beforeResume.Revision != rolled.ResourceVersion {
			t.Fatalf("interrupted renewal published the receipt early: %+v %v", beforeResume, err)
		}
		// The CA really goes away; the original new certificate must still
		// be verified and recorded, without issuing another order.
		stopACME()
		decode(send("PUT", route, spec, 202), &again)
		if result.Task != accepted.Task || again.Task != accepted.Task || !again.CanContinue {
			t.Fatalf("repeat did not return the original uncertain renewal: %+v %+v", result, again)
		}
		send("POST", route+"/cancel", nil, 409)
		send("GET", base+"certificates/"+managedWorkflowRenewalRequest, nil, 404)
		send("PUT", base+"certificate-renewals/"+strings.Repeat("a", 32), spec, 409)
		send("PUT", base+"activations/"+strings.Repeat("a", 32),
			saasintegration.ActivationSpec{ResourceVersion: rolled.ResourceVersion, Expected: rolled.Request, Rollback: secondReq}, 409)
		send("PUT", base+"policy-requests/"+strings.Repeat("c", 32), saasintegration.SitePolicySpec{
			ResourceVersion: rolled.ResourceVersion, Installed: rolled.Request, PolicyVersion: observedPolicy.PolicyVersion, Mode: "disabled",
		}, 409)
		writePolicy(false)
		send("POST", route+"/continue", nil, 403)
		writePolicy(true)
		decode(send("POST", route+"/continue", nil, 202), &again)
		if again.Task != accepted.Task || again.State != "queued" {
			t.Fatalf("renewal was not resumed with its original task: %+v", again)
		}
		poll(func() bool {
			decode(send("GET", route, nil, 200), &result)
			if result.State == "failed" || result.State == "interrupted" || result.State == "reconcile" {
				events, _ := store.Events(accepted.Task, 0)
				t.Fatalf("renewed certificate could not be reconciled with the CA offline: %+v %+v", result, events)
			}
			return result.State == "ready"
		})
		if result.Task != accepted.Task || result.LeafSHA != newPin || result.Version != rolled.ResourceVersion || result.Installed != rolled.Request {
			t.Fatalf("wrong renewal proof: %+v", result)
		}
		if actual, err := os.ReadFile(nginxConfig); err != nil || !bytes.Equal(actual, beforeRenewal) {
			t.Fatal("certificate renewal rewrote the publication")
		}
		decode(send("GET", base+"certificate-renewals/"+scheduled.Request, nil, 200), &auto)
		if auto.State != "superseded" {
			t.Fatalf("earlier scheduled certificate still reported as live: %+v", auto)
		}
		decode(send("GET", legacyRoute, nil, 200), &rejected)
		if rejected.State != "superseded" {
			t.Fatalf("first-install certificate record was changed by renewal: %+v", rejected)
		}

		if !slices.Contains(info.Capabilities, saasintegration.ImportCertificateScope) {
			t.Fatal("allowed certificate import is missing from node discovery")
		}
		importRoute := base + "certificate-imports/" + managedWorkflowImportRequest
		spec.PreviousSHA = newPin
		spec.ChainPEM = string(readFixture(importCert))
		spec.KeyPEM = string(readFixture(importKey))
		invalid = spec
		invalid.KeyPEM = ""
		send("PUT", importRoute, invalid, 400)
		send("PUT", base+"certificate-renewals/"+managedWorkflowImportRequest, spec, 400)
		send("PUT", "sites/"+principal+"/certificate-imports/"+managedWorkflowImportRequest, spec, 404)
		writePolicy(false)
		send("PUT", importRoute, spec, 403)
		writePolicy(true)
		for index, invalid := range []saasintegration.CertificateSpec{
			{Version: spec.Version, Installed: spec.Installed, PreviousSHA: spec.PreviousSHA, ChainPEM: spec.ChainPEM, KeyPEM: string(readFixture(wrongKey))},
			{Version: spec.Version, Installed: spec.Installed, PreviousSHA: spec.PreviousSHA, ChainPEM: string(readFixture(wrongCert)), KeyPEM: string(readFixture(wrongKey))},
			{Version: spec.Version, Installed: spec.Installed, PreviousSHA: spec.PreviousSHA, ChainPEM: spec.ChainPEM + spec.KeyPEM, KeyPEM: spec.KeyPEM},
		} {
			rejectPath := base + "certificate-imports/" + strings.Repeat(string(rune('1'+index)), 32)
			decode(send("PUT", rejectPath, invalid, 202), &rejected)
			poll(func() bool {
				decode(send("GET", rejectPath, nil, 200), &rejected)
				if rejected.State == "interrupted" {
					t.Fatalf("known invalid import was not rejected safely: %+v", rejected)
				}
				return rejected.State == "failed" && rejected.Blocker == "CERTIFICATE_IMPORT_INVALID"
			})
			var envelope string
			if err := store.DB.QueryRow("SELECT import_envelope FROM saas_certificates WHERE task_id=?", rejected.Task).Scan(&envelope); err != nil || envelope != "" {
				t.Fatal("rejected task retained certificate import input")
			}
			visit("/", 200, false)
		}

		response := send("PUT", importRoute, spec, 202)
		decode(response, &accepted)
		poll(func() bool {
			decode(send("GET", importRoute, nil, 200), &result)
			if result.State == "failed" {
				t.Fatalf("trusted certificate import failed: %+v", result)
			}
			return result.State == "interrupted"
		})
		var payload, envelope string
		err = store.DB.QueryRow("SELECT t.payload,c.import_envelope FROM tasks t JOIN saas_certificates c ON t.id=c.task_id WHERE t.id=?", accepted.Task).Scan(&payload, &envelope)
		unsealed, _ := store.Vault.Decrypt(payload)
		privateMarker := []byte("PRIVATE KEY")
		events, _ := store.Events(accepted.Task, 0)
		eventJSON, _ := json.Marshal(events)
		if err != nil || !strings.HasPrefix(envelope, "enc:") || strings.Contains(envelope, spec.KeyPEM) ||
			bytes.Contains(unsealed, privateMarker) || bytes.Contains(response, privateMarker) || bytes.Contains(eventJSON, privateMarker) {
			t.Fatal("import secrets escaped the isolated encrypted input")
		}
		conflict := spec
		conflict.KeyPEM += "\n"
		send("PUT", importRoute, conflict, 409)
		send("GET", base+"certificate-renewals/"+managedWorkflowImportRequest, nil, 404)
		send("GET", base+"certificate-imports/"+managedWorkflowRenewalRequest, nil, 404)
		send("POST", importRoute+"/cancel", nil, 409)
		seenBefore, err := store.ResourceContext(ctx, res)
		if err != nil || seenBefore.Config.String("certificateProvider") != "acme" || seenBefore.Config.String("saasTLSFingerprint") != newPin {
			t.Fatal("interrupted import advanced panel state")
		}
		importedLeaf, _ := pem.Decode([]byte(spec.ChainPEM))
		if importedLeaf == nil {
			t.Fatal("fixture import must contain a leaf certificate")
		}
		visitorWithImport, closeImported, err := saasPinnedTLSProbe(domain, addresses[0], 443, saasHash(importedLeaf.Bytes), roots)
		if err != nil {
			t.Fatal(err)
		}
		defer closeImported()
		visitor = visitorWithImport
		visit("/", 200, false)
		writePolicy(false)
		send("POST", importRoute+"/continue", nil, 403)
		writePolicy(true)
		decode(send("POST", importRoute+"/continue", nil, 202), &again)
		if again.Task != accepted.Task {
			t.Fatal("certificate import continuation changed the task")
		}
		poll(func() bool {
			decode(send("GET", importRoute, nil, 200), &result)
			if result.State == "failed" || result.State == "interrupted" || result.State == "reconcile" {
				events, _ := store.Events(accepted.Task, 0)
				t.Fatalf("certificate import reconciliation failed: %+v %+v", result, events)
			}
			return result.State == "ready"
		})
		if result.LeafSHA != saasHash(importedLeaf.Bytes) || result.Version != rolled.ResourceVersion || result.Installed != rolled.Request ||
			result.Task != accepted.Task || visit("/", 200, true) != "v1 mobile" {
			t.Fatalf("certificate import changed its publish baseline: %+v", result)
		}
		if err := store.DB.QueryRow("SELECT import_envelope FROM saas_certificates WHERE task_id=?", result.Task).Scan(&envelope); err != nil || envelope != "" {
			t.Fatal("completed task retained certificate import input")
		}
		currentSite, err = store.ResourceContext(ctx, res)
		if err != nil || currentSite.Config.String("certificateProvider") != "uploaded" {
			t.Fatal("installed cert did not update the provider")
		}
		if receipt, err := app.QueueSaaSScheduledRenewal(ctx, currentSite, time.Now().Add(55*time.Minute)); err != nil || receipt.Task != "" {
			t.Fatal("imported certificate was incorrectly sent to ACME")
		}
		if actual, err := os.ReadFile(nginxConfig); err != nil || !bytes.Equal(actual, beforeRenewal) {
			t.Fatal("certificate import rewrote the publication")
		}
		decode(send("GET", route, nil, 200), &auto)
		if auto.State != "superseded" {
			t.Fatalf("renewal was still marked current after import: %+v", auto)
		}

		decode(send("GET", base+"activations/"+rolled.Request, nil, 200), &stale)
		if stale.State != "active" || stale.Manifest != rolled.Manifest {
			t.Fatalf("previous release no longer confirmed after renewal: %+v", stale)
		}
		// Model a previously valid certificate which has already expired.
		// Only this isolated fixture writes the previously recorded identity
		// and its files. Recovery itself uses the public machine API.
		expiredBytes := readFixture(expiredCert)
		oldBlock, _ := pem.Decode(expiredBytes)
		if oldBlock == nil {
			t.Fatal("expired fixture is missing its certificate")
		}
		oldLeaf, err := x509.ParseCertificate(oldBlock.Bytes)
		if err != nil || oldLeaf.NotAfter.After(time.Now()) {
			t.Fatal("fixture certificate is not expired", err)
		}
		oldPin := saasHash(oldBlock.Bytes)
		certRoot, err := os.OpenRoot(filepath.Join(e.Root, "sites", res))
		if err != nil {
			t.Fatal(err)
		}
		defer certRoot.Close()
		if err := saasAtomic(certRoot, "cert/fullchain.pem", 0644, expiredBytes); err != nil {
			t.Fatal(err)
		}
		if err := saasAtomic(certRoot, "cert/key.pem", 0600, readFixture(expiredKey)); err != nil {
			t.Fatal(err)
		}
		versionDir, err := os.OpenRoot(filepath.Join(e.Root, "saas-managed", res))
		if err != nil {
			t.Fatal(err)
		}
		defer versionDir.Close()
		var active saasManagedActive
		if err := saasLoad(versionDir, "active.json", &active); err != nil {
			t.Fatal(err)
		}
		active.Certificate = oldPin
		if err := saasJSON(versionDir, "active.json", active); err != nil {
			t.Fatal(err)
		}
		currentSite.Config["saasTLSFingerprint"] = oldPin
		currentSite.Config["certificateExpires"] = oldLeaf.NotAfter.UTC().Format(time.RFC3339)
		currentSite.Config["certificateNotBefore"] = oldLeaf.NotBefore.UTC().Format(time.RFC3339)
		if err := e.save(currentSite); err != nil {
			t.Fatal(err)
		}
		siteCfg, err := json.Marshal(currentSite.Config)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = store.DB.Exec("UPDATE resources SET config=? WHERE id=? AND revision=?", store.Vault.Encrypt(siteCfg), res, currentSite.Revision); err != nil {
			t.Fatal(err)
		}
		// Caddy loads the service-group copy prepared during validation.
		if err := e.webConfig(ctx, inst, func(line string) { t.Log(line) }, false); err != nil {
			t.Fatal(err)
		}
		if err := e.webConfig(ctx, inst, func(line string) { t.Log(line) }, true); err != nil {
			t.Fatal(err)
		}
		poll(func() bool {
			var report saasintegration.ManagedSiteHealth
			decode(send("GET", base+"health", nil, 200), &report)
			if report.ExpiredCertificate == nil {
				return false
			}
			if report.ExpiredCertificate.SHA256 != oldPin || report.Certificate != nil || report.Ingress != "unavailable" || report.InstalledRevision != rolled.Request {
				t.Fatalf("expired ingress misreported as valid: %+v", report)
			}
			return true
		})
		decode(send("GET", base+"activations/"+rolled.Request, nil, 200), &stale)
		if stale.State == "active" {
			t.Fatal("expired certificate was accepted as live activation proof")
		}
		expiredRejected := spec
		expiredRejected.PreviousSHA = oldPin
		expiredRejected.ChainPEM = string(expiredBytes)
		expiredRejected.KeyPEM = string(readFixture(expiredKey))
		badRecovery := base + "certificate-imports/" + security.ID()
		send("PUT", badRecovery, expiredRejected, 202)
		poll(func() bool {
			decode(send("GET", badRecovery, nil, 200), &rejected)
			return rejected.State == "failed" && rejected.Blocker == "CERTIFICATE_IMPORT_INVALID"
		})
		recoverSpec := spec
		recoverSpec.PreviousSHA = oldPin
		recoverPath := base + "certificate-imports/" + security.ID()
		send("PUT", recoverPath, recoverSpec, 202)
		poll(func() bool {
			decode(send("GET", recoverPath, nil, 200), &result)
			if result.State == "failed" || result.State == "interrupted" || result.State == "reconcile" {
				events, _ := store.Events(result.Task, 0)
				t.Fatalf("past certificate could not be recovered without modifying the publication: %+v %+v", result, events)
			}
			return result.State == "ready"
		})
		if result.LeafSHA != saasHash(importedLeaf.Bytes) || result.Installed != rolled.Request || visit("/", 200, false) != "v1 pc" || visit("/", 200, true) != "v1 mobile" {
			t.Fatalf("expired certificate recovery changed published pages: %+v", result)
		}
		if raw, err := os.ReadFile(nginxConfig); err != nil || !bytes.Equal(raw, beforeRenewal) {
			t.Fatal("expired certificate recovery modified Nginx publication")
		}
		var recoveredHealth saasintegration.ManagedSiteHealth
		decode(send("GET", base+"health", nil, 200), &recoveredHealth)
		if recoveredHealth.Certificate == nil || recoveredHealth.ExpiredCertificate != nil || recoveredHealth.Ingress != "observed" {
			t.Fatalf("current certificate did not pass normal validation after recovery: %+v", recoveredHealth)
		}

	}

	diagnostics := base + "diagnostics/operations"
	const privateEvent = "non-public diagnostic fixture"
	store.Event(rolled.Task, privateEvent)
	raw := send("GET", diagnostics, nil, 200)
	var operations struct {
		Site string                          `json:"site_id"`
		Rows []saasintegration.SiteOperation `json:"operations"`
	}
	decode(raw, &operations)
	if operations.Site != site || bytes.Contains(raw, []byte(privateEvent)) ||
		!slices.ContainsFunc(operations.Rows, func(row saasintegration.SiteOperation) bool {
			return row.Request == rolled.Request && row.Task == rolled.Task && row.Action == "publication" && row.State == "succeeded"
		}) || !slices.ContainsFunc(operations.Rows, func(row saasintegration.SiteOperation) bool {
		return row.Request == provisionReq && row.Action == "provision"
	}) {
		t.Fatal("site diagnostics did not provide the expected bounded projection")
	}
	send("GET", "sites/"+security.ID()+"/diagnostics/operations", nil, 404)
	send("GET", diagnostics, nil, 412, security.ID())
	send("GET", diagnostics+"?log=/var/log/nginx", nil, 400)
	writePolicy(false)
	send("GET", diagnostics, nil, 403)
	send("GET", firstPath, nil, 403)
	send("GET", base+"versions", nil, 403)
	visit("/", 200, false)
	if mysql.ID != "" {
		writePolicy(true)
		var policy saasintegration.SitePolicy
		decode(send("GET", base+"policy", nil, 200), &policy)
		var database saasintegration.DedicatedDatabase
		decode(send("GET", base+"database/health", nil, 200), &database)
		if database.Connection != "verified" || policy.Mode != "enabled" {
			t.Fatal("recycle fixture lacks an active site and dedicated MySQL database")
		}
		recyclePath := base + "database/recycle-requests/" + managedWorkflowRecycleRequest
		siteSpec := saasintegration.SitePolicySpec{ResourceVersion: policy.ResourceVersion, PolicyVersion: policy.PolicyVersion, Installed: policy.Installed, Mode: "disabled"}
		previewSpec := saasintegration.DatabaseRecyclePreviewSpec{Version: database.Version, Stopped: siteSpec}
		send("POST", recyclePath+"/preflight", previewSpec, 409)
		stopPath := base + "policy-requests/" + security.ID()
		send("PUT", stopPath, siteSpec, 202)
		var stopped saasintegration.SitePolicyReceipt
		poll(func() bool {
			decode(send("GET", stopPath, nil, 200), &stopped)
			return stopped.State == "applied"
		})
		siteSpec.PolicyVersion = stopped.ResultVersion
		previewSpec.Stopped = siteSpec
		if got := visit("/", 403, true); got != "SITE_DISABLED\n" {
			t.Fatal("actual ingress not disabled")
		}
		if err := e.dbRun(ctx, mysql, database.Name, "CREATE TABLE item(id INT PRIMARY KEY, value VARBINARY(32)); INSERT INTO item VALUES(42,X'0023FF');"); err != nil {
			t.Fatal(err)
		}
		otherSite := security.ID()
		otherName, otherUser := saasintegration.ProvisionDatabaseNames(otherSite)
		otherDB := model.Resource{ID: security.ID(), Kind: "database", Name: otherName, Revision: 1, Config: model.Config{
			"instanceId": mysql.ID, "username": otherUser, "password": security.ID(), "source": "127.0.0.1",
		}}
		if _, err := executor.Execute(ctx, model.Operation{Name: "database.create", Resource: otherDB, Params: model.Config{"saasDedicatedSite": otherSite}}, func(string) {}); err != nil {
			t.Fatal(err)
		}
		if err := e.dbRun(ctx, mysql, otherName, "CREATE TABLE item(id INT PRIMARY KEY); INSERT INTO item VALUES(2);"); err != nil {
			t.Fatal(err)
		}
		send("POST", recyclePath+"/preflight", map[string]any{"resource_version": database.Version, "stopped_site": siteSpec, "path": "/var/lib"}, 400)
		writePolicy(false)
		send("POST", recyclePath+"/preflight", previewSpec, 403)
		writePolicy(true)
		var preview saasintegration.DatabaseRecyclePreview
		decode(send("POST", recyclePath+"/preflight", previewSpec, 200), &preview)
		spec := saasintegration.DatabaseRecycleSpec{Version: preview.Version, Stopped: preview.Stopped, Token: preview.Token}
		var queued, interrupted, after saasintegration.DatabaseTaskReceipt
		decode(send("PUT", recyclePath, spec, 202), &queued)
		poll(func() bool {
			decode(send("GET", recyclePath, nil, 200), &interrupted)
			if interrupted.State == "failed" {
				t.Fatalf("original recycle request never reached the drop: %+v", interrupted)
			}
			return interrupted.State == "interrupted"
		})
		if n, err := e.scalar(ctx, mysql, "", "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME="+sqlLiteral(database.Name)+";"); err != nil || n != 0 {
			events, _ := store.Events(interrupted.Task, 0)
			t.Fatalf("executor did not actually reach DROP before exiting: %d %v %+v", n, err, events)
		}
		decode(send("PUT", recyclePath, spec, 202), &after)
		if after.Task != queued.Task || !after.CanContinue || after.Backup != nil {
			t.Fatalf("failed to return the original unsettled task: %+v", after)
		}
		send("POST", recyclePath+"/cancel", nil, 409)
		siteSpec.Mode = "enabled"
		send("PUT", base+"policy-requests/"+security.ID(), siteSpec, 409)
		writePolicy(false)
		send("POST", recyclePath+"/continue", nil, 403)
		writePolicy(true)
		send("POST", recyclePath+"/continue", nil, 202)
		poll(func() bool {
			decode(send("GET", recyclePath, nil, 200), &after)
			if after.State == "failed" || after.State == "interrupted" {
				events, _ := store.Events(interrupted.Task, 0)
				t.Fatalf("recycle reconciliation failed: %+v %+v", after, events)
			}
			return after.State == "succeeded"
		})
		if after.Task != queued.Task || after.Version != database.Version+1 || !after.Backup.Valid() {
			t.Fatalf("original database recycle receipt did not commit: %+v", after)
		}
		send("GET", base+"database/health", nil, 409)
		if n, err := e.scalar(ctx, mysql, otherName, "SELECT COUNT(*) FROM item WHERE id=2;"); err != nil || n != 1 ||
			e.saasProbeMySQLAccount(ctx, mysql, otherName, otherUser, otherDB.Config.String("password")) != "verified" {
			t.Fatal("database of a different site did not survive recycle", err)
		}
		visit("/", 403, false)
		restorePath := base + "database/restore-requests/" + managedWorkflowRestoreRequest
		restoreSpec := saasintegration.DatabaseRestoreSpec{Version: after.Version, Stopped: previewSpec.Stopped,
			RecycleRequest: managedWorkflowRecycleRequest, ArchiveSHA256: after.Backup.SHA256}
		wrong := restoreSpec
		wrong.ArchiveSHA256 = strings.Repeat("0", 64)
		send("PUT", restorePath, wrong, 409)
		writePolicy(false)
		send("PUT", restorePath, restoreSpec, 403)
		writePolicy(true)
		var restoring, resumed saasintegration.DatabaseTaskReceipt
		decode(send("PUT", restorePath, restoreSpec, 202), &restoring)
		poll(func() bool {
			decode(send("GET", restorePath, nil, 200), &resumed)
			if resumed.State == "failed" {
				t.Fatalf("restore failed before interrupted move: %+v", resumed)
			}
			return resumed.State == "interrupted"
		})
		if n, err := e.scalar(ctx, mysql, database.Name, "SELECT COUNT(*) FROM item WHERE id=42 AND value=X'0023FF';"); err != nil || n != 1 {
			events, _ := store.Events(restoring.Task, 0)
			t.Fatalf("executor did not move the verified archive before exiting: %+v %v", events, err)
		}
		send("GET", base+"database/health", nil, 409)
		send("PUT", base+"policy-requests/"+security.ID(), siteSpec, 409)
		visit("/", 403, false)
		decode(send("PUT", restorePath, restoreSpec, 202), &resumed)
		if resumed.Task != restoring.Task || !resumed.CanContinue || resumed.Backup != nil {
			t.Fatalf("restore replay failed to return the original unsettled request: %+v", resumed)
		}
		send("POST", restorePath+"/cancel", nil, 409)
		writePolicy(false)
		send("POST", restorePath+"/continue", nil, 403)
		writePolicy(true)
		send("POST", restorePath+"/continue", nil, 202)
		poll(func() bool {
			decode(send("GET", restorePath, nil, 200), &resumed)
			if resumed.State == "failed" || resumed.State == "interrupted" {
				events, _ := store.Events(restoring.Task, 0)
				t.Fatalf("restore reconciliation failed: %+v %+v", resumed, events)
			}
			return resumed.State == "succeeded"
		})
		decode(send("GET", base+"database/health", nil, 200), &database)
		if resumed.Task != restoring.Task || resumed.Version != after.Version+1 || database.Version != resumed.Version || database.Connection != "verified" {
			t.Fatalf("restore receipt and actual connection disagree: %+v %+v", resumed, database)
		}
		var old saasintegration.DatabaseTaskReceipt
		decode(send("GET", recyclePath, nil, 200), &old)
		if old.Backup == nil || *old.Backup != *after.Backup {
			t.Fatal("restore replaced the original encrypted backup receipt")
		}
		// Rename on the same managed MySQL instance; the second recycle
		// below must follow the newly registered binding and leave the old
		// source and its independently encrypted backup intact.
		currentMySQL, err := store.Resource(mysql.ID)
		if err != nil {
			t.Fatal(err)
		}
		oldName, oldUser := saasintegration.ProvisionDatabaseNames(site)
		movePath := base + "database/migration-requests/" + managedWorkflowMigrationRequest
		movePreviewSpec := saasintegration.DatabaseMigrationPreviewSpec{DatabaseRecyclePreviewSpec: saasintegration.DatabaseRecyclePreviewSpec{
			Version: database.Version, Stopped: previewSpec.Stopped}, TargetInstance: mysql.ID, TargetVersion: currentMySQL.Revision, TargetLabel: "verified"}
		allowMove = false
		writePolicy(true)
		send("POST", movePath+"/preflight", movePreviewSpec, 403)
		allowMove = true
		writePolicy(true)
		unbound := movePreviewSpec
		unbound.TargetInstance = security.ID()
		send("POST", movePath+"/preflight", unbound, 404)
		wrongVersion := movePreviewSpec
		wrongVersion.TargetVersion++
		send("POST", movePath+"/preflight", wrongVersion, 409)
		var movePreview saasintegration.DatabaseMigrationPreview
		decode(send("POST", movePath+"/preflight", movePreviewSpec, 200), &movePreview)
		nameAfterMove, userAfterMove := saasintegration.MigrationDatabaseNames(site, movePreviewSpec.TargetLabel, managedWorkflowMigrationRequest)
		if movePreview.SourceName != oldName || movePreview.TargetName != nameAfterMove {
			t.Fatalf("wrong snapshot in migration preflight: %+v", movePreview)
		}
		moveSpec := saasintegration.DatabaseMigrationSpec{DatabaseMigrationPreviewSpec: movePreviewSpec, Token: movePreview.Token}
		forged := moveSpec
		forged.TargetLabel = "wrong"
		send("PUT", movePath, forged, 409)
		var moving, moved saasintegration.DatabaseMigrationReceipt
		decode(send("PUT", movePath, moveSpec, 202), &moving)
		poll(func() bool {
			decode(send("GET", movePath, nil, 200), &moved)
			if moved.State == "failed" || moved.State == "succeeded" {
				t.Fatalf("expected interruption at the database binding boundary: %+v", moved)
			}
			return moved.State == "interrupted"
		})
		if n, err := e.scalar(ctx, mysql, nameAfterMove, "SELECT COUNT(*) FROM item WHERE id=42 AND value=X'0023FF';"); err != nil || n != 1 {
			events, _ := store.Events(moving.Task, 0)
			t.Fatalf("executor had not copied the exact published data before exit: %v %+v", err, events)
		}
		send("GET", base+"database/health", nil, 409)
		send("POST", movePath+"/cancel", nil, 409)
		send("PUT", base+"policy-requests/"+security.ID(), siteSpec, 409)
		allowMove = false
		writePolicy(true)
		send("POST", movePath+"/continue", nil, 403)
		allowMove = true
		writePolicy(true)
		send("POST", movePath+"/continue", nil, 202)
		poll(func() bool {
			decode(send("GET", movePath, nil, 200), &moved)
			if moved.State == "failed" || moved.State == "interrupted" {
				events, _ := store.Events(moving.Task, 0)
				t.Fatalf("migration could not reconcile original task: %+v %+v", moved, events)
			}
			return moved.State == "succeeded"
		})
		decode(send("GET", base+"database/health", nil, 200), &database)
		if moved.Task != moving.Task || moved.Version != moving.BaseVersion+1 || !moved.Backup.Valid() ||
			database.Name != nameAfterMove || database.Connection != "verified" || database.Version != moved.Version {
			t.Fatalf("verified migration binding did not match worker receipt: %+v %+v", moved, database)
		}
		decode(send("PUT", movePath, moveSpec, 202), &moved)
		if moved.Task != moving.Task || moved.State != "succeeded" {
			t.Fatalf("replay did not return the original migration: %+v", moved)
		}
		adoption := model.Resource{Kind: "database", Name: oldName, Config: model.Config{"instanceId": mysql.ID, "username": oldUser}}
		if err := store.Create(&adoption); err == nil {
			t.Fatal("panel adopted the reserved migration source")
		}
		if locked, err := e.scalar(ctx, mysql, oldName, "SELECT COUNT(*) FROM mysql.user WHERE User="+sqlLiteral(oldUser)+" AND account_locked='Y';"); err != nil || locked != 1 {
			t.Fatal("original source was not retained and locked after migration", err)
		}
		moveBackup := *moved.Backup
		cleanupPath := base + "database/migration-cleanup-requests/" + managedWorkflowMigrationCleanupRequest
		cleanupPreviewSpec := saasintegration.DatabaseMigrationCleanupPreviewSpec{
			DatabaseRecyclePreviewSpec: saasintegration.DatabaseRecyclePreviewSpec{Version: database.Version, Stopped: previewSpec.Stopped},
			MoveRequest:                managedWorkflowMigrationRequest, ArchiveSHA256: moveBackup.SHA256,
		}
		allowCleanup = false
		writePolicy(true)
		send("POST", cleanupPath+"/preflight", cleanupPreviewSpec, 403)
		allowCleanup = true
		allowMove = false
		writePolicy(true)
		badCleanup := cleanupPreviewSpec
		badCleanup.ArchiveSHA256 = strings.Repeat("0", 64)
		send("POST", cleanupPath+"/preflight", badCleanup, 409)
		var cleanupPreview saasintegration.DatabaseMigrationCleanupPreview
		decode(send("POST", cleanupPath+"/preflight", cleanupPreviewSpec, 200), &cleanupPreview)
		if cleanupPreview.SourceName != oldName || cleanupPreview.SourceInstance != mysql.ID || cleanupPreview.ActiveInstance != mysql.ID || cleanupPreview.Backup != moveBackup {
			t.Fatalf("cleanup preview did not match the original move: %+v", cleanupPreview)
		}
		cleanupSpec := saasintegration.DatabaseMigrationCleanupSpec{DatabaseMigrationCleanupPreviewSpec: cleanupPreviewSpec, Token: cleanupPreview.Token}
		var cleanupQueued, cleaned saasintegration.DatabaseMigrationCleanupReceipt
		decode(send("PUT", cleanupPath, cleanupSpec, 202), &cleanupQueued)
		poll(func() bool {
			decode(send("GET", cleanupPath, nil, 200), &cleaned)
			if cleaned.State == "failed" || cleaned.State == "succeeded" {
				t.Fatalf("expected process exit after the retired account was removed: %+v", cleaned)
			}
			return cleaned.State == "interrupted"
		})
		if n, err := e.scalar(ctx, mysql, "", "SELECT COUNT(*) FROM mysql.user WHERE User="+sqlLiteral(oldUser)+";"); err != nil || n != 0 {
			events, _ := store.Events(cleanupQueued.Task, 0)
			t.Fatalf("executor did not remove the retired account before exiting: %d %v %+v", n, err, events)
		}
		send("POST", cleanupPath+"/cancel", nil, 409)
		send("GET", base+"database/health", nil, 409)
		send("POST", cleanupPath+"/continue", nil, 202)
		poll(func() bool {
			decode(send("GET", cleanupPath, nil, 200), &cleaned)
			if cleaned.State == "failed" || cleaned.State == "interrupted" {
				events, _ := store.Events(cleanupQueued.Task, 0)
				t.Fatalf("could not settle source cleanup: %+v %+v", cleaned, events)
			}
			return cleaned.State == "succeeded"
		})
		if cleaned.Task != cleanupQueued.Task || cleaned.Version != database.Version || cleaned.Backup != nil {
			t.Fatalf("cleanup changed the active database revision: %+v", cleaned)
		}
		send("POST", base+"database/migration-cleanup-requests/"+security.ID()+"/preflight", cleanupPreviewSpec, 409)
		allowMove = true
		writePolicy(true)
		decode(send("GET", movePath, nil, 200), &moved)
		if moved.Backup == nil || *moved.Backup != moveBackup {
			t.Fatal("cleanup changed the original move receipt")
		}
		if n, err := e.scalar(ctx, mysql, nameAfterMove, "SELECT COUNT(*) FROM item WHERE id=42 AND value=X'0023FF';"); err != nil || n != 1 {
			t.Fatal("cleanup affected the active target database", err)
		}
		decode(send("GET", base+"database/health", nil, 200), &database)
		visit("/", 403, false)
		enable := base + "policy-requests/" + security.ID()
		send("PUT", enable, siteSpec, 202)
		poll(func() bool {
			var enabled saasintegration.SitePolicyReceipt
			decode(send("GET", enable, nil, 200), &enabled)
			return enabled.State == "applied"
		})
		visit("/", 200, false)

		// Clearing the latest recycle record is a distinct, irreversible
		// machine permission. Exercise it on the same isolated node after
		// another complete stop/recycle, without touching the earlier backup.
		decode(send("GET", base+"policy", nil, 200), &policy)
		siteSpec = saasintegration.SitePolicySpec{ResourceVersion: policy.ResourceVersion, PolicyVersion: policy.PolicyVersion, Installed: policy.Installed, Mode: "disabled"}
		stopPath = base + "policy-requests/" + security.ID()
		send("PUT", stopPath, siteSpec, 202)
		poll(func() bool {
			decode(send("GET", stopPath, nil, 200), &stopped)
			return stopped.State == "applied"
		})
		siteSpec.PolicyVersion = stopped.ResultVersion
		recycleAgain := security.ID()
		recycleAgainPath := base + "database/recycle-requests/" + recycleAgain
		previewSpec = saasintegration.DatabaseRecyclePreviewSpec{Version: database.Version, Stopped: siteSpec}
		decode(send("POST", recycleAgainPath+"/preflight", previewSpec, 200), &preview)
		decode(send("PUT", recycleAgainPath, saasintegration.DatabaseRecycleSpec{Version: database.Version, Stopped: siteSpec, Token: preview.Token}, 202), &after)
		poll(func() bool {
			decode(send("GET", recycleAgainPath, nil, 200), &after)
			if after.State == "failed" || after.State == "interrupted" {
				t.Fatalf("second recycle failed: %+v", after)
			}
			return after.State == "succeeded"
		})
		if !after.Backup.Valid() {
			t.Fatal("missing second archive receipt")
		}
		purgePath := base + "database/purge-requests/" + managedWorkflowPurgeRequest
		purgePreviewSpec := saasintegration.DatabaseRestoreSpec{Version: after.Version, Stopped: siteSpec, RecycleRequest: recycleAgain, ArchiveSHA256: after.Backup.SHA256}
		allowPurge = false
		writePolicy(true)
		send("POST", purgePath+"/preflight", purgePreviewSpec, 403)
		send("GET", recycleAgainPath, nil, 200)
		send("GET", restorePath, nil, 200)
		allowPurge = true
		writePolicy(true)
		var purgePreview saasintegration.DatabasePurgePreview
		decode(send("POST", purgePath+"/preflight", purgePreviewSpec, 200), &purgePreview)
		if !purgePreview.RemoveDedicatedAccount || !purgePreview.RemoveRecycleArchive || purgePreview.Backup != *after.Backup {
			t.Fatalf("purge preview did not disclose the exact impact: %+v", purgePreview)
		}
		purgeSpec := saasintegration.DatabasePurgeSpec{DatabaseRestoreSpec: purgePreviewSpec, Token: purgePreview.Token}
		send("PUT", base+"database/purge-requests/"+security.ID(), purgeSpec, 409)
		var purged, firstPurge saasintegration.DatabaseTaskReceipt
		decode(send("PUT", purgePath, purgeSpec, 202), &firstPurge)
		poll(func() bool {
			decode(send("GET", purgePath, nil, 200), &purged)
			if purged.State == "failed" {
				t.Fatalf("purge failed before reconciliation: %+v", purged)
			}
			return purged.State == "interrupted"
		})
		user := userAfterMove
		if n, err := e.scalar(ctx, mysql, "", "SELECT COUNT(*) FROM mysql.user WHERE User="+sqlLiteral(user)+";"); err != nil || n != 0 {
			events, _ := store.Events(purged.Task, 0)
			t.Fatalf("purge did not remove the dedicated account before executor exit: %d %v %+v", n, err, events)
		}
		allowPurge = false
		writePolicy(true)
		send("POST", purgePath+"/continue", nil, 403)
		allowPurge = true
		writePolicy(true)
		send("POST", purgePath+"/cancel", nil, 409)
		send("POST", purgePath+"/continue", nil, 202)
		poll(func() bool {
			decode(send("GET", purgePath, nil, 200), &purged)
			if purged.State == "failed" || purged.State == "interrupted" {
				events, _ := store.Events(purged.Task, 0)
				t.Fatalf("purge reconciliation failed: %+v %+v", purged, events)
			}
			return purged.State == "succeeded"
		})
		if purged.Task != firstPurge.Task || purged.Version != after.Version+1 || purged.Backup != nil {
			t.Fatalf("invalid purge result: %+v", purged)
		}
		decode(send("PUT", purgePath, purgeSpec, 202), &purged)
		if purged.Task != firstPurge.Task || purged.State != "succeeded" {
			t.Fatalf("purge replay lost original: %+v", purged)
		}
		send("GET", recycleAgainPath, nil, 200)
		send("PUT", base+"database/restore-requests/"+security.ID(), purgePreviewSpec, 409)
		send("GET", base+"database/health", nil, 409)
		siteSpec.Mode = "enabled"
		send("PUT", base+"policy-requests/"+security.ID(), siteSpec, 409)
		visit("/", 403, false)
		if n, err := e.scalar(ctx, mysql, "", "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME="+sqlLiteral(oldName)+";"); err != nil || n != 0 {
			t.Fatal("verified source cleanup failed to remove the original schema", err)
		}

		if e.saasProbeMySQLAccount(ctx, mysql, otherName, otherUser, otherDB.Config.String("password")) != "verified" {
			t.Fatal("purge disrupted another site's database")
		}

	}
}

// Shares one-use TLS inputs across the local acceptance harness only. The
// server identity, policy, directories, processes and Nginx are separate on
// each node. No procedure from this fixture is used for node installation.
func serveSaaSQueueFixtureNode(t *testing.T, ctx context.Context, node, certDir, ingressCA string, runtime *queueRuntimeFixture) {
	t.Helper()
	const handoff = "/queue-handoff"
	files := map[string]string{
		"ca.crt": filepath.Join(certDir, "ca.crt"), "server.crt": filepath.Join(certDir, "server.crt"),
		"machine.crt": filepath.Join(certDir, "machine.crt"), "machine.key": filepath.Join(certDir, "machine.key"),
		"ingress.crt": ingressCA,
	}
	for name, src := range files {
		b, e := os.ReadFile(src)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(handoff, name), b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	if e := os.WriteFile(filepath.Join(handoff, "node-id"), []byte(node), 0600); e != nil {
		t.Fatal(e)
	}
	for {
		select {
		case <-ctx.Done():
			t.Fatal("isolated queue fixture did not finish")
		case <-time.After(250 * time.Millisecond):
			runtime.poll(t)
			if _, e := os.Stat(filepath.Join(handoff, "stop")); e == nil {
				return
			} else if !os.IsNotExist(e) {
				t.Fatal(e)
			}
		}
	}
}

// The destination instance is on 3306. Make a real, independently identified
// and fenced source for the signed group protocol on the other MySQL daemon.
func captureTargetGroupMySQLFixture(t *testing.T, ctx context.Context, e *Engine, site, target string) (saasintegration.MySQLHandoffDatabase, []byte) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	password := os.Getenv("OPSVIEW_TEST_MYSQL_HANDOFF_TARGET_PASSWORD")
	if password == "" {
		t.Fatal("domain group MySQL fixture requires the second isolated MySQL daemon")
	}
	inst := model.Resource{ID: security.ID(), Kind: "instance", Name: "domain-group-fixture-source", Status: "ready",
		Config: model.Config{"software": "mysql", "mode": "native", "version": "8.4.8", "port": 3307, "password": password, "bind": "127.0.0.1"}}
	bin := filepath.Join(e.Root, "instances", inst.ID, "runtime", "bin")
	must(os.MkdirAll(bin, 0755))
	for _, name := range []string{"mysql", "mysqldump"} {
		must(os.Symlink(filepath.Join(os.Getenv("OPSVIEW_TEST_MYSQL_CLIENT_DIR"), name), filepath.Join(bin, name)))
	}
	must(e.save(inst))
	for deadline := time.Now().Add(20 * time.Second); e.dbRun(ctx, inst, "", "SELECT 1;") != nil; {
		if ctx.Err() != nil || time.Now().After(deadline) {
			t.Fatal("isolated source MySQL did not become ready")
		}
		time.Sleep(150 * time.Millisecond)
	}
	name, account := saasintegration.ProvisionDatabaseNames(site)
	db := model.Resource{ID: security.ID(), Kind: "database", Name: name, Revision: 1, Config: model.Config{
		"username": account, "password": security.ID() + security.ID(), "source": "127.0.0.1",
		"instanceId": inst.ID, "encoding": "utf8mb4", "collation": "utf8mb4_unicode_ci",
	}}
	_, err := e.Execute(ctx, model.Operation{Name: "database.create", Resource: db,
		Params: model.Config{"saasDedicatedSite": site, "resume": true}}, func(string) {})
	must(err)
	must(e.dbRun(ctx, inst, db.Name, "CREATE TABLE document (id INT PRIMARY KEY AUTO_INCREMENT, raw VARBINARY(16), label VARCHAR(40)) ENGINE=InnoDB; INSERT INTO document VALUES (4,X'00FFA2',NULL),(8,NULL,'集团'); ALTER TABLE document AUTO_INCREMENT=53;"))
	must(e.dbRun(ctx, inst, "", "ALTER USER "+sqlLiteral(account)+"@'127.0.0.1' ACCOUNT LOCK;"))
	_, err = security.OpenVault(filepath.Join(e.Root, "backup.key"))
	must(err)
	path := t.TempDir()
	must(os.Chmod(path, 0700))
	dir, err := os.OpenRoot(path)
	must(err)
	defer dir.Close()
	capture, err := e.captureSaaSMySQLHandoff(ctx, db, site, target, false, dir, func() error { return ctx.Err() })
	must(err)
	vault, err := e.saasHandoffVault()
	must(err)
	file, err := dir.Open(saasMySQLHandoffCapture)
	must(err)
	var dump bytes.Buffer
	must(security.DecryptFileTo(vault, file, &dump))
	must(file.Close())
	return capture, dump.Bytes()
}
