package executor

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"opsview/internal/logic"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/security"
)

type saasCertificateOrder struct {
	Key                        saasintegration.ActivationKey
	Resource, Instance, Domain string
	Baseline, Prepare          string
	Version                    int
}

type saasCertificateIssued struct {
	Fingerprint string
	NotAfter    string
	NotBefore   string
}

func (e *Engine) saasPreparedCertificate(ctx context.Context, op model.Operation, log func(string)) (model.Config, error) {
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p, ref := op.Params, op.Resource
	key := saasintegration.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	observe := op.Name == "site.saas-prepared-certificate-observe"
	domain := ref.Config.String("domains")
	contact := p.String("acmeContact")
	var approved []netip.Addr
	raw, err := json.Marshal(p["saasNodeAddresses"])
	if runtime.GOOS != "linux" || err != nil || len(raw) > 2048 || json.Unmarshal(raw, &approved) != nil ||
		saasintegration.ValidateActivationAddresses(approved) != nil || !key.Valid() || !saasID.MatchString(ref.ID) ||
		ref.Kind != "site" || ref.Revision < 1 || ref.Status != "stopped" || !ref.Config.Bool("disabled") || ref.Config.Bool("tls") != observe ||
		ref.Config.Bool("expirySuspended") || siteExpired(ref, time.Now()) || !saasDigest.MatchString(ref.Config.String("configHash")) ||
		!observe && !saasintegration.ValidACMEContact(contact) {
		return nil, errSaaSConflict
	}
	stored, err := e.load(ref.ID)
	if err != nil || stored.Status != "stopped" || stored.Kind != "site" || stored.Config.String("type") != "static" ||
		stored.Config.String("domains") != domain || stored.Config.String("instanceId") != ref.Config.String("instanceId") ||
		stored.Config.String("expiresAt") != ref.Config.String("expiresAt") || !stored.Config.Bool("disabled") ||
		stored.Config.Bool("expirySuspended") || !saasDigest.MatchString(stored.Config.String("saasPrepareProof")) ||
		stored.Config.String("saasManagedRevision") != "" || stored.Config.String("saasPrepareDomainGroup") != "" || saasIncompatibleSiteSettings(stored.Config) {
		return nil, errSaaSConflict
	}
	instID := stored.Config.String("instanceId")
	if !saasID.MatchString(instID) {
		return nil, errSaaSConflict
	}
	inst, err := e.load(instID)
	if err != nil || inst.Kind != "instance" || !model.IsWebServer(inst.Config.String("software")) || inst.Config.String("mode") != "native" ||
		inst.Config.Int("port") != 80 || inst.Config.Bool("installationIncomplete") {
		return nil, errSaaSConflict
	}
	for _, existing := range e.states() {
		if existing.Kind != "site" || existing.ID == stored.ID {
			continue
		}
		hit, valid := logic.SaaSAuthorityTaken(existing.Config, 80, domain)
		if hit || !valid {
			return nil, errSaaSConflict
		}
	}
	base, err := safePath(e.Root, filepath.Join("sites", ref.ID))
	if err != nil || !saasConfigRoot.MatchString(base) || !filepath.IsAbs(base) || filepath.Clean(base) != base {
		return nil, errSaaSConflict
	}
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	actual := "instances/" + instID + "/conf/sites/" + ref.ID + ".conf"
	cfg, err := saasRead(root, actual, 16<<20)
	if err != nil {
		return nil, errSaaSConflict
	}
	certInstalled := stored.Config.Bool("tls")
	if certInstalled {
		if saasHash(cfg) != stored.Config.String("configHash") || stored.Config.String("saasCertificateRequest") != key.Request || stored.Config.String("certificateProvider") != "acme" ||
			observe && (ref.Config.String("saasCertificateRequest") != key.Request || ref.Config.String("configHash") != saasHash(cfg)) {
			return nil, errSaaSConflict
		}
	} else if observe || stored.Config.String("configHash") != ref.Config.String("configHash") {
		return nil, errSaaSConflict
	}

	addresses, err := saasintegration.VerifyIngressDNS(ctx, net.DefaultResolver, domain, approved)
	if err != nil {
		if !observe && !certInstalled && !p.Bool("saasResume") && ctx.Err() == nil {
			return model.Config{"state": "blocked", "blocker": "DNS_NOT_READY"}, nil
		}
		return nil, err
	}
	workPath := filepath.Join("saas-certificates", ref.ID, key.Request)
	var workspace *os.Root
	if observe || certInstalled {
		workspace, err = root.OpenRoot(workPath)
	} else {
		for _, dir := range []string{"saas-certificates", filepath.Join("saas-certificates", ref.ID), workPath} {
			if err := saasMkdir(root, dir, 0700); err != nil {
				return nil, err
			}
		}
		workspace, err = root.OpenRoot(workPath)
	}
	if err != nil {
		return nil, err
	}
	defer workspace.Close()
	want := saasCertificateOrder{Key: key, Resource: ref.ID, Instance: instID, Domain: domain,
		Baseline: ref.Config.String("configHash"), Prepare: stored.Config.String("saasPrepareProof"), Version: ref.Revision}
	var order saasCertificateOrder
	existing := saasLoad(workspace, "order.json", &order)
	if observe {
		if order.Version != ref.Revision-1 || !saasDigest.MatchString(order.Baseline) {
			return nil, errSaaSConflict
		}
		want.Version, want.Baseline = order.Version, order.Baseline
	}
	switch {
	case existing == nil && order != want:
		return nil, errSaaSConflict
	case errors.Is(existing, os.ErrNotExist) && !certInstalled && !observe && saasHash(cfg) == want.Baseline:
		// A half-installed or operator-supplied pair is not a clean
		// provisioning baseline. Do not create an unrelated CA order.
		for _, f := range []string{"cert/fullchain.pem", "cert/key.pem"} {
			_, err := root.Lstat(filepath.Join("sites", ref.ID, f))
			if !errors.Is(err, os.ErrNotExist) {
				return nil, errSaaSConflict
			}
		}
		// Prove HTTP-01 can reach the stopped site by the exact owned webroot.
		// The brief probe is separate from an ACME challenge and reveals no
		// account material. It is removed before contacting the CA.
		if err := probeSaaSDisabled(ctx, inst, domain); err != nil {
			log("HTTP-01 预检：待发布站点未返回预期的停用响应")
			return model.Config{"state": "blocked", "blocker": "HTTP_CHALLENGE_NOT_READY"}, nil
		}
		if err := saasProbeChallengeDirectory(ctx, root, ref.ID, domain, addresses); err != nil {
			log("HTTP-01 预检：验证文件未从本站入口正确返回：" + err.Error())
			return model.Config{"state": "blocked", "blocker": "HTTP_CHALLENGE_NOT_READY"}, nil
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := saasMkdir(workspace, "cert", 0700); err != nil {
			return nil, err
		}
		if err := saasJSON(workspace, "order.json", want); err != nil {
			return nil, err
		}
		issue := stored
		issue.Config = maps.Clone(stored.Config)
		issue.Config["email"] = contact
		issue.Config["acceptACMETerms"] = true
		provider := saasCheckedWebroot{webroot{filepath.Join(base, "acme/.well-known/acme-challenge")}, ctx, domain, addresses}
		if err := e.issueCertificateProvider(ctx, issue, workspace.Name(), provider); err != nil {
			return model.Config{"state": "reconcile", "blocker": "CERTIFICATE_REQUEST_UNCONFIRMED"}, nil
		}
	case existing != nil:
		return nil, existing
	}

	var issued saasCertificateIssued
	issuedErr := saasLoad(workspace, "issued.json", &issued)
	if errors.Is(issuedErr, os.ErrNotExist) && !certInstalled {
		// An interrupted order is only continued using the exact valid pair
		// staged by that order. Never start a second order merely because
		// the task's HTTP reply or the panel's receipt was lost.
		issued, err = saasReadCertificateProof(workspace, domain)
		if err != nil {
			return model.Config{"state": "reconcile", "blocker": "CERTIFICATE_REQUEST_UNCONFIRMED"}, nil
		}
		if err := saasJSON(workspace, "issued.json", issued); err != nil {
			return nil, err
		}
	} else if issuedErr != nil || !saasDigest.MatchString(issued.Fingerprint) {
		return nil, errSaaSConflict
	}
	verify := func(ctx context.Context) error {
		local, err := root.OpenRoot(filepath.Join("sites", ref.ID))
		if err != nil {
			return err
		}
		defer local.Close()
		live, err := saasReadCertificateProof(local, domain)
		if err != nil || live != issued {
			return errSaaSConflict
		}
		if err := probeSaaSDisabled(ctx, inst, domain); err != nil {
			return err
		}
		return saasProbeManagedDisabledHTTPS(ctx, domain, addresses, issued.Fingerprint)
	}
	if certInstalled {
		if err := verify(ctx); err != nil {
			return nil, err
		}
		if stored.Config.String("certificateExpires") != issued.NotAfter {
			return nil, errSaaSConflict
		}
	} else {
		staged, err := saasReadCertificateProof(workspace, domain)
		if err != nil || staged != issued {
			return nil, errSaaSConflict
		}
		stored, err = e.installSaaSPreparedCertificate(ctx, root, workspace, inst, stored, base, actual, want, issued, cfg, verify, log)
		if err != nil {
			return nil, err
		}
	}
	if !observe {
		// After executor commit, the live certificate and public receipt are
		// enough to reconcile. Never delete the working pair before that point.
		_ = workspace.Remove("cert/key.pem")
		_ = workspace.Remove("cert/fullchain.pem")
	}
	return model.Config{"state": "ready", "tls": true, "disabled": true, "runtimeStatus": "stopped",
		"configHash": stored.Config.String("configHash"), "certificate_request_id": key.Request, "certificateProvider": "acme",
		"certificateExpires": issued.NotAfter, "certificateNotBefore": stored.Config.String("certificateNotBefore")}, ctx.Err()
}

func saasReadCertificateProof(root *os.Root, domain string) (saasCertificateIssued, error) {
	return saasReadCertificateProofAtLeast(root, domain, 5*time.Minute)
}

func saasReadCertificateProofAtLeast(root *os.Root, domain string, remaining time.Duration) (saasCertificateIssued, error) {
	return saasReadCertificateDirectoryProof(root, "cert", domain, remaining)
}

func saasReadCertificateDirectoryProof(root *os.Root, dir, domain string, remaining time.Duration) (saasCertificateIssued, error) {
	return saasReadCertificateDirectoryProofAt(root, dir, domain, remaining, time.Now())
}

func saasReadPreviousCertificateProof(root *os.Root, domain, expected string) (saasCertificateIssued, time.Time, error) {
	now := time.Now()
	historical, err := saasPreviousCertificateTime(root, expected, now)
	if err != nil {
		return saasCertificateIssued{}, time.Time{}, err
	}
	if !historical.IsZero() {
		now = historical
	}
	proof, err := saasReadCertificateDirectoryProofAt(root, "cert", domain, 0, now)
	if err == nil && proof.Fingerprint != expected {
		err = errSaaSConflict
	}
	return proof, historical, err
}

func saasReadCertificateDirectoryProofAt(root *os.Root, dir, domain string, remaining time.Duration, at time.Time) (saasCertificateIssued, error) {
	fp, err := saasVerifyCertificateDirectory(root, dir, domain, nil, at, remaining)
	if err != nil {
		return saasCertificateIssued{}, err
	}
	raw, err := saasRead(root, dir+"/fullchain.pem", 256<<10)
	if err != nil {
		return saasCertificateIssued{}, err
	}
	block, _ := pem.Decode(raw)
	if block == nil || saasHash(block.Bytes) != fp {
		return saasCertificateIssued{}, errSaaSConflict
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return saasCertificateIssued{}, err
	}
	return saasCertificateIssued{Fingerprint: fp, NotAfter: leaf.NotAfter.UTC().Format(time.RFC3339), NotBefore: leaf.NotBefore.UTC().Format(time.RFC3339)}, nil
}

func saasProbeChallengeDirectory(ctx context.Context, root *os.Root, resource, domain string, addresses []netip.Addr) error {
	return saasProbeChallengeRoot(ctx, root, filepath.Join("sites", resource, "acme/.well-known/acme-challenge"), domain, addresses)
}

func saasProbeChallengeRoot(ctx context.Context, root *os.Root, directory, domain string, addresses []netip.Addr) error {
	dir, err := root.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer dir.Close()
	token := "opsview-probe-" + security.ID()
	content := []byte(security.ID())
	if err := saasWriteNew(dir, token, 0644, func(w io.Writer) error {
		_, err := w.Write(content)
		return err
	}); err != nil {
		return err
	}
	defer dir.Remove(token)
	return saasCheckChallengeToken(ctx, domain, addresses, token, content)
}

// A reload can briefly leave an older worker serving the previous listener.
// Check the actual CA token before asking the CA to validate it.
type saasCheckedWebroot struct {
	webroot
	ctx       context.Context
	domain    string
	addresses []netip.Addr
}

func (w saasCheckedWebroot) Present(domain, token, keyAuth string) error {
	if domain != w.domain || len(w.addresses) == 0 {
		return errSaaSConflict
	}
	if err := w.webroot.Present(domain, token, keyAuth); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(w.ctx, 5*time.Second)
	defer cancel()
	for {
		if err := saasCheckChallengeToken(ctx, domain, w.addresses, token, []byte(keyAuth)); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.Join(ctx.Err(), w.webroot.CleanUp(domain, token, keyAuth))
		case <-time.After(80 * time.Millisecond):
		}
	}
}

func saasCheckChallengeToken(ctx context.Context, domain string, addresses []netip.Addr, token string, content []byte) error {
	for _, addr := range addresses {
		dialer := net.Dialer{Timeout: time.Second}
		pinned := net.JoinHostPort(addr.String(), "80")
		tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, pinned)
		}}
		client := &http.Client{Transport: tr, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+domain+"/.well-known/acme-challenge/"+token, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			// Keep the generated probe URL and token out of task diagnostics.
			return fmt.Errorf("无法连接获准的 HTTP 入口 %s", pinned)
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(content))+1))
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK || !bytes.Equal(data, content) {
			return fmt.Errorf("HTTP 入口 %s 返回 %d 或验证内容不符", pinned, resp.StatusCode)
		}
	}
	return ctx.Err()
}
