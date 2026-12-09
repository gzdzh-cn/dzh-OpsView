//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"opsview/internal/logic"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

const saasDomainCertificateStaged = "SaaS domain certificate staged before removing temporary challenge"

type saasDomainCertificateOrder struct {
	Key                          saasintegration.ActivationKey
	Spec                         saasintegration.DomainChangeSpec
	Resource, Instance, BaseHash string
	OldDomain, OldCertificate    string
	ChallengeDigest              string
}

// A rename only uses an HTTP-01 route on the new authority while the old
// virtual host still owns all production content. This path is derived from
// the site and request IDs inside the executor.
func saasDomainChallengeConfig(inst model.Resource, spec saasintegration.DomainChangeSpec, directory string, ipv6 bool) ([]byte, error) {
	if !spec.Valid() || !saasConfigRoot.MatchString(directory) || filepath.Clean(directory) != directory {
		return nil, errSaaSConflict
	}
	domain := spec.Domain
	if inst.Config.String("software") == "caddy" {
		var out strings.Builder
		fmt.Fprintf(&out, "http://%s:80 {\n route {\n", domain)
		saasCaddyCheckAuthority(&out, domain, 80, 80)
		saasCaddyChallengeRoute(&out, filepath.Dir(filepath.Dir(directory)))
		out.WriteString("  respond 404\n }\n}\n")
		return []byte(out.String()), nil
	}
	listen := ""
	if ipv6 {
		listen = "listen [::]:80; "
	}
	authority, _ := saasIngressAuthority(domain, 80, 80)
	return fmt.Appendf(nil, `server { listen 80; %sserver_name %s;
if ($http_host !~* "^%s$") { return 404; }
if ($host != %s) { return 404; }
location ~ "^/[.]well-known/acme-challenge/([A-Za-z0-9_-]{1,128})$" { alias %s/$1; default_type text/plain; limit_except GET { deny all; } }
location / { return 404; }
}
`, listen, domain, authority, domain, directory), nil
}

func (e *Engine) saasStageDomainCertificate(ctx context.Context, op model.Operation, log func(string)) (model.Config, error) {
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	p, ref := op.Params, op.Resource
	key := saasintegration.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	spec := saasintegration.DomainChangeSpec{Version: ref.Revision, Active: p.String("saasExpected"), Manifest: p.String("saasManifest"), Domain: p.String("newDomain")}
	approved, err := saasOperationAddresses(p)
	contact := p.String("acmeContact")
	domain, iid := ref.Config.String("domains"), ref.Config.String("instanceId")
	if err != nil || !key.Valid() || !spec.Valid() || spec.Active == key.Request ||
		!saasID.MatchString(ref.ID) || !saasID.MatchString(iid) || ref.Kind != "site" || ref.Status != "ready" ||
		ref.Config.String("saasManagedRevision") != spec.Active || !saasDigest.MatchString(ref.Config.String("configHash")) ||
		domain == spec.Domain || !saasintegration.ValidACMEContact(contact) {
		return nil, errSaaSConflict
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	managed, err := root.OpenRoot(filepath.Join("saas-managed", ref.ID))
	if err != nil {
		return nil, err
	}
	defer managed.Close()
	if _, err := managed.Lstat("pending-ingress.json"); !errors.Is(err, os.ErrNotExist) {
		return nil, errSaaSConflict
	}
	var active saasManagedActive
	if err := saasLoad(managed, "active.json", &active); err != nil ||
		active.Owner != (saasCandidateOwner{Node: key.Node, Principal: key.Principal, Site: key.Site, Resource: ref.ID}) ||
		active.Version != (saasActivated{Revision: spec.Active, Manifest: spec.Manifest}) ||
		active.ConfigHash != ref.Config.String("configHash") || !saasDigest.MatchString(active.Certificate) {
		return nil, errSaaSConflict
	}
	proveOld := func() error {
		bound, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		_, err := e.saasVerifyManagedLive(bound, ref, active, approved)
		return err
	}
	if err := proveOld(); err != nil {
		return nil, err
	}
	inst, err := e.load(iid)
	if err != nil {
		return nil, err
	}
	for _, existing := range e.states() {
		if existing.Kind != "site" || existing.ID == ref.ID {
			continue
		}
		if taken, valid := logic.SaaSAuthorityTaken(existing.Config, 80, spec.Domain); taken || !valid {
			return saasDomainStageResult("blocked", "DOMAIN_CONFLICT"), nil
		}
	}

	privateSite := filepath.Join("saas-domain-changes", ref.ID)
	workPath := filepath.Join(privateSite, key.Request)
	for _, dir := range []string{"saas-domain-changes", privateSite, workPath} {
		if err := saasMkdir(root, dir, 0700); err != nil {
			return nil, err
		}
	}
	work, err := root.OpenRoot(workPath)
	if err != nil {
		return nil, err
	}
	defer work.Close()
	challengeParent := filepath.Join("sites", ref.ID, "acme", "domain-"+key.Request)
	challengePath := filepath.Join(challengeParent, ".well-known", "acme-challenge")
	challengeDir, err := safePath(e.Root, challengePath)
	if err != nil {
		return nil, err
	}
	config, err := saasDomainChallengeConfig(inst, spec, challengeDir, slices.ContainsFunc(approved, netip.Addr.Is6))
	if err != nil {
		return nil, err
	}
	ingressPath, err := safePath(e.Root, filepath.Join("instances", iid, "conf", "sites"))
	if err != nil {
		return nil, err
	}
	ingress, err := os.OpenRoot(ingressPath)
	if err != nil {
		return nil, err
	}
	defer ingress.Close()
	name := "saas-domain-challenge-" + ref.ID + ".conf"
	order := saasDomainCertificateOrder{Key: key, Spec: spec, Resource: ref.ID, Instance: iid, BaseHash: active.ConfigHash,
		OldDomain: domain, OldCertificate: active.Certificate, ChallengeDigest: saasHash(config)}
	var previous saasDomainCertificateOrder
	if err := saasLoad(work, "order.json", &previous); errors.Is(err, os.ErrNotExist) {
		// The only listener allowed in this slot belongs to this request.
		if _, err := ingress.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return nil, errSaaSConflict
		}
		if err := saasJSON(work, "order.json", order); err != nil {
			return nil, err
		}
	} else if err != nil || previous != order {
		return nil, errSaaSConflict
	}
	return e.saasIssueTemporaryDomainCertificate(ctx, root, work, ingress, inst, ref, key, spec,
		approved, contact, name, config, challengeParent, challengeDir, proveOld, log)
}

// The callers bind the original order and prove ownership before reaching
// this function. A temporary HTTP-01 authority can never serve site content.
// ACME is invoked only once per original order, including across restarts.
func (e *Engine) saasIssueTemporaryDomainCertificate(ctx context.Context, root, work, ingress *os.Root,
	inst, ref model.Resource, key saasintegration.ActivationKey, spec saasintegration.DomainChangeSpec,
	approved []netip.Addr, contact, name string, config []byte, challengeParent, challengeDir string,
	proveOld func() error, log func(string)) (out model.Config, resultErr error) {
	return e.saasIssueDomainCertificate(ctx, root, work, ref, key, spec, approved, contact, challengeParent, challengeDir,
		func(ctx context.Context, install bool) error {
			return e.saasDomainChallenge(ctx, work, ingress, inst, name, config, install, log)
		}, proveOld, log)
}

// The stopped handoff primary already owns its challenge webroot; other
// callers provide a journaled listener that serves only the challenge.
func (e *Engine) saasIssueDomainCertificate(ctx context.Context, root, work *os.Root,
	ref model.Resource, key saasintegration.ActivationKey, spec saasintegration.DomainChangeSpec,
	approved []netip.Addr, contact, challengeParent, challengeDir string,
	setChallenge func(context.Context, bool) error, proveOld func() error, log func(string)) (out model.Config, resultErr error) {
	challengePath := filepath.Join(challengeParent, ".well-known", "acme-challenge")
	defer func() {
		// An interrupted or withdrawn CA request must not leave a candidate
		// listener behind. A process exit before this cleanup is recovered
		// by matching the durable journal on the same request.
		clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if err := setChallenge(clean, false); err != nil {
			out, resultErr = nil, errors.Join(resultErr, err)
		}
	}()
	addresses, err := saasintegration.VerifyIngressDNS(ctx, net.DefaultResolver, spec.Domain, approved)
	if err != nil {
		return saasDomainStageResult("blocked", "DNS_NOT_READY"), nil
	}
	var issued saasCertificateIssued
	issueErr := saasLoad(work, "issued.json", &issued)
	var requested string
	requestErr := saasLoad(work, "acme-request.json", &requested)
	if requestErr != nil && !errors.Is(requestErr, os.ErrNotExist) || requestErr == nil && requested != key.Request ||
		issueErr != nil && !errors.Is(issueErr, os.ErrNotExist) || issueErr == nil && requestErr != nil {
		return nil, errSaaSConflict
	}
	if errors.Is(requestErr, os.ErrNotExist) {
		for _, dir := range []string{challengeParent, filepath.Join(challengeParent, ".well-known"), challengePath} {
			if err := saasMkdir(root, dir, 0755); err != nil {
				return nil, err
			}
		}
		if err := saasMkdir(work, "cert", 0700); err != nil {
			return nil, err
		}
		for _, file := range []string{"cert/fullchain.pem", "cert/key.pem"} {
			if _, err := work.Lstat(file); !errors.Is(err, os.ErrNotExist) {
				return nil, errSaaSConflict
			}
		}
		if err := setChallenge(ctx, true); err != nil {
			return nil, err
		}
		deadline, cancel := context.WithTimeout(ctx, 4*time.Second)
		err := saasWaitDomainChallenge(deadline, root, challengePath, spec.Domain, addresses)
		cancel()
		if err != nil {
			return saasDomainStageResult("blocked", "HTTP_CHALLENGE_NOT_READY"), ctx.Err()
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := saasJSON(work, "acme-request.json", key.Request); err != nil {
			return nil, err
		}
		issue := ref
		issue.Config = model.Config{"domains": spec.Domain, "email": contact, "acceptACMETerms": true}
		provider := saasCheckedWebroot{webroot{challengeDir}, ctx, spec.Domain, addresses}
		if err := e.issueCertificateProvider(ctx, issue, work.Name(), provider); err != nil {
			return saasDomainStageResult("reconcile", "CERTIFICATE_REQUEST_UNCONFIRMED"), ctx.Err()
		}
	}
	proof, err := saasReadCertificateProof(work, spec.Domain)
	if err != nil {
		if issueErr == nil {
			return nil, errSaaSConflict
		}
		return saasDomainStageResult("reconcile", "CERTIFICATE_REQUEST_UNCONFIRMED"), ctx.Err()
	}
	if issueErr == nil {
		if proof != issued {
			return nil, errSaaSConflict
		}
	} else {
		if err := saasJSON(work, "issued.json", proof); err != nil {
			return nil, err
		}
		log(saasDomainCertificateStaged)
	}
	if err := setChallenge(ctx, false); err != nil {
		return nil, err
	}
	if err := proveOld(); err != nil {
		return nil, err
	}
	return model.Config{"state": "certificate_staged", "request_id": key.Request, "new_domain": spec.Domain,
		"resource_version": spec.Version, "active_revision": spec.Active, "active_manifest_sha256": spec.Manifest,
		"certificate_sha256": proof.Fingerprint, "certificateExpires": proof.NotAfter, "certificateNotBefore": proof.NotBefore}, ctx.Err()
}

func saasDomainStageResult(state, blocker string) model.Config {
	return model.Config{"state": state, "blocker": blocker}
}

func saasWaitDomainChallenge(ctx context.Context, root *os.Root, directory, domain string, addresses []netip.Addr) error {
	for {
		if err := saasProbeChallengeRoot(ctx, root, directory, domain, addresses); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(80 * time.Millisecond):
		}
	}
}

const saasDomainChallengeMarker = "challenge.json"

type saasDomainChallengeState struct {
	Digest string
	Phase  string
}

// The marker is persisted before adding a listener. A matching file without
// this marker is not ours. After deletion, a lost reload is reconciled before
// declaring the listener removed.
func (e *Engine) saasDomainChallenge(ctx context.Context, work, ingress *os.Root, inst model.Resource, name string, config []byte, enable bool, log func(string)) error {
	var receipt saasDomainChallengeState
	digest := saasHash(config)
	err := saasLoad(work, saasDomainChallengeMarker, &receipt)
	newReceipt := errors.Is(err, os.ErrNotExist)
	if !newReceipt && (err != nil || receipt.Digest != digest || receipt.Phase != "present" && receipt.Phase != "cleared") {
		return errSaaSConflict
	}
	actual, err := saasRead(ingress, name, 16<<10)
	missing := errors.Is(err, os.ErrNotExist)
	if !missing && (err != nil || !bytes.Equal(actual, config) || newReceipt || receipt.Phase != "present") {
		return errSaaSConflict
	}
	if enable {
		if newReceipt || receipt.Phase != "present" {
			if err := saasJSON(work, saasDomainChallengeMarker, saasDomainChallengeState{Digest: digest, Phase: "present"}); err != nil {
				return err
			}
		}
		if missing {
			if err := saasAtomic(ingress, name, 0644, config); err != nil {
				return err
			}
		}
	} else {
		if newReceipt || receipt.Phase == "cleared" {
			return nil
		}
		if !missing {
			if err := ingress.Remove(name); err != nil {
				return err
			}
			if err := saasSyncDir(ingress, "."); err != nil {
				return err
			}
		}
	}
	if inst.Config.String("software") == "caddy" {
		reload, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		if enable {
			if err := e.webConfig(reload, inst, log, false); err != nil {
				return err
			}
			return e.webConfig(reload, inst, log, true)
		}
		if err := e.saasRestartCaddy(reload, inst, log); err != nil {
			return err
		}
		return saasJSON(work, saasDomainChallengeMarker, saasDomainChallengeState{Digest: digest, Phase: "cleared"})
	}
	reload, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	// A bad candidate does not replace the running configuration.
	if err := e.nginx(reload, inst, log, "-t"); err != nil {
		return err
	}
	base := filepath.Join(e.Root, "instances", inst.ID)
	before, err := saasNginxProcessGeneration(reload, base, false)
	if err != nil {
		return err
	}
	if err := e.nginx(reload, inst, log, "-s", "reload"); err != nil {
		return err
	}
	// A successful probe might reach the new worker while the CA reaches
	// an earlier worker that still serves a 404 for this exact token.
	if err := waitSaaSNginxDrain(reload, base, before, false); err != nil {
		return err
	}
	if !enable {
		return saasJSON(work, saasDomainChallengeMarker, saasDomainChallengeState{Digest: digest, Phase: "cleared"})
	}
	return nil
}
