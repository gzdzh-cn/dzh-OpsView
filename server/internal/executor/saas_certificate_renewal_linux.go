//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"opsview/internal/dao"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

type saasRenewCertificateOrder struct {
	Owner        saasCandidateOwner
	Request      string
	ImportDigest string
	Domain       string
	Instance     string
	ConfigHash   string
	Release      saasActivated
	ResourceRev  int
	PolicyRev    int
	Before       saasCertificateBundle
	Previous     saasCertificateIssued
}

type saasRenewCertificateIssue struct {
	Bundle saasCertificateBundle
	Proof  saasCertificateIssued
}

func (e *Engine) saasRenewCertificate(ctx context.Context, op model.Operation, log func(string)) (model.Config, error) {
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	ref, p := op.Resource, op.Params
	key := saasintegration.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	spec := saasintegration.CertificateSpec{Version: ref.Revision, Installed: p.String("installedRevision"), PreviousSHA: p.String("expectedLeaf")}
	digest := p.String("importDigest")
	imported := digest != ""
	provider := "acme"
	if imported {
		provider = "uploaded"
	}
	observe := op.Name == "site.saas-certificate-renewal-observe"
	manifest, contact := p.String("saasManifest"), p.String("acmeContact")
	if !key.Valid() || !spec.Valid(true) || !saasID.MatchString(ref.ID) || !saasDigest.MatchString(manifest) ||
		ref.Status != "ready" || ref.Config.Bool("disabled") ||
		(ref.Config.String("certificateProvider") != provider && !(imported && !observe && ref.Config.String("certificateProvider") == "acme")) ||
		ref.Config.String("saasManagedRevision") != spec.Installed || imported && !saasDigest.MatchString(digest) ||
		!imported && !observe && !saasintegration.ValidACMEContact(contact) {
		return nil, errSaaSConflict
	}
	addresses, err := saasOperationAddresses(p)
	if err != nil {
		return nil, err
	}
	var target saasManagedTarget
	if observe {
		target, err = e.saasResolveManagedTargetWithExpiry(ctx, ref, addresses, net.DefaultResolver, nil, true)
	} else {
		target, err = e.saasResolveManagedTargetWithCertificate(ctx, ref, addresses, net.DefaultResolver, nil, true, spec.PreviousSHA)
	}
	if err != nil {
		return nil, err
	}
	if target.Site.Config.String("saasManagedRevision") != spec.Installed ||
		(target.Site.Config.String("certificateProvider") != provider && !(imported && !observe && target.Site.Config.String("certificateProvider") == "acme")) {
		return nil, errSaaSConflict
	}
	dir, err := safePath(e.Root, filepath.Join("saas-managed", ref.ID))
	if err != nil {
		return nil, err
	}
	versions, layout, err := saasManagedRollbackSource(dir, spec.Installed, manifest, ref.ID, target.Instance.ID)
	if err != nil {
		return nil, err
	}
	defer versions.Close()
	if _, err := versions.Lstat("pending-ingress.json"); !errors.Is(err, os.ErrNotExist) {
		return nil, errSaaSConflict
	}
	release := saasActivated{Revision: spec.Installed, Manifest: manifest}
	owner := saasCandidateOwner{Node: key.Node, Principal: key.Principal, Site: key.Site, Resource: ref.ID}
	var active saasManagedActive
	var installedOwner saasCandidateOwner
	if err := saasLoad(versions, "active.json", &active); err != nil || active.Owner != owner || active.Version != release ||
		active.ConfigHash != ref.Config.String("configHash") {
		return nil, errSaaSConflict
	}
	if err := saasLoad(versions, "owner.json", &installedOwner); err != nil || installedOwner != owner {
		return nil, errSaaSConflict
	}
	if err := saasCheckVersion(ctx, versions, manifest, layout); err != nil {
		return nil, err
	}
	registry, err := saasActivationSecondaryRegistry(versions, owner, target.Domain)
	if err != nil {
		return nil, err
	}
	secondary, err := e.saasSecondaryForRelease(ctx, versions, registry, release, addresses)
	if err != nil {
		return nil, err
	}
	info, err := versions.Lstat("policy.json")
	if err != nil {
		return nil, err
	}
	gid := int(info.Sys().(*syscall.Stat_t).Gid)
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	site, err := os.OpenRoot(target.CertDir)
	if err != nil {
		return nil, err
	}
	defer site.Close()
	configPath := filepath.Join("instances", target.Instance.ID, "conf", "sites", ref.ID+".conf")
	checkConfig := func() error {
		raw, err := saasRead(root, configPath, 16<<20)
		canonical, aliases, splitErr := saasSplitIngress(raw)
		if err != nil || splitErr != nil || saasHash(canonical) != active.ConfigHash ||
			!bytes.Equal(aliases, secondary.Conf) || saasCheckSecondaryGrant(versions, secondary.Grant, gid) != nil {
			return errSaaSConflict
		}
		return nil
	}
	if err := checkConfig(); err != nil {
		return nil, err
	}

	policyVersion, policyMode := dao.SitePolicyVersion(ref), dao.SitePolicyMode(ref)
	policyDigest := ref.Config.String("saasPolicyDigest")
	if policyVersion == dao.SiteInitialPolicyVersion(ref) && policyDigest == "" {
		initial, initErr := saasInitialManagedPolicy(ref, key.Site, target.Domain)
		raw, marshalErr := json.Marshal(initial)
		if initErr != nil || marshalErr != nil {
			return nil, errSaaSConflict
		}
		policyDigest = saasHash(raw)
	}
	probe := func(ctx context.Context, proof saasCertificateIssued, historical time.Time) error {
		if err := checkConfig(); err != nil {
			return err
		}
		diag, err := e.saasManagedDiagnostic(ctx, ref.ID, target.Domain, active, layout)
		if err != nil || diag.PolicyVersion != uint64(policyVersion) || diag.PolicyDigest != policyDigest ||
			(diag.Policy != policyMode && !(policyMode != "disabled" && diag.Policy == "expired")) {
			return errSaaSConflict
		}
		pinned := target
		pinned.Certificate = proof.Fingerprint
		pinned.HistoricalTLS = historical
		if diag.Policy == "enabled" {
			err = saasProbeManagedHTTPSAt(ctx, key.Site, pinned.Domain, 443, pinned.Addresses, pinned.Certificate, nil, release, layout, historical)
		} else {
			err = saasProbeRestrictedPolicy(ctx, pinned, release, diag.Policy)
		}
		if err != nil {
			return err
		}
		return e.saasProbePublicSecondaries(ctx, versions, registry, release, addresses, diag.Policy)
	}

	if observe {
		leaf, err := saasReadCertificateProofAtLeast(site, target.Domain, 0)
		if err != nil || leaf.Fingerprint != spec.PreviousSHA || target.Certificate != leaf.Fingerprint || active.Certificate != leaf.Fingerprint ||
			target.Site.Config.String("saasCertificateRequest") != key.Request || ref.Config.String("saasCertificateRequest") != key.Request ||
			!saasCertificateMetadataMatches(target.Site, ref, leaf) {
			return nil, errSaaSConflict
		}
		if err := probe(ctx, leaf, time.Time{}); err != nil {
			return nil, err
		}
		return saasRenewCertificateProof(key.Request, ref.Config.String("configHash"), release, leaf, provider), nil
	}

	base := filepath.Join("saas-renewals", ref.ID)
	path := filepath.Join(base, key.Request)
	for _, name := range []string{"saas-renewals", base, path} {
		if err := saasMkdir(root, name, 0700); err != nil {
			return nil, err
		}
	}
	work, err := root.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	defer work.Close()
	want := saasRenewCertificateOrder{Owner: owner, Request: key.Request, ImportDigest: digest, Domain: target.Domain, Instance: target.Instance.ID,
		ConfigHash: active.ConfigHash, Release: release, ResourceRev: ref.Revision, PolicyRev: policyVersion}
	var order saasRenewCertificateOrder
	err = saasLoad(work, "order.json", &order)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if active.Certificate != spec.PreviousSHA || target.Certificate != spec.PreviousSHA {
			return model.Config{"state": "blocked", "blocker": "CERTIFICATE_BASELINE_CHANGED"}, nil
		}
		var historical time.Time
		want.Previous, historical, err = saasReadPreviousCertificateProof(site, target.Domain, spec.PreviousSHA)
		if err != nil || want.Previous.Fingerprint != spec.PreviousSHA ||
			!saasCertificateMetadataMatches(target.Site, ref, want.Previous) {
			return model.Config{"state": "blocked", "blocker": "CERTIFICATE_BASELINE_CHANGED"}, nil
		}
		want.Before, err = saasReadCertificateBundle(site, "cert")
		if err != nil {
			return nil, err
		}
		for _, name := range []string{"cert", "bundle", "issued.json", "switch.json"} {
			if _, err := work.Lstat(name); !errors.Is(err, os.ErrNotExist) {
				return nil, errSaaSConflict
			}
		}
		bound, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := probe(bound, want.Previous, historical)
		cancel()
		if err != nil {
			return nil, err
		}
		if !imported {
			if err := saasProbeChallengeRoot(ctx, site, "acme/.well-known/acme-challenge", target.Domain, target.Addresses); err != nil {
				return model.Config{"state": "blocked", "blocker": "HTTP_CHALLENGE_NOT_READY"}, nil
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := saasJSON(work, "order.json", want); err != nil {
			return nil, err
		}
		order = want
		if !imported {
			if err := saasMkdir(work, "cert", 0700); err != nil {
				return nil, err
			}
			issue := target.Site
			issue.Config = maps.Clone(issue.Config)
			issue.Config["email"] = contact
			issue.Config["acceptACMETerms"] = true
			provider := saasCheckedWebroot{webroot{filepath.Join(target.CertDir, "acme/.well-known/acme-challenge")}, ctx, target.Domain, target.Addresses}
			if err := e.issueCertificateProvider(ctx, issue, work.Name(), provider); err != nil {
				return model.Config{"state": "reconcile", "blocker": "CERTIFICATE_REQUEST_UNCONFIRMED"}, nil
			}
		}
	case err != nil:
		return nil, err
	default:
		want.Before, want.Previous = order.Before, order.Previous
		if want != order || order.Previous.Fingerprint != spec.PreviousSHA || order.Previous.NotAfter != ref.Config.String("certificateExpires") ||
			!saasDigest.MatchString(order.Before.Key) || !saasDigest.MatchString(order.Before.Chain) {
			return nil, errSaaSConflict
		}
	}

	var issued saasRenewCertificateIssue
	err = saasLoad(work, "issued.json", &issued)
	if errors.Is(err, os.ErrNotExist) {
		if _, err := work.Lstat("bundle"); !errors.Is(err, os.ErrNotExist) {
			return nil, errSaaSConflict
		}
		if imported {
			spec.ChainPEM, spec.KeyPEM = p.String("importChainPEM"), p.String("importKeyPEM")
			if !spec.ValidForScope(saasintegration.ImportCertificateScope) || spec.ImportDigest() != digest {
				return nil, errSaaSConflict
			}
			chain, secret, err := saasCanonicalImportPEM([]byte(spec.ChainPEM), []byte(spec.KeyPEM))
			if err != nil {
				return model.Config{"state": "blocked", "blocker": "CERTIFICATE_IMPORT_INVALID"}, nil
			}
			fingerprint, err := saasVerifyCertificatePEM(chain, secret, target.Domain, nil, time.Now(), 5*time.Minute)
			if err != nil || fingerprint == spec.PreviousSHA {
				return model.Config{"state": "blocked", "blocker": "CERTIFICATE_IMPORT_INVALID"}, nil
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if err := saasMkdir(work, "cert", 0700); err != nil {
				return nil, err
			}
			if err := saasAtomic(work, "cert/fullchain.pem", 0644, chain); err != nil {
				return nil, err
			}
			if err := saasAtomic(work, "cert/key.pem", 0600, secret); err != nil {
				return nil, err
			}
		}
		issued.Proof, err = saasReadCertificateDirectoryProof(work, "cert", target.Domain, 5*time.Minute)
		if err != nil {
			return model.Config{"state": "reconcile", "blocker": "CERTIFICATE_REQUEST_UNCONFIRMED"}, nil
		}
		issued.Bundle, err = saasReadCertificateBundle(work, "cert")
		if err != nil {
			return nil, err
		}
		if err := saasJSON(work, "issued.json", issued); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	currentExpiry, oldErr := time.Parse(time.RFC3339, order.Previous.NotAfter)
	updatedExpiry, nextErr := time.Parse(time.RFC3339, issued.Proof.NotAfter)
	if oldErr != nil || nextErr != nil || !imported && !updatedExpiry.After(currentExpiry) || issued.Proof.Fingerprint == spec.PreviousSHA ||
		!saasDigest.MatchString(issued.Proof.Fingerprint) || active.Certificate != spec.PreviousSHA && active.Certificate != issued.Proof.Fingerprint ||
		target.Certificate != spec.PreviousSHA && target.Certificate != issued.Proof.Fingerprint {
		return nil, errSaaSConflict
	}
	if _, err := work.Lstat("bundle"); errors.Is(err, os.ErrNotExist) {
		proof, err := saasReadCertificateDirectoryProof(work, "cert", target.Domain, 5*time.Minute)
		if err != nil || proof != issued.Proof {
			return nil, errSaaSConflict
		}
		if err := work.Rename("cert", "bundle"); err != nil {
			return nil, err
		}
		if err := saasSyncDir(work, "."); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}

	change := saasManagedCertificateChange{Owner: owner, Request: key.Request, Release: release, Domain: target.Domain, Before: order.Before, After: issued.Bundle}
	verify := func(ctx context.Context, expected saasCertificateBundle) error {
		bundle, err := saasReadCertificateBundle(site, "cert")
		if err != nil || bundle != expected {
			return errSaaSConflict
		}
		if expected == order.Before {
			fileProof, historical, err := saasReadPreviousCertificateProof(site, target.Domain, order.Previous.Fingerprint)
			if err != nil || fileProof != order.Previous {
				return errSaaSConflict
			}
			return probe(ctx, fileProof, historical)
		}
		fileProof, err := saasReadCertificateProofAtLeast(site, target.Domain, 0)
		if err != nil || fileProof != issued.Proof {
			return errSaaSConflict
		}
		return probe(ctx, fileProof, time.Time{})
	}
	reload := func(ctx context.Context) error {
		if err := checkConfig(); err != nil {
			return err
		}
		if err := e.nginx(ctx, target.Instance, log, "-t"); err != nil {
			return err
		}
		return e.nginx(ctx, target.Instance, log, "-s", "reload")
	}
	state, err := saasSwitchManagedCertificate(ctx, site, work, change, verify, reload, log)
	if err != nil || state != "verified" {
		return model.Config{"state": state}, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	observed := target.Site
	observed.Config = maps.Clone(observed.Config)
	observed.Config["certificateProvider"] = provider
	observed.Config["certificateExpires"] = issued.Proof.NotAfter
	observed.Config["certificateNotBefore"] = issued.Proof.NotBefore
	observed.Config["saasCertificateRequest"] = key.Request
	observed.Config["saasTLSFingerprint"] = issued.Proof.Fingerprint
	if err := e.save(observed); err != nil {
		return nil, err
	}
	active.Certificate = issued.Proof.Fingerprint
	if err := saasJSON(versions, "active.json", active); err != nil {
		return nil, err
	}
	return saasRenewCertificateProof(key.Request, want.ConfigHash, release, issued.Proof, provider), ctx.Err()
}

func saasRenewCertificateProof(request, configHash string, release saasActivated, certificate saasCertificateIssued, provider string) model.Config {
	return model.Config{"state": "ready", "certificate_request_id": request, "certificateProvider": provider,
		"certificateExpires": certificate.NotAfter, "certificateNotBefore": certificate.NotBefore, "certificate_sha256": certificate.Fingerprint,
		"configHash": configHash, "installed_revision": release.Revision, "manifest_sha256": release.Manifest}
}
