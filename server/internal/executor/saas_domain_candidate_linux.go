//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
)

type saasDomainCandidateProof struct {
	Order       saasDomainCertificateOrder
	Issued      saasCertificateIssued
	Candidate   string
	NewManifest string
}

func saasDomainRuntime(root *os.Root, manifest string, layout saasLayout, site string) (saasruntime.Definition, error) {
	if !saasDigest.MatchString(manifest) || layout.Runtime == nil {
		return saasruntime.Definition{}, errSaaSConflict
	}
	raw, err := saasRead(root, "versions/"+manifest+"/runtime.json", layout.Runtime.Size)
	if err != nil || int64(len(raw)) != layout.Runtime.Size || saasHash(raw) != layout.Runtime.SHA256 {
		return saasruntime.Definition{}, errSaaSConflict
	}
	return layout.decodeRuntime(raw, site)
}

func (e *Engine) saasVerifyDomainCandidate(ctx context.Context, op model.Operation) (model.Config, error) {
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	ref, p := op.Resource, op.Params
	key := saasintegration.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	spec := saasintegration.DomainChangeSpec{Version: ref.Revision, Active: p.String("saasExpected"), Manifest: p.String("saasManifest"), Domain: p.String("newDomain")}
	candidate, manifest, fingerprint := p.String("saasCandidate"), p.String("newManifest"), p.String("stagedCertificate")
	checkOnly := op.Name == "site.saas-domain-derivation"
	addresses, err := saasOperationAddresses(p)
	if err != nil || !key.Valid() || !spec.Valid() || spec.Active == key.Request || !saasID.MatchString(ref.ID) || ref.Kind != "site" ||
		!saasID.MatchString(candidate) || !saasDigest.MatchString(manifest) || (!checkOnly && !saasDigest.MatchString(fingerprint)) ||
		manifest == spec.Manifest || ref.Config.String("saasManagedRevision") != spec.Active || ref.Config.String("domains") == spec.Domain {
		return nil, errSaaSConflict
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	managedDir, err := safePath(e.Root, filepath.Join("saas-managed", ref.ID))
	if err != nil {
		return nil, err
	}
	managed, err := os.OpenRoot(managedDir)
	if err != nil {
		return nil, err
	}
	defer managed.Close()
	if _, err := managed.Lstat("pending-ingress.json"); !errors.Is(err, os.ErrNotExist) {
		return nil, errSaaSConflict
	}
	owner := saasCandidateOwner{Node: key.Node, Principal: key.Principal, Site: key.Site, Resource: ref.ID}
	var active saasManagedActive
	if err := saasLoad(managed, "active.json", &active); err != nil || active.Owner != owner ||
		active.Version != (saasActivated{Revision: spec.Active, Manifest: spec.Manifest}) || active.ConfigHash != ref.Config.String("configHash") {
		return nil, errSaaSConflict
	}
	verifyOld := func() error {
		bound, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		_, err := e.saasVerifyManagedLive(bound, ref, active, addresses)
		return err
	}
	if err := verifyOld(); err != nil {
		return nil, err
	}
	baseLayout, err := saasLoadLayout(managed, spec.Manifest)
	if err != nil {
		return nil, err
	}
	fileSource, layout, err := e.saasLoadManagedCandidate(ctx, ref, owner, candidate, manifest)
	if err != nil {
		return nil, err
	}
	defer fileSource.Close()
	oldDef, err := saasDomainRuntime(managed, spec.Manifest, baseLayout, key.Site)
	if err != nil {
		return nil, err
	}
	def, err := saasDomainRuntime(fileSource, manifest, layout, key.Site)
	if err != nil {
		return nil, err
	}
	if err := saasVerifyDomainDerivation(ctx, managed, spec.Manifest, baseLayout, layout, oldDef, def, ref.Config.String("domains"), spec.Domain); err != nil {
		if errors.Is(err, errSaaSDomainDerivation) {
			return saasDomainStageResult("blocked", "DOMAIN_CONTENT_CHANGED"), nil
		}
		return nil, err
	}
	if checkOnly {
		return model.Config{"state": "domain_derivation_verified", "request_id": key.Request, "new_domain": spec.Domain,
			"resource_version": spec.Version, "active_revision": spec.Active, "active_manifest_sha256": spec.Manifest, "manifest_sha256": manifest}, ctx.Err()
	}
	dir, err := safePath(e.Root, filepath.Join("saas-domain-changes", ref.ID, key.Request))
	if err != nil {
		return nil, err
	}
	work, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer work.Close()
	var order saasDomainCertificateOrder
	if err := saasLoad(work, "order.json", &order); err != nil || order.Key != key || order.Spec != spec ||
		order.Resource != ref.ID || order.Instance != ref.Config.String("instanceId") || order.OldDomain != ref.Config.String("domains") ||
		order.BaseHash != active.ConfigHash || order.OldCertificate != active.Certificate {
		return nil, errSaaSConflict
	}
	var challenge saasDomainChallengeState
	if err := saasLoad(work, saasDomainChallengeMarker, &challenge); err != nil ||
		challenge.Digest != order.ChallengeDigest || challenge.Phase != "cleared" {
		return nil, errSaaSConflict
	}
	var issued saasCertificateIssued
	proof, err := saasReadCertificateProof(work, spec.Domain)
	if err != nil || saasLoad(work, "issued.json", &issued) != nil || proof != issued || proof.Fingerprint != fingerprint {
		return nil, errSaaSConflict
	}
	want := saasDomainCandidateProof{Order: order, Issued: issued, Candidate: candidate, NewManifest: manifest}
	var previous saasDomainCandidateProof
	if err := saasLoad(work, "candidate.json", &previous); !errors.Is(err, os.ErrNotExist) && (err != nil || previous != want) {
		return nil, errSaaSConflict
	}
	inst, err := e.load(order.Instance)
	if err != nil {
		return nil, err
	}
	if err := e.saasPrivateWebServerProbe(ctx, inst, filepath.Join(fileSource.Name(), "versions", manifest), saasActivated{Revision: key.Request, Manifest: manifest},
		layout, &def, &saasCandidateTLS{Host: spec.Domain, Directory: dir, Fingerprint: fingerprint}); err != nil {
		return nil, err
	}
	if err := verifyOld(); err != nil {
		return nil, err
	}
	if err := saasJSON(work, "candidate.json", want); err != nil {
		return nil, err
	}
	return model.Config{"state": "domain_candidate_verified", "request_id": key.Request, "new_domain": spec.Domain,
		"resource_version": spec.Version, "active_revision": spec.Active, "active_manifest_sha256": spec.Manifest,
		"manifest_sha256": manifest, "certificate_sha256": fingerprint}, ctx.Err()
}
