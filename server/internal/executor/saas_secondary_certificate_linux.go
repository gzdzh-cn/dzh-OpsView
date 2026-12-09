//go:build linux

package executor

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"opsview/internal/logic"
	"opsview/internal/model"
	api "opsview/internal/saasintegration"
)

type saasSecondaryCertificateOrder struct {
	Primary saasDomainCertificateOrder
	Change  api.SiteAliasChange
}

func saasSecondaryChallengeName(resource string) string {
	return "saas-secondary-challenge-" + resource + ".conf"
}

func saasSecondaryOrderPath(resource, request string) string {
	return filepath.Join("saas-secondary-changes", resource, request)
}

// Stage a fresh secondary-domain leaf. The existing host has its own leaf
// and config, and retains them until a later independently verified cutover.
func (e *Engine) saasStageSecondaryCertificate(ctx context.Context, op model.Operation, log func(string)) (model.Config, error) {
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	return e.saasStageSecondaryCertificateLocked(ctx, op, log)
}

func (e *Engine) saasStageSecondaryCertificateLocked(ctx context.Context, op model.Operation, log func(string)) (model.Config, error) {
	ref, p := op.Resource, op.Params
	key := api.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	change := api.SiteAliasChange{Version: ref.Revision, Active: p.String("saasExpected"), Manifest: p.String("saasManifest"),
		Previous: p.String("oldAlias"), Domain: p.String("newAlias"), BindingVersion: p.Int("bindingVersion"), RedirectHTTP: p.Bool("aliasRedirectHTTPS")}
	primary, instance, contact := ref.Config.String("domains"), ref.Config.String("instanceId"), p.String("acmeContact")
	spec := api.DomainChangeSpec{Version: change.Version, Active: change.Active, Manifest: change.Manifest, Domain: change.Domain}
	primarySpec := spec
	primarySpec.Domain = primary
	approved, err := saasOperationAddresses(p)
	if err != nil || !key.Valid() || !change.Valid() || !spec.Valid() || !primarySpec.Valid() || key.Request == spec.Active ||
		!saasID.MatchString(ref.ID) || !saasID.MatchString(instance) || !saasDigest.MatchString(ref.Config.String("configHash")) ||
		ref.Kind != "site" || ref.Status != "ready" || ref.Config.String("saasManagedRevision") != spec.Active ||
		primary == spec.Domain || primary == change.Previous || spec.Domain == change.Previous || !api.ValidACMEContact(contact) {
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
	managedPath, err := safePath(e.Root, filepath.Join("saas-managed", ref.ID))
	if err != nil {
		return nil, err
	}
	managed, err := os.OpenRoot(managedPath)
	if err != nil {
		return nil, err
	}
	defer managed.Close()

	owner := saasCandidateOwner{Node: key.Node, Principal: key.Principal, Site: key.Site, Resource: ref.ID}
	active, err := saasSecondaryPrimaryBaseline(managed, ref, owner, spec)
	if err != nil {
		return nil, err
	}
	provePrimary := func() error {
		bound, stop := context.WithTimeout(ctx, 8*time.Second)
		defer stop()
		_, err := e.saasVerifyManagedLive(bound, ref, active, approved)
		return err
	}
	if err := provePrimary(); err != nil {
		return nil, err
	}
	inst, err := e.load(instance)
	if err != nil {
		return nil, err
	}
	for _, site := range e.states() {
		if site.Kind == "site" {
			if taken, valid := logic.SaaSAuthorityTaken(site.Config, 80, spec.Domain); taken || !valid {
				return saasDomainStageResult("blocked", "DOMAIN_CONFLICT"), nil
			}
		}
	}

	workRel := saasSecondaryOrderPath(ref.ID, key.Request)
	for _, dir := range []string{"saas-secondary-changes", filepath.Dir(workRel), workRel} {
		if err := saasMkdir(root, dir, 0700); err != nil {
			return nil, err
		}
	}
	work, err := root.OpenRoot(workRel)
	if err != nil {
		return nil, err
	}
	defer work.Close()
	challengeParent := filepath.Join("sites", ref.ID, "acme", "secondary-"+key.Request)
	challengeDir, err := safePath(e.Root, filepath.Join(challengeParent, ".well-known", "acme-challenge"))
	if err != nil {
		return nil, err
	}
	conf, err := saasDomainChallengeConfig(inst, spec, challengeDir, slices.ContainsFunc(approved, netip.Addr.Is6))
	if err != nil {
		return nil, err
	}
	ingressPath, err := safePath(e.Root, filepath.Join("instances", instance, "conf", "sites"))
	if err != nil {
		return nil, err
	}
	ingress, err := os.OpenRoot(ingressPath)
	if err != nil {
		return nil, err
	}
	defer ingress.Close()
	name := saasSecondaryChallengeName(ref.ID)
	order := saasSecondaryCertificateOrder{
		Primary: saasDomainCertificateOrder{Key: key, Spec: spec, Resource: ref.ID, Instance: instance,
			BaseHash: active.ConfigHash, OldDomain: primary, OldCertificate: active.Certificate, ChallengeDigest: saasHash(conf)},
		Change: change,
	}
	var original saasSecondaryCertificateOrder
	if err := saasLoad(work, "secondary-order.json", &original); errors.Is(err, os.ErrNotExist) {
		if _, err := ingress.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return nil, errSaaSConflict
		}
		if err := saasJSON(work, "secondary-order.json", order); err != nil {
			return nil, err
		}
	} else if err != nil || original != order {
		return nil, errSaaSConflict
	}
	return e.saasIssueTemporaryDomainCertificate(ctx, root, work, ingress, inst, ref, key, spec, approved,
		contact, name, conf, challengeParent, challengeDir, provePrimary, log)
}

func saasSecondaryPrimaryBaseline(managed *os.Root, ref model.Resource, owner saasCandidateOwner, spec api.DomainChangeSpec) (saasManagedActive, error) {
	if _, err := managed.Lstat(saasSecondaryPending); !errors.Is(err, os.ErrNotExist) {
		return saasManagedActive{}, errSaaSConflict
	}
	return saasReadSecondaryPrimaryBaseline(managed, ref, owner, spec)
}

func saasReadSecondaryPrimaryBaseline(managed *os.Root, ref model.Resource, owner saasCandidateOwner, spec api.DomainChangeSpec) (saasManagedActive, error) {
	var active saasManagedActive
	var savedOwner saasCandidateOwner
	if _, err := managed.Lstat("pending-ingress.json"); !errors.Is(err, os.ErrNotExist) {
		return active, errSaaSConflict
	}
	if err := saasLoad(managed, "owner.json", &savedOwner); err != nil || savedOwner != owner {
		return active, errSaaSConflict
	}
	if err := saasLoad(managed, "active.json", &active); err != nil || active.Owner != owner ||
		active.Version != (saasActivated{Revision: spec.Active, Manifest: spec.Manifest}) ||
		active.ConfigHash != ref.Config.String("configHash") || !saasDigest.MatchString(active.Certificate) ||
		(active.Domain != "" && active.Domain != ref.Config.String("domains")) {
		return saasManagedActive{}, errSaaSConflict
	}
	return active, nil
}
