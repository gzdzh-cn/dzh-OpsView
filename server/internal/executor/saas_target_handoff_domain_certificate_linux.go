//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
)

// Order metadata is private and immutable. Staging does not install a
// certificate, change the prepared vhost, or produce an online receipt.
type saasTargetHandoffDomainOrder struct {
	Key                              api.ActivationKey
	Spec                             api.DomainChangeSpec
	Resource, Instance, ConfigHash   string
	Admission, ChallengeDigest, Task string
}

func (e *Engine) saasStageTargetHandoffDomainCertificate(ctx context.Context, op model.Operation, log func(string)) (model.Config, error) {
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	ref, p := op.Resource, op.Params
	key := api.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	domain, contact := p.String("domain"), p.String("acmeContact")
	if !api.ValidACMEContact(contact) || !saasID.MatchString(p.String("saasDomainCertTask")) {
		return nil, errSaaSConflict
	}
	base, err := e.saasTargetHandoffCertificateBase(ctx, op, key)
	if err != nil || !slices.Contains(base.Admission.Domains.Names(), domain) {
		return nil, errSaaSConflict
	}
	admission, digest, approved, stored, inst := base.Admission, base.Digest, base.Addresses, base.Site, base.Instance
	iid := inst.ID

	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	ingress, err := root.OpenRoot(filepath.Join("instances", iid, "conf", "sites"))
	if err != nil {
		return nil, err
	}
	defer ingress.Close()
	provePrepared := func() error {
		check, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		currentProof, keyErr := e.saasVerifyTargetDomainAdmission(check, op)
		cfg, err := saasRead(ingress, ref.ID+".conf", 1<<20)
		if keyErr != nil || currentProof.String("verified_admission_sha256") != digest || err != nil ||
			stored.Config.String("configHash") != saasHash(cfg) ||
			probeSaaSWebConfig(check, inst, cfg) != nil || probeSaaSDisabled(check, inst, admission.Domains.Primary) != nil {
			return errSaaSConflict
		}
		return check.Err()
	}
	if err := provePrepared(); err != nil {
		return nil, err
	}
	spec := api.DomainChangeSpec{Version: ref.Revision, Active: admission.Claim().Release, Manifest: admission.Release, Domain: domain}
	if !spec.Valid() {
		return nil, errSaaSConflict
	}
	id := saasHash([]byte(domain))
	kindRoot := saasTargetDomainCertificateRoot
	resourceDir := filepath.Join(kindRoot, ref.ID)
	requestDir := filepath.Join(resourceDir, key.Request)
	workspacePath := filepath.Join(requestDir, id)
	for _, dir := range []string{kindRoot, resourceDir, requestDir, workspacePath} {
		if err := saasMkdir(root, dir, 0700); err != nil {
			return nil, err
		}
	}
	work, err := root.OpenRoot(workspacePath)
	if err != nil {
		return nil, err
	}
	defer work.Close()
	challengeParent := filepath.Join("sites", ref.ID, "acme")
	challengeName := ""
	challengeDigest := stored.Config.String("configHash")
	var conf []byte
	primary := domain == admission.Domains.Primary
	if !primary {
		challengeParent = filepath.Join(challengeParent, "target-"+key.Request+"-"+id[:16])
		challengeName = "saas-target-challenge-" + ref.ID + ".conf"
	}
	challengeDir, err := safePath(e.Root, filepath.Join(challengeParent, ".well-known", "acme-challenge"))
	if err != nil {
		return nil, err
	}
	if !primary {
		conf, err = saasDomainChallengeConfig(inst, spec, challengeDir, slices.ContainsFunc(approved, netip.Addr.Is6))
		if err != nil {
			return nil, err
		}
		challengeDigest = saasHash(conf)
	}
	order := saasTargetHandoffDomainOrder{Key: key, Spec: spec, Resource: ref.ID, Instance: iid, ConfigHash: stored.Config.String("configHash"),
		Admission: digest, ChallengeDigest: challengeDigest, Task: p.String("saasDomainCertTask")}
	var previous saasTargetHandoffDomainOrder
	if err := saasLoad(work, "handoff-order.json", &previous); errors.Is(err, os.ErrNotExist) {
		if !primary {
			if _, err := ingress.Lstat(challengeName); !errors.Is(err, os.ErrNotExist) {
				return nil, errSaaSConflict
			}
		}
		if err := saasJSON(work, "handoff-order.json", order); err != nil {
			return nil, err
		}
	} else if err != nil || previous != order {
		return nil, errSaaSConflict
	}
	var out model.Config
	if primary {
		out, err = e.saasIssueDomainCertificate(ctx, root, work, ref, key, spec, approved, contact, challengeParent, challengeDir,
			func(context.Context, bool) error { return nil }, provePrepared, log)
	} else {
		out, err = e.saasIssueTemporaryDomainCertificate(ctx, root, work, ingress, inst, ref, key, spec,
			approved, contact, challengeName, conf, challengeParent, challengeDir, provePrepared, log)
	}
	if err == nil && out.String("state") == "certificate_staged" {
		out["admission_sha256"] = digest
	}
	return out, err
}

type saasTargetDomainCertificateBase struct {
	Admission      api.TargetHandoffDomainAdmission
	Digest         string
	Addresses      []netip.Addr
	Site, Instance model.Resource
}

func (e *Engine) saasTargetHandoffCertificateBase(ctx context.Context, op model.Operation, key api.ActivationKey) (saasTargetDomainCertificateBase, error) {
	ref, p := op.Resource, op.Params
	iid := ref.Config.String("instanceId")
	var admission api.TargetHandoffDomainAdmission
	raw, err := json.Marshal(p["saasAdmission"])
	if err != nil || len(raw) > 20<<10 || json.Unmarshal(raw, &admission) != nil || !admission.Valid(key) ||
		!saasID.MatchString(ref.ID) || !saasID.MatchString(iid) ||
		ref.Kind != "site" || ref.Status != "stopped" || ref.Config.String("domains") != admission.Domains.Primary ||
		!ref.Config.Bool("disabled") || ref.Config.Bool("tls") {
		return saasTargetDomainCertificateBase{}, errSaaSConflict
	}
	approved, err := saasOperationAddresses(p)
	if err != nil {
		return saasTargetDomainCertificateBase{}, errSaaSConflict
	}
	digest, _ := admission.Digest(key)
	group := strings.Join(admission.Domains.Names(), " ")
	owner := saasPreparedOwnerDigest(key.Node, key.Principal, key.Site, ref.ID)
	stored, err := e.load(ref.ID)
	if err != nil || owner == "" || ref.Revision < 2 || stored.Status != "stopped" || stored.Kind != "site" ||
		!stored.Config.Bool("disabled") || stored.Config.Bool("tls") || stored.Config.String("type") != "static" ||
		stored.Config.String("saasManagedRevision") != "" || stored.Config.String("domains") != admission.Domains.Primary ||
		stored.Config.String("instanceId") != iid || stored.Config.String("saasPrepareDomainGroup") != group ||
		stored.Config.String("expiresAt") != admission.SiteExpiresAt || ref.Config.String("expiresAt") != admission.SiteExpiresAt ||
		stored.Config.String("saasPrepareAdmissionSHA") != digest || stored.Config.String("saasPrepareOwner") != owner ||
		stored.Config.String("configHash") != ref.Config.String("configHash") || stored.Config.Bool("expirySuspended") ||
		siteExpired(stored, time.Now()) || saasIncompatibleSiteSettings(stored.Config) {
		return saasTargetDomainCertificateBase{}, errSaaSConflict
	}
	inst, err := e.load(iid)
	if err != nil || inst.Kind != "instance" || !model.IsWebServer(inst.Config.String("software")) ||
		inst.Config.String("mode") != "native" || inst.Config.Int("port") != 80 || inst.Config.Bool("installationIncomplete") {
		return saasTargetDomainCertificateBase{}, errSaaSConflict
	}
	for _, name := range admission.Domains.Names() {
		if err := e.checkPreparedDomainAuthority(inst, name, ref.ID); err != nil {
			return saasTargetDomainCertificateBase{}, err
		}
	}
	proof, err := e.saasVerifyTargetDomainAdmission(ctx, op)
	if err != nil || proof.String("verified_admission_sha256") != digest {
		return saasTargetDomainCertificateBase{}, errSaaSConflict
	}

	return saasTargetDomainCertificateBase{Admission: admission, Digest: digest, Addresses: approved, Site: stored, Instance: inst}, nil
}
