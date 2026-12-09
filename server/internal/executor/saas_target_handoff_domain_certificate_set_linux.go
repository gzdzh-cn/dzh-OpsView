//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
)

// Verify the whole staged set against current certificates and the live
// disabled baseline. This check neither installs bytes nor accepts traffic.
func (e *Engine) saasCheckTargetHandoffCertificateSet(ctx context.Context, op model.Operation) (model.Config, error) {
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	base, root, key, set, digest, err := e.saasTargetHandoffCertificateInputs(ctx, op)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	config := filepath.Join("instances", base.Instance.ID, "conf", "sites")
	if _, err := root.Lstat(filepath.Join(config, "saas-target-challenge-"+base.Site.ID+".conf")); !errors.Is(err, os.ErrNotExist) {
		return nil, errSaaSConflict
	}
	cfg, err := saasRead(root, filepath.Join(config, base.Site.ID+".conf"), 1<<20)
	if err != nil || base.Site.Config.String("configHash") != saasHash(cfg) ||
		!api.ConfirmTargetHandoffDomainDNS(ctx, base.Admission.Domains, base.Addresses) ||
		probeSaaSWebConfig(ctx, base.Instance, cfg) != nil || probeSaaSDisabled(ctx, base.Instance, base.Admission.Domains.Primary) != nil {
		return nil, errSaaSConflict
	}
	for _, member := range set.Members {
		if err := verifyTargetHandoffStagedCertificate(root, key, base, set.Version, member); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return model.Config{"verified_certificate_set_sha256": digest}, nil
}

func (e *Engine) saasTargetHandoffCertificateInputs(ctx context.Context, op model.Operation) (saasTargetDomainCertificateBase, *os.Root, api.ActivationKey, api.TargetHandoffDomainCertificateSet, string, error) {
	p := op.Params
	key := api.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	base, err := e.saasTargetHandoffCertificateBase(ctx, op, key)
	var set api.TargetHandoffDomainCertificateSet
	if err != nil {
		return base, nil, key, set, "", err
	}
	raw, err := json.Marshal(p["saasDomainCertificates"])
	if err != nil || len(raw) > 24<<10 || json.Unmarshal(raw, &set) != nil || set.Version != op.Resource.Revision {
		return base, nil, key, set, "", errSaaSConflict
	}
	digest, ok := set.Digest(key, base.Admission, time.Now())
	if !ok {
		return base, nil, key, set, "", errSaaSConflict
	}
	root, err := os.OpenRoot(e.Root)
	return base, root, key, set, digest, err
}

func verifyTargetHandoffStagedCertificate(root *os.Root, key api.ActivationKey, base saasTargetDomainCertificateBase,
	version int, member api.TargetHandoffDomainCertificateProof) error {
	dir := filepath.Join(saasTargetDomainCertificateRoot, base.Site.ID, key.Request, saasHash([]byte(member.Domain)))
	if _, err := safePath(root.Name(), dir); err != nil {
		return err
	}
	orderRoot, err := root.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer orderRoot.Close()
	var order saasTargetHandoffDomainOrder
	var issued saasCertificateIssued
	var request string
	spec := api.DomainChangeSpec{Version: version, Active: base.Admission.Claim().Release, Manifest: base.Admission.Release, Domain: member.Domain}
	if saasLoad(orderRoot, "handoff-order.json", &order) != nil ||
		order.Key != key || order.Spec != spec || order.Resource != base.Site.ID || order.Instance != base.Instance.ID ||
		order.ConfigHash != base.Site.Config.String("configHash") || order.Admission != base.Digest || order.Task != member.Task ||
		saasLoad(orderRoot, "acme-request.json", &request) != nil || request != key.Request ||
		saasLoad(orderRoot, "issued.json", &issued) != nil || issued.Fingerprint != member.Leaf || issued.NotAfter != member.Expiry {
		return errSaaSConflict
	}
	proof, err := saasReadCertificateProof(orderRoot, member.Domain)
	if err != nil || proof != issued {
		return errSaaSConflict
	}
	return nil
}
