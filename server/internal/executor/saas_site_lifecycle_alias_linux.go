//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
)

func saasLifecycleAliasPlan(p model.Config) ([]api.SiteAliasPlan, error) {
	raw := p["aliasPlan"]
	if raw == nil {
		return nil, nil
	}
	wire, err := json.Marshal(raw)
	var plan api.SiteAliasPlan
	if err != nil || len(wire) > 32<<10 || json.Unmarshal(wire, &plan) != nil {
		return nil, errSaaSConflict
	}
	return []api.SiteAliasPlan{plan}, nil
}

func (s saasSecondaryRegistryState) matchesLifecycle(plans []api.SiteAliasPlan) bool {
	// Unversioned privileged fixtures and legacy tasks can only act on
	// sites without a secondary entry. All machine workers provide a plan.
	if len(plans) == 0 {
		return len(s.Registry.Items) == 0
	}
	return s.matchesActivation(plans)
}

func (s saasSecondaryRegistryState) portableDomainsSHA() (string, error) {
	if len(s.Registry.Items) == 0 {
		return "", nil
	}
	digest, ok := s.portableDomains().Digest()
	if !ok {
		return "", errSaaSConflict
	}
	return digest, nil
}

func (s saasSecondaryRegistryState) portableDomains() api.HandoffDomainManifest {
	manifest := api.HandoffDomainManifest{Schema: 1, Primary: s.Registry.Primary, Generation: s.Generation}
	for _, item := range s.Registry.Items {
		manifest.Domains = append(manifest.Domains, api.HandoffDomainEntry{Domain: item.Domain, Version: item.Version, RedirectHTTP: item.Redirect})
	}
	return manifest
}

func saasArchivedLifecycleAliases(archive *os.Root, receipt saasSiteBackupReceipt, primary string, plans []api.SiteAliasPlan) (saasSecondaryRegistryState, error) {
	b := receipt.Binding
	empty := saasSecondaryRegistryState{Registry: saasSecondaryRegistry{Owner: b.Owner, Primary: primary}}
	if b.SecondaryRegistry == "" {
		// Legacy no-alias archives have no sidecar. Even for empty registries,
		// the generation is checked against the actual tree before activation.
		if len(plans) != 0 && len(plans[0].Bindings) != 0 {
			return empty, errSaaSConflict
		}
		return empty, nil
	}
	raw, err := saasRead(archive, saasSecondaryRegistryFile, 32<<10)
	if err != nil || saasHash(raw) != b.SecondaryRegistry {
		return empty, errors.Join(errSaaSConflict, err)
	}
	aliases, err := saasReadSecondaryRegistry(archive, b.Owner, primary)
	if err != nil || len(aliases.Registry.Items) == 0 || !aliases.matchesLifecycle(plans) {
		return empty, errors.Join(errSaaSConflict, err)
	}
	return aliases, nil
}

// Keep each registered authority reserved but return the same no-store 410
// on both protocols. The entire ingress is changed by one atomic rename.
func (e *Engine) saasLifecycleTombstones(primary saasManagedTarget, addresses []netip.Addr, aliases saasSecondaryRegistryState,
	marker string) ([]byte, []saasManagedTarget, error) {
	canonical, err := saasRecycleConfig(primary, marker)
	if err != nil {
		return nil, nil, err
	}
	targets := []saasManagedTarget{primary}
	var secondary []byte
	for _, item := range aliases.Registry.Items {
		dir, err := saasSecondaryCertificateDirectory(e.Root, aliases.Registry.Owner.Resource, item.CertificateRequest)
		if err != nil {
			return nil, nil, err
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			return nil, nil, err
		}
		actual, err := saasReadCertificateProof(root, item.Domain)
		_ = root.Close()
		if err != nil || actual != item.Certificate {
			return nil, nil, errors.Join(errSaaSConflict, err)
		}
		endpoint := saasManagedTarget{Site: primary.Site, Instance: primary.Instance, Domain: item.Domain,
			CertDir: dir, Certificate: actual.Fingerprint, Addresses: addresses}
		conf, err := saasRecycleConfig(endpoint, marker)
		if err != nil {
			return nil, nil, err
		}
		secondary = append(secondary, conf...)
		targets = append(targets, endpoint)
	}
	conf, err := saasCombineIngress(canonical, secondary)
	return conf, targets, err
}

func saasProbeRecycledSet(ctx context.Context, endpoints []saasManagedTarget, marker string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan error, len(endpoints))
	for _, endpoint := range endpoints {
		go func() { results <- saasProbeRecycled(ctx, endpoint, marker) }()
	}
	var result error
	for range endpoints {
		if err := <-results; err != nil && result == nil {
			result = err
			cancel()
		}
	}
	return result
}

func saasCheckLifecycleTombstone(p model.Config, actual string, required bool) error {
	expected := p.String("saasExpectedTombstone")
	if (required || expected != "") && actual != expected {
		return errSaaSConflict
	}
	return nil
}
