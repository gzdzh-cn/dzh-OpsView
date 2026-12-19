//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"opsview/internal/dao"
	"opsview/internal/model"
	api "opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
)

func (e *Engine) saasSecondaryForRelease(ctx context.Context, workspace *os.Root, registry saasSecondaryRegistryState,
	version saasActivated, addresses []netip.Addr) (saasSecondarySnapshot, error) {
	if len(registry.Registry.Items) == 0 {
		return saasSecondarySnapshot{}, nil
	}
	layout, err := saasLoadLayout(workspace, version.Manifest)
	if err != nil || layout.Runtime == nil {
		return saasSecondarySnapshot{}, errors.Join(errSaaSConflict, err)
	}
	if err := saasCheckVersion(ctx, workspace, version.Manifest, layout); err != nil {
		return saasSecondarySnapshot{}, err
	}
	return e.saasSecondaryForVerifiedLayout(workspace, registry, version, layout, addresses)
}

func (e *Engine) saasSecondaryForVerifiedLayout(workspace *os.Root, registry saasSecondaryRegistryState,
	version saasActivated, layout saasLayout, addresses []netip.Addr) (saasSecondarySnapshot, error) {
	if len(registry.Registry.Items) == 0 {
		return saasSecondarySnapshot{}, nil
	}
	if layout.Runtime == nil {
		return saasSecondarySnapshot{}, errSaaSConflict
	}
	base := filepath.Join("versions", version.Manifest)
	data, err := saasRead(workspace, filepath.Join(base, "runtime.json"), layout.Runtime.Size)
	if err != nil || saasHash(data) != layout.Runtime.SHA256 {
		return saasSecondarySnapshot{}, errors.Join(errSaaSConflict, err)
	}
	def, err := layout.decodeRuntime(data, registry.Registry.Owner.Site)
	if err != nil {
		return saasSecondarySnapshot{}, err
	}
	return registry.Registry.render(e, layout, filepath.Join(workspace.Name(), base),
		filepath.Join(saasManagedSocketDir(e.Root, registry.Registry.Owner.Resource, version.Manifest), "site.sock"), def, version, addresses)
}

func (e *Engine) saasProbeSecondarySet(ctx context.Context, workspace *os.Root, registry saasSecondaryRegistryState,
	version saasActivated, addresses []netip.Addr) error {
	return e.saasProbeSecondaryPolicy(ctx, workspace, registry, version, addresses, "enabled")
}

func (e *Engine) saasProbeSecondaryPolicy(ctx context.Context, workspace *os.Root, registry saasSecondaryRegistryState,
	version saasActivated, addresses []netip.Addr, mode string) error {
	return e.saasProbeSecondaryPolicyWithPrevious(ctx, workspace, registry, version, addresses, mode, "", "")
}

func (e *Engine) saasProbeSecondaryPolicyWithPrevious(ctx context.Context, workspace *os.Root, registry saasSecondaryRegistryState,
	version saasActivated, addresses []netip.Addr, mode, previous, fingerprint string) error {
	return e.saasProbeSecondaryWithDNS(ctx, workspace, registry, version, addresses, mode, previous, fingerprint, nil)
}

// A public release proof uses each authority's own DNS answers. Local
// health and rollback intentionally keep their pinned probes so loss of
// DNS cannot be mistaken for failed restoration of the old node config.
func (e *Engine) saasProbePublicSecondaries(ctx context.Context, workspace *os.Root, registry saasSecondaryRegistryState,
	version saasActivated, approved []netip.Addr, mode string) error {
	return e.saasProbeSecondaryWithDNS(ctx, workspace, registry, version, approved, mode, "", "", net.DefaultResolver)
}

func (e *Engine) saasProbeSecondaryWithDNS(ctx context.Context, workspace *os.Root, registry saasSecondaryRegistryState,
	version saasActivated, addresses []netip.Addr, mode, previous, fingerprint string, resolver api.IngressDNSLookup) error {
	if len(registry.Registry.Items) == 0 {
		return nil
	}
	layout, err := saasLoadLayout(workspace, version.Manifest)
	if err != nil {
		return err
	}
	result := make(chan error, len(registry.Registry.Items))
	bound, stop := context.WithCancel(ctx)
	defer stop()
	for _, binding := range registry.Registry.Items {
		go func() {
			verified := addresses
			if resolver != nil {
				var err error
				verified, err = api.VerifyIngressDNS(bound, resolver, binding.Domain, addresses)
				if err != nil {
					result <- errors.Join(api.ErrDomainDNS, err)
					return
				}
			}
			if mode != "enabled" {
				target := saasManagedTarget{Domain: binding.Domain, Certificate: binding.Certificate.Fingerprint, Addresses: verified}
				if err := saasProbeRestrictedPolicy(bound, target, version, mode); err != nil {
					result <- err
					return
				}
				// Even when HTTPS is disabled, HTTP must keep this alias's
				// own redirect policy and must not fall through to another vhost.
				if resolver != nil {
					for _, ip := range verified {
						if err := saasProbeSecondaryHTTP(bound, binding.Domain, ip, binding.Redirect); err != nil {
							result <- err
							return
						}
					}
				}
				result <- nil
				return
			}
			var at time.Time
			if binding.Domain == previous && fingerprint != "" && binding.Certificate.Fingerprint == fingerprint {
				dir, err := saasSecondaryCertificateDirectory(e.Root, registry.Registry.Owner.Resource, binding.CertificateRequest)
				if err != nil {
					result <- err
					return
				}
				root, err := os.OpenRoot(dir)
				if err != nil {
					result <- err
					return
				}
				proof, historical, err := saasReadPreviousCertificateProof(root, binding.Domain, fingerprint)
				_ = root.Close()
				if err != nil || proof != binding.Certificate {
					result <- errors.Join(errSaaSConflict, err)
					return
				}
				at = historical
			}
			result <- saasProbeSecondaryIngressAt(bound, registry.Registry.Owner.Site, registry.Registry.Primary, binding.Domain, verified,
				binding.Certificate.Fingerprint, nil, version, layout, binding.Redirect, at)
		}()
	}
	var failed error
	for range registry.Registry.Items {
		if err := <-result; err != nil && failed == nil {
			failed = err
			stop()
		}
	}
	return failed
}

func saasCheckSecondaryGrant(workspace *os.Root, expected []byte, gid int) error {
	grant, err := saasSecondaryReadOptional(workspace, saasruntime.LocalAliasFile, 16<<10)
	if err != nil || !bytes.Equal(grant, expected) || len(grant) != 0 && !saasManagedFile(workspace, saasruntime.LocalAliasFile, gid) {
		return errors.Join(errSaaSConflict, err)
	}
	return nil
}

func saasActivationSecondaryRegistry(workspace *os.Root, owner saasCandidateOwner, domain string) (saasSecondaryRegistryState, error) {
	if _, err := workspace.Lstat(saasSecondaryPending); !errors.Is(err, os.ErrNotExist) {
		return saasSecondaryRegistryState{}, errSaaSConflict
	}
	return saasReadSecondaryRegistry(workspace, owner, domain)
}

func (e *Engine) saasVerifyActiveSecondary(ctx context.Context, ref model.Resource, active saasManagedActive, addresses []netip.Addr, plans []api.SiteAliasPlan, pinned bool) error {
	workspacePath, err := safePath(e.Root, filepath.Join("saas-managed", ref.ID))
	if err != nil {
		return err
	}
	workspace, err := os.OpenRoot(workspacePath)
	if err != nil {
		return err
	}
	defer workspace.Close()
	registry, err := saasActivationSecondaryRegistry(workspace, active.Owner, ref.Config.String("domains"))
	if err != nil || !registry.matchesActivation(plans) {
		return errors.Join(errSaaSConflict, err)
	}
	// The caller already checked every blob in this release under siteMu
	// through saasVerifyManagedLive. The alias uses the same sealed version.
	layout, err := saasLoadLayout(workspace, active.Version.Manifest)
	if err != nil {
		return err
	}
	expected, err := e.saasSecondaryForVerifiedLayout(workspace, registry, active.Version, layout, addresses)
	if err != nil {
		return err
	}
	info, err := workspace.Lstat("policy.json")
	if err != nil || saasCheckSecondaryGrant(workspace, expected.Grant, int(info.Sys().(*syscall.Stat_t).Gid)) != nil {
		return errors.Join(err, errSaaSConflict)
	}
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return err
	}
	defer root.Close()
	data, err := saasRead(root, filepath.Join("instances", ref.Config.String("instanceId"), "conf", "sites", ref.ID+".conf"), 16<<20)
	primary, aliases, splitErr := saasSplitIngress(data)
	if err != nil || splitErr != nil || saasHash(primary) != active.ConfigHash || !bytes.Equal(aliases, expected.Conf) {
		return errors.Join(errSaaSConflict, err, splitErr)
	}
	mode := dao.SitePolicyMode(ref)
	if pinned {
		return e.saasProbeSecondaryPolicy(ctx, workspace, registry, active.Version, addresses, mode)
	}
	return e.saasProbePublicSecondaries(ctx, workspace, registry, active.Version, addresses, mode)
}
