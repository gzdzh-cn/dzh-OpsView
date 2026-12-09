package executor

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"opsview/internal/dao"
	"opsview/internal/logic"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

type saasManagedTarget struct {
	Site, Instance  model.Resource
	Domain, CertDir string
	Certificate     string
	Addresses       []netip.Addr
	HistoricalTLS   time.Time
}

// saasResolveManagedTarget is read-only. Call it with the exact resource
// version from the durable task and node addresses from operator configuration,
// never a URL or an address provided by the task submitter. A private
// candidate proof or sealed archive is still required separately.
func (e *Engine) saasResolveManagedTarget(ctx context.Context, site model.Resource, approved []netip.Addr, dns saasintegration.IngressDNSLookup, roots *x509.CertPool) (saasManagedTarget, error) {
	return e.saasResolveManagedTargetWithExpiry(ctx, site, approved, dns, roots, false)
}

func (e *Engine) saasResolveManagedTargetWithExpiry(ctx context.Context, site model.Resource, approved []netip.Addr, dns saasintegration.IngressDNSLookup, roots *x509.CertPool, allowExpired bool) (saasManagedTarget, error) {
	return e.saasResolveManagedTargetWithCertificate(ctx, site, approved, dns, roots, allowExpired, "")
}

func (e *Engine) saasResolveManagedTargetWithCertificate(ctx context.Context, site model.Resource, approved []netip.Addr, dns saasintegration.IngressDNSLookup, roots *x509.CertPool, allowExpired bool, previousCertificate string) (saasManagedTarget, error) {
	return e.saasResolveManagedIngress(ctx, site, approved, dns, roots, allowExpired, previousCertificate, false)
}

// A fenced source can be probed directly after DNS points at the target.
// Only its registered addresses are used, and the lifecycle executor must
// still prove the site's exact recycled ingress and work on a suspended site.
func (e *Engine) saasResolveHandoffSourceTarget(ctx context.Context, site model.Resource, approved []netip.Addr) (saasManagedTarget, error) {
	if dao.SitePolicyMode(site) != "disabled" || saasintegration.ValidateActivationAddresses(approved) != nil {
		return saasManagedTarget{}, errSaaSConflict
	}
	return e.saasResolveManagedIngress(ctx, site, approved, nil, nil, true, "", true)
}

func (e *Engine) saasResolveManagedIngress(ctx context.Context, site model.Resource, approved []netip.Addr, dns saasintegration.IngressDNSLookup, roots *x509.CertPool, allowExpired bool, previousCertificate string, pinnedSource bool) (saasManagedTarget, error) {
	var target saasManagedTarget
	if site.Kind != "site" || site.Revision < 1 || !saasID.MatchString(site.ID) || !saasDigest.MatchString(site.Config.String("configHash")) || !site.Config.Bool("tls") {
		return target, errors.New("managed site is not ready for HTTPS")
	}
	now := time.Now()
	if site.Config.Bool("expirySuspended") || !allowExpired && siteExpired(site, now) {
		return target, errors.New("managed site expired")
	}
	stored, err := e.load(site.ID)
	if err != nil || stored.Kind != "site" || stored.Config.String("type") != "static" || stored.Config.String("instanceId") != site.Config.String("instanceId") ||
		stored.Config.String("configHash") != site.Config.String("configHash") || stored.Config.String("domains") != site.Config.String("domains") ||
		stored.Config.String("expiresAt") != site.Config.String("expiresAt") || stored.Config.Bool("tls") != site.Config.Bool("tls") ||
		stored.Config.String("saasDomainCertificateRequest") != site.Config.String("saasDomainCertificateRequest") ||
		stored.Config.Bool("disabled") != site.Config.Bool("disabled") || stored.Config.Bool("expirySuspended") != site.Config.Bool("expirySuspended") {
		return target, errSaaSConflict
	}
	if saasIncompatibleSiteSettings(stored.Config) {
		return target, errors.New("existing site configuration requires an explicit equivalent managed policy")
	}
	id := stored.Config.String("instanceId")
	if !saasID.MatchString(id) {
		return target, errSaaSConflict
	}
	instance, err := e.load(id)
	if err != nil || instance.ID != id || !e.saasManagedWebReady(ctx, instance) {
		return target, errors.New("native HTTPS ingress is not available")
	}
	bindings, err := logic.SiteBindings(stored.Config, 80)
	if err != nil || len(bindings) != 1 || bindings[0].Directory != "" || bindings[0].Port != 80 || !logic.Domain.MatchString(bindings[0].Host) ||
		bindings[0].Host != stored.Config.String("domains") {
		return target, errors.New("managed release requires a single confirmed primary domain")
	}
	for _, existing := range e.states() {
		if existing.Kind != "site" || existing.ID == stored.ID {
			continue
		}
		conflict, valid := logic.SaaSAuthorityTaken(existing.Config, 80, bindings[0].Host)
		if !valid || conflict {
			return target, errors.New("primary domain conflict or uncertain site inventory")
		}
	}
	certDir, err := saasManagedCertificateDirectory(e.Root, site)
	if err != nil || !saasConfigRoot.MatchString(certDir) {
		return target, errSaaSConflict
	}
	certRoot, err := os.OpenRoot(certDir)
	if err != nil {
		return target, errors.New("site certificate directory is not installed")
	}
	defer certRoot.Close()
	remaining := 5 * time.Minute
	if previousCertificate != "" {
		remaining = 0
	}
	fingerprint, err := saasVerifyInstalledCertificateAtLeast(certRoot, bindings[0].Host, roots, now, remaining)
	if err != nil && previousCertificate != "" {
		historic, clockErr := saasPreviousCertificateTime(certRoot, previousCertificate, now)
		if clockErr == nil && !historic.IsZero() {
			fingerprint, err = saasVerifyInstalledCertificateAtLeast(certRoot, bindings[0].Host, roots, historic, 0)
			if err == nil && fingerprint != previousCertificate {
				return target, errSaaSConflict
			}
		}
	}
	if err != nil {
		return target, err
	}
	resolved := slices.Clone(approved)
	if !pinnedSource {
		resolved, err = saasintegration.VerifyIngressDNS(ctx, dns, bindings[0].Host, approved)
		if err != nil {
			return target, err
		}
	} else {
		for i := range resolved {
			resolved[i] = resolved[i].Unmap()
		}
	}
	return saasManagedTarget{Site: stored, Instance: instance, Domain: bindings[0].Host, CertDir: certDir, Certificate: fingerprint, Addresses: resolved}, nil
}

// A domain change keeps its certificate and challenge directory separate.
// The old ingress can still reload with the old bundle before the switch.
func saasManagedCertificateDirectory(root string, site model.Resource) (string, error) {
	if site.Kind != "site" || !saasID.MatchString(site.ID) {
		return "", errSaaSConflict
	}
	dir := filepath.Join("sites", site.ID)
	if request := site.Config.String("saasDomainCertificateRequest"); request != "" {
		if !saasID.MatchString(request) || !saasID.MatchString(site.Config.String("saasManagedRevision")) {
			return "", errSaaSConflict
		}
		dir = filepath.Join(dir, "domain-tls", request)
	}
	return safePath(root, dir)
}

// Managed ingress uses a separate renderer. The ordinary site renderer's
// security and traffic directives must not disappear merely because its site
// was manually enrolled. Until a setting has an equivalent, fail closed.
func saasIncompatibleSiteSettings(cfg model.Config) bool {
	for _, flag := range []string{"clientAuthEnabled", "maintenance", "expirySuspended", "accessLogDisabled", "securityHeaders", "denyFrames", "limitEnabled",
		"gzipEnabled", "hotlinkEnabled", "cacheEnabled", "corsEnabled"} {
		if active, ok := cfg[flag]; ok && active != nil && active != false {
			return true
		}
	}
	for _, field := range []string{"advanced", "subdirectoryBindings", "redirectRules", "redirects", "basicAuth", "proxyRoutes", "accessCredentials",
		"accessRules", "denyPaths", "denyExtensions", "denyAddresses", "allowAddresses", "responseHeaders", "redirect404Target"} {
		value, err := json.Marshal(cfg[field])
		if err != nil {
			return true
		}
		switch string(value) {
		case `null`, `[]`, `{}`, `""`, `"[]"`, `"{}"`:
		default:
			return true
		}
	}
	return false
}

func (e *Engine) saasManagedWebReady(ctx context.Context, instance model.Resource) bool {
	if instance.Kind != "instance" || instance.Config.String("mode") != "native" ||
		instance.Config.Int("port") != 80 || instance.Config.Bool("installationIncomplete") {
		return false
	}
	switch instance.Config.String("software") {
	case "nginx":
		return e.saasNginxAuthRequest(ctx, instance)
	case "caddy":
		check, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
		defer cancel()
		return probeCaddyRuntime(check, instance) == nil
	default:
		return false
	}
}
