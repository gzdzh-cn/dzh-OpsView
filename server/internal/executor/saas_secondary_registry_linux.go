//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
)

type saasSecondaryBinding struct {
	Domain, CertificateRequest string
	Version                    int
	Redirect                   bool
	Certificate                saasCertificateIssued
}

// The executor's registry describes independent certificates and redirect
// policies for the same site. It contains no user-provided paths. The routes
// and runtime socket are rendered from whichever sealed release is selected.
type saasSecondaryRegistry struct {
	Owner   saasCandidateOwner
	Primary string
	Items   []saasSecondaryBinding
}

func saasSecondaryCertificateDirectory(root, resource, request string) (string, error) {
	if !saasID.MatchString(resource) || !saasID.MatchString(request) {
		return "", errSaaSConflict
	}
	return safePath(root, filepath.Join("sites", resource, "secondary-tls", request))
}

func (s saasSecondaryRegistry) grant() saasruntime.LocalAliases {
	out := saasruntime.LocalAliases{Schema: 1, Site: s.Owner.Site, Primary: s.Primary}
	for _, item := range s.Items {
		out.Domains = append(out.Domains, item.Domain)
	}
	return out
}

func (s saasSecondaryRegistry) valid() bool {
	if !saasID.MatchString(s.Owner.Resource) || !saasID.MatchString(s.Owner.Node) ||
		!saasID.MatchString(s.Owner.Principal) || len(s.Items) > 0 && !s.grant().Valid() {
		return false
	}
	for _, item := range s.Items {
		if !saasID.MatchString(item.CertificateRequest) || !saasDigest.MatchString(item.Certificate.Fingerprint) || item.Version < 1 {
			return false
		}
		start, err := time.Parse(time.RFC3339, item.Certificate.NotBefore)
		end, endErr := time.Parse(time.RFC3339, item.Certificate.NotAfter)
		if err != nil || endErr != nil || !start.Before(end) {
			return false
		}
	}
	return true
}

func (s saasSecondaryRegistry) render(e *Engine, layout saasLayout, base, socket string, def saasruntime.Definition,
	release saasActivated, approved []netip.Addr) (saasSecondarySnapshot, error) {
	return s.renderWithPrevious(e, layout, base, socket, def, release, approved, "", "")
}

func (s saasSecondaryRegistry) renderWithPrevious(e *Engine, layout saasLayout, base, socket string, def saasruntime.Definition,
	release saasActivated, approved []netip.Addr, previous, fingerprint string) (saasSecondarySnapshot, error) {
	if !s.valid() || def.Site != s.Owner.Site || !saasID.MatchString(release.Revision) || !saasDigest.MatchString(release.Manifest) ||
		filepath.Base(base) != release.Manifest {
		return saasSecondarySnapshot{}, errSaaSConflict
	}
	if len(s.Items) == 0 {
		return saasSecondarySnapshot{}, nil
	}
	site, err := e.load(s.Owner.Resource)
	if err != nil || site.Kind != "site" {
		return saasSecondarySnapshot{}, errSaaSConflict
	}
	instance, err := e.load(site.Config.String("instanceId"))
	if err != nil || instance.Kind != "instance" || !model.IsWebServer(instance.Config.String("software")) {
		return saasSecondarySnapshot{}, errSaaSConflict
	}
	var rendered bytes.Buffer
	for _, binding := range s.Items {
		dir, err := saasSecondaryCertificateDirectory(e.Root, s.Owner.Resource, binding.CertificateRequest)
		if err != nil {
			return saasSecondarySnapshot{}, err
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			return saasSecondarySnapshot{}, err
		}
		var actual saasCertificateIssued
		if binding.Domain == previous && fingerprint != "" && binding.Certificate.Fingerprint == fingerprint {
			actual, _, err = saasReadPreviousCertificateProof(root, binding.Domain, fingerprint)
		} else {
			actual, err = saasReadCertificateProof(root, binding.Domain)
		}
		_ = root.Close()
		if err != nil || actual != binding.Certificate {
			return saasSecondarySnapshot{}, errors.Join(errSaaSConflict, err)
		}
		conf, err := layout.managedWebHTTPSConfig(instance, base, binding.Domain, 80, 443, release.Revision, socket, def,
			dir, binding.Redirect, slices.ContainsFunc(approved, netip.Addr.Is6))
		if err != nil {
			return saasSecondarySnapshot{}, err
		}
		rendered.Write(conf)
		if rendered.Len() > 16<<20 {
			return saasSecondarySnapshot{}, errSaaSConflict
		}
	}
	grant, err := json.Marshal(s.grant())
	return saasSecondarySnapshot{Conf: rendered.Bytes(), Grant: grant}, err
}

// Consume only the staged proof of the same order, already removed from
// public HTTP-01 configuration. No bytes from the client enter Nginx or TLS.
func (e *Engine) saasInstallSecondaryCertificate(ref model.Resource, active saasManagedActive, key api.ActivationKey, spec api.SiteAliasChange,
	work, ingress *os.Root, fingerprint string) (saasSecondaryBinding, error) {
	var none saasSecondaryBinding
	var order saasSecondaryCertificateOrder
	var challenge saasDomainChallengeState
	var issued saasCertificateIssued
	var requested string
	if !key.Valid() || !spec.Valid() || spec.Domain == "" || spec.Previous == spec.Domain ||
		saasLoad(work, "secondary-order.json", &order) != nil || order.Change != spec || order.Primary.Key != key ||
		order.Primary.Resource != ref.ID || order.Primary.Instance != ref.Config.String("instanceId") ||
		order.Primary.BaseHash != active.ConfigHash || order.Primary.OldDomain != ref.Config.String("domains") || order.Primary.OldCertificate != active.Certificate ||
		order.Primary.Spec != (api.DomainChangeSpec{Version: spec.Version, Active: spec.Active, Manifest: spec.Manifest, Domain: spec.Domain}) ||
		saasLoad(work, saasDomainChallengeMarker, &challenge) != nil || challenge.Digest != order.Primary.ChallengeDigest || challenge.Phase != "cleared" ||
		saasLoad(work, "acme-request.json", &requested) != nil || requested != key.Request ||
		saasLoad(work, "issued.json", &issued) != nil || issued.Fingerprint != fingerprint {
		return none, errSaaSConflict
	}
	if _, err := ingress.Lstat(saasSecondaryChallengeName(ref.ID)); !errors.Is(err, os.ErrNotExist) {
		return none, errSaaSConflict
	}
	proof, err := saasReadCertificateProof(work, spec.Domain)
	if err != nil || proof != issued {
		return none, errors.Join(errSaaSConflict, err)
	}
	dir, err := saasSecondaryCertificateDirectory(e.Root, ref.ID, key.Request)
	if err != nil {
		return none, err
	}
	if _, err := e.saasInstallIsolatedCertificate(dir, spec.Domain, work, proof); err != nil {
		return none, err
	}
	return saasSecondaryBinding{Domain: spec.Domain, CertificateRequest: key.Request, Certificate: proof, Redirect: spec.RedirectHTTP}, nil
}
