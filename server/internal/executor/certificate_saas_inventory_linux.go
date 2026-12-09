//go:build linux

package executor

import (
	"errors"
	"os"
	"path/filepath"
	"slices"

	"opsview/internal/model"
	"opsview/internal/security"
)

// Use only certificate paths recorded by the committed alias registry. Staged
// orders and unfinished ingress switches do not describe deployed certificates.
func (e *Engine) scanSaaSSecondaryCertificates(site model.Resource) error {
	workspace, err := safePath(e.Root, filepath.Join("saas-managed", site.ID))
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(workspace)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	var active saasManagedActive
	if err := saasLoad(root, "active.json", &active); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if active.Owner.Resource != site.ID || active.ConfigHash != site.Config.String("configHash") ||
		active.Version.Revision != site.Config.String("saasManagedRevision") {
		return nil
	}
	if _, err := root.Lstat(saasSecondaryPending); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	registry, err := saasActivationSecondaryRegistry(root, active.Owner, site.Config.String("domains"))
	if err != nil {
		return err
	}
	var current []string
	for _, binding := range registry.Registry.Items {
		base, err := saasSecondaryCertificateDirectory(e.Root, site.ID, binding.CertificateRequest)
		if err != nil {
			return err
		}
		cert, key, err := readSiteCertificate(base)
		if err != nil {
			return err
		}
		record := libraryCertificate{ID: security.Hash("saas-alias:" + site.ID + ":" + binding.Domain)[:32], Source: "letsencrypt", Owner: site.ID, SaaSAlias: binding.Domain}
		if err := e.saveRestrictedCertificate(record, cert, key, binding.Certificate.Fingerprint); err != nil {
			return err
		}
		current = append(current, record.ID)
	}
	return e.removeStaleSaaSAliases(site.ID, current)
}

func (e *Engine) removeStaleSaaSAliases(owner string, current []string) error {
	ids, err := e.certificateIDs("library")
	if err != nil {
		return err
	}
	for _, id := range ids {
		if slices.Contains(current, id) {
			continue
		}
		var row libraryCertificate
		if err := e.readCertificateRecord("library", id, &row); err != nil {
			return err
		}
		if row.Owner == owner && row.SaaSAlias != "" {
			if err := os.Remove(e.certificatePath("library", id)); err != nil {
				return err
			}
		}
	}
	return nil
}
