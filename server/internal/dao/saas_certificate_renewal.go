package dao

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

const saasRenewCertificateOperation = "site.saas-certificate-renewal"

func certificateOperation(renew bool) string {
	if renew {
		return saasRenewCertificateOperation
	}
	return saasCertificateOperation
}

func (s *Store) migrateV11() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, name := range []string{"installed_revision", "previous_sha256", "leaf_sha256"} {
		var exists bool
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM pragma_table_info('saas_certificates') WHERE name=?)", name).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			if _, err := tx.Exec("ALTER TABLE saas_certificates ADD COLUMN " + name + " TEXT NOT NULL DEFAULT ''"); err != nil {
				return err
			}
		}
	}
	if _, err := tx.Exec("PRAGMA user_version=11"); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) migrateV12() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, name := range []string{"import_digest", "import_envelope"} {
		var exists bool
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM pragma_table_info('saas_certificates') WHERE name=?)", name).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			if _, err := tx.Exec("ALTER TABLE saas_certificates ADD COLUMN " + name + " TEXT NOT NULL DEFAULT ''"); err != nil {
				return err
			}
		}
	}
	if _, err := tx.Exec("PRAGMA user_version=12"); err != nil {
		return err
	}
	return tx.Commit()
}

func certificateKindMatches(out saasintegration.CertificateReceipt, live, imported bool) bool {
	return (out.Installed != "") == live && (out.ImportDigest != "") == imported
}

// Only the authorized worker reads the encrypted pair; never add it to a
// Task, audit record, resource config or status response.
func (s *Store) SaaSCertificateImportInput(ctx context.Context, task string, spec saasintegration.CertificateSpec, digest string) (saasintegration.CertificateSpec, error) {
	var envelope string
	err := s.DB.QueryRowContext(ctx, `SELECT c.import_envelope FROM saas_certificates c JOIN tasks t ON t.id=c.task_id
 WHERE c.task_id=? AND c.import_digest=? AND c.started=1 AND c.result_version=0 AND t.state='running' AND t.operation=?`,
		task, digest, saasRenewCertificateOperation).Scan(&envelope)
	if err != nil {
		return saasintegration.CertificateSpec{}, err
	}
	var input saasintegration.CertificateSpec
	if s.decode(envelope, &input) != nil || !input.ValidForScope(saasintegration.ImportCertificateScope) ||
		input.ImportDigest() != digest || spec.Version != input.Version || spec.Installed != input.Installed || spec.PreviousSHA != input.PreviousSHA {
		return saasintegration.CertificateSpec{}, saasintegration.ErrActivationConflict
	}
	return input, nil
}

func certificateRenewalPending(ctx context.Context, q queryRower, resource string) (bool, error) {
	var exists bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_certificates c LEFT JOIN tasks t ON t.id=c.task_id
 WHERE c.resource_id=? AND c.installed_revision<>'' AND c.result_version=0 AND
 (t.id IS NULL OR t.state IN ('queued','running','interrupted') OR t.state='cancelled' AND c.started=1))`, resource).Scan(&exists)
	return exists, err
}

func activationPending(ctx context.Context, q queryRower, resource string) (bool, error) {
	var exists bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_activations a LEFT JOIN tasks t ON t.id=a.task_id
 WHERE a.resource_id=? AND a.result_version=0 AND
 (t.id IS NULL OR t.state IN ('queued','running','interrupted') OR t.state='cancelled' AND a.started=1)
 UNION ALL SELECT 1 FROM saas_site_alias_requests WHERE resource_id=? AND state IN ('reserved','started'))`, resource, resource).Scan(&exists)
	return exists, err
}

func certificateReceiptSpec(out saasintegration.CertificateReceipt) saasintegration.CertificateSpec {
	return saasintegration.CertificateSpec{Version: out.BaselineVersion, Installed: out.Installed, PreviousSHA: out.PreviousSHA}
}

func (s *Store) certificateTaskResource(ctx context.Context, q queryRower, key saasintegration.ActivationKey, resource string, spec saasintegration.CertificateSpec, imported bool) (model.Resource, string, error) {
	if err := fenceSaaSReleaseReclaim(ctx, q, resource, ""); err != nil {
		return model.Resource{}, "", err
	}
	if spec.Installed == "" {
		site, err := s.preparedCertificateResource(ctx, q, key, resource, spec.Version)
		return site, "", err
	}
	site, err := s.activationResource(ctx, q, resource)
	if err != nil {
		return site, "", errors.Join(saasintegration.ErrActivationConflict, err)
	}
	leaf := site.Config.String("saasTLSFingerprint")
	provider := site.Config.String("certificateProvider")
	if site.Kind != "site" || site.Status != "ready" || site.Revision != spec.Version || !site.Config.Bool("tls") ||
		site.Config.Bool("disabled") || site.Config.String("type") != "static" || (provider != "acme" && !(imported && provider == "uploaded")) ||
		site.Config.String("saasManagedRevision") != spec.Installed || !activationDigest.MatchString(site.Config.String("configHash")) ||
		leaf != "" && leaf != spec.PreviousSHA {
		return site, "", saasintegration.ErrActivationConflict
	}
	active := key
	active.Request = spec.Installed
	observed, bound, _, err := readActivation(ctx, q, active)
	if err != nil || bound != resource || observed.State != "recorded" || observed.ResourceVersion != site.Revision || !activationDigest.MatchString(observed.Manifest) {
		return site, "", saasintegration.ErrActivationConflict
	}
	aPending, err := activationPending(ctx, q, resource)
	if err != nil {
		return site, "", err
	}
	pPending, err := sitePolicyPending(ctx, q, resource)
	if err != nil {
		return site, "", err
	}
	if aPending || pPending {
		return site, "", saasintegration.ErrActivationBusy
	}
	return site, observed.Manifest, nil
}

func sameSaaSCertificateTask(op model.Operation, current model.Resource, spec saasintegration.CertificateSpec, manifest string, key saasintegration.ActivationKey, importDigest string) bool {
	p := op.Params
	if op.Name != certificateOperation(spec.Installed != "") || op.Resource.ID != current.ID || p.String("saasNode") != key.Node ||
		p.String("saasPrincipal") != key.Principal || p.String("saasSite") != key.Site || p.String("saasRequest") != key.Request ||
		p.String("expectedLeaf") != spec.PreviousSHA || p.String("installedRevision") != spec.Installed || p.String("saasManifest") != manifest || p.String("importDigest") != importDigest {
		return false
	}
	if spec.Installed == "" {
		return samePreparedTLSBaseline(op.Resource, current, spec.Version, current.Config.String("domains"))
	}
	return op.Resource.Revision == current.Revision && op.Resource.Status == current.Status && op.Resource.Name == current.Name &&
		reflect.DeepEqual(op.Resource.Config, current.Config)
}

func certificateRenewalResult(site model.Resource, spec saasintegration.CertificateSpec, manifest, request string, proof model.Config, imported bool) bool {
	prev, prevErr := time.Parse(time.RFC3339, site.Config.String("certificateExpires"))
	from, fromErr := time.Parse(time.RFC3339, proof.String("certificateNotBefore"))
	to, toErr := time.Parse(time.RFC3339, proof.String("certificateExpires"))
	now := time.Now()
	return proof.String("certificate_request_id") == request && proof.String("configHash") == site.Config.String("configHash") &&
		proof.String("installed_revision") == spec.Installed && proof.String("manifest_sha256") == manifest &&
		activationDigest.MatchString(proof.String("certificate_sha256")) && proof.String("certificate_sha256") != spec.PreviousSHA &&
		prevErr == nil && fromErr == nil && toErr == nil && !from.After(now) && (imported || to.After(prev)) && to.Sub(now) >= 5*time.Minute
}

func (s *Store) ManagedRenewalOwner(ctx context.Context, site model.Resource) (saasintegration.ActivationKey, error) {
	var owner saasintegration.ActivationKey
	request := site.Config.String("saasManagedRevision")
	err := s.DB.QueryRowContext(ctx, `SELECT a.node_id,a.principal,a.site_id,a.request_id FROM saas_activations a
 JOIN tasks t ON t.id=a.task_id AND t.state='succeeded' AND (t.operation=? OR EXISTS(
 SELECT 1 FROM saas_target_handoff_domain_adoptions d WHERE d.runtime_task_id=a.task_id AND d.resource_id=a.resource_id))
 WHERE a.resource_id=? AND a.request_id=? AND a.result_version=?`,
		saasActivationOperation, site.ID, request, site.Revision).Scan(&owner.Node, &owner.Principal, &owner.Site, &owner.Request)
	return owner, err
}

func (s *Store) SubmitScheduledSaaSCertificate(ctx context.Context, key saasintegration.ActivationKey, spec saasintegration.CertificateSpec, resource string, authorize func() bool) (saasintegration.CertificateReceipt, error) {
	if !spec.ValidForScope(saasintegration.RenewCertificateScope) {
		return saasintegration.CertificateReceipt{}, saasintegration.ErrActivationConflict
	}
	return s.submitSaaSCertificate(ctx, key, spec, resource, saasintegration.ProvisionGrant{}, "local-schedule", true, authorize)
}

func (s *Store) LatestManagedRenewal(ctx context.Context, key saasintegration.ProvisionKey, resource string) (string, error) {
	var id string
	err := s.DB.QueryRowContext(ctx, `SELECT request_id FROM saas_certificates
WHERE node_id=? AND principal=? AND site_id=? AND resource_id=? AND installed_revision<>'' AND import_digest=''
ORDER BY rowid DESC LIMIT 1`, key.Node, key.Principal, key.Site, resource).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", saasintegration.ErrActivationMissing
	}
	return id, err
}
