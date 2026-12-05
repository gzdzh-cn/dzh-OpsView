package dao

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
)

func (s *Store) migrateV39() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// The old firewall upgrade fixture intentionally reruns migrations on a
	// current database. A completed transactional rebuild is safe to skip.
	var applied bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='saas_target_handoff_domain_adoptions')`).Scan(&applied); err != nil {
		return err
	}
	if applied {
		if _, err := tx.Exec("PRAGMA user_version=39"); err != nil {
			return err
		}
		return tx.Commit()
	}
	if _, err := tx.Exec(`
CREATE TABLE saas_target_handoff_domain_adoptions (
 node_id TEXT NOT NULL, principal TEXT NOT NULL, request_id TEXT NOT NULL, site_id TEXT NOT NULL,
 resource_id TEXT NOT NULL UNIQUE, runtime_task_id TEXT NOT NULL UNIQUE REFERENCES saas_target_handoff_domain_runtime(task_id),
 base_version INTEGER NOT NULL CHECK(base_version>0), result_version INTEGER NOT NULL CHECK(result_version=base_version+1),
 alias_generation INTEGER NOT NULL CHECK(alias_generation BETWEEN 1 AND 2147483647),
 receipt TEXT NOT NULL, created_at TEXT NOT NULL,
 PRIMARY KEY(node_id,principal,request_id),
 UNIQUE(node_id,principal,request_id,site_id,resource_id),
 FOREIGN KEY(node_id,principal,request_id) REFERENCES saas_target_handoff_domain_runtime(node_id,principal,request_id)
);
ALTER TABLE saas_site_alias_bindings RENAME TO saas_site_alias_bindings_v38;
CREATE TABLE saas_site_alias_bindings (
 domain TEXT PRIMARY KEY, resource_id TEXT NOT NULL REFERENCES resources(id),
 node_id TEXT NOT NULL, principal TEXT NOT NULL, site_id TEXT NOT NULL, request_id TEXT,
 version INTEGER NOT NULL CHECK(version>0), redirect_http INTEGER NOT NULL CHECK(redirect_http IN (0,1)),
 certificate_sha256 TEXT NOT NULL, certificate_not_after TEXT NOT NULL, ingress_sha256 TEXT NOT NULL,
 adoption_request_id TEXT, certificate_task_id TEXT REFERENCES saas_target_handoff_domain_certificates(task_id),
 CHECK((request_id IS NOT NULL AND adoption_request_id IS NULL AND certificate_task_id IS NULL)
    OR (request_id IS NULL AND adoption_request_id IS NOT NULL AND certificate_task_id IS NOT NULL)),
 FOREIGN KEY(node_id,principal,request_id) REFERENCES saas_site_alias_requests(node_id,principal,request_id),
 FOREIGN KEY(node_id,principal,adoption_request_id,site_id,resource_id)
 REFERENCES saas_target_handoff_domain_adoptions(node_id,principal,request_id,site_id,resource_id)
);
INSERT INTO saas_site_alias_bindings(domain,resource_id,node_id,principal,site_id,request_id,version,redirect_http,certificate_sha256,certificate_not_after,ingress_sha256)
 SELECT domain,resource_id,node_id,principal,site_id,request_id,version,redirect_http,certificate_sha256,certificate_not_after,ingress_sha256
 FROM saas_site_alias_bindings_v38;
DROP TABLE saas_site_alias_bindings_v38;
CREATE INDEX saas_site_alias_resources ON saas_site_alias_bindings(resource_id);
PRAGMA user_version=39;`); err != nil {
		return err
	}
	return tx.Commit()
}

func readTargetDomainAdoption(ctx context.Context, q queryRower, key api.ActivationKey) (api.TargetDomainAdoptionReceipt, string, error) {
	var out api.TargetDomainAdoptionReceipt
	var resource, raw, task string
	var version int
	err := q.QueryRowContext(ctx, `SELECT adoption.resource_id,adoption.receipt,adoption.runtime_task_id,adoption.result_version
 FROM saas_target_handoff_domain_adoptions adoption JOIN saas_target_handoff_domain_runtime runtime USING(node_id,principal,request_id)
 JOIN saas_target_handoff_domain_preparations p USING(node_id,principal,request_id)
 JOIN tasks t ON t.id=runtime.task_id AND t.resource_id=p.resource_id AND t.operation=? AND t.state='succeeded'
 JOIN saas_target_handoffs h ON h.receipt_id=runtime.payload_receipt_id AND h.resource_id=p.resource_id AND h.state='activated'
 WHERE adoption.node_id=? AND adoption.principal=? AND adoption.site_id=? AND adoption.request_id=?
 AND p.site_id=adoption.site_id AND p.resource_id=adoption.resource_id AND runtime.task_id=adoption.runtime_task_id`,
		api.TargetHandoffDomainRuntimeInstall, key.Node, key.Principal, key.Site, key.Request).Scan(&resource, &raw, &task, &version)
	if errors.Is(err, sql.ErrNoRows) {
		return out, "", api.ErrActivationMissing
	}
	if err != nil {
		return out, "", err
	}
	if json.Unmarshal([]byte(raw), &out) != nil || !out.Valid(key) || out.Verified || out.Installation.Task != task || out.Version != version {
		return api.TargetDomainAdoptionReceipt{}, "", api.ErrActivationConflict
	}
	return out, resource, nil
}

// Read the original site/request, including after a later policy or release.
// A receipt does not assert that its stopped revision is still current.
func (s *Store) ReadTargetDomainAdoption(ctx context.Context, key api.ActivationKey, auth api.DomainPreparationAuthorization) (api.TargetDomainAdoptionReceipt, model.Resource, error) {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return api.TargetDomainAdoptionReceipt{}, model.Resource{}, err
	}
	defer tx.Rollback()
	out, resource, err := readTargetDomainAdoption(ctx, tx, key)
	if err != nil {
		return out, model.Resource{}, err
	}
	if err := s.authorizeDomainAdoption(ctx, tx, key, resource, out, auth); err != nil {
		return api.TargetDomainAdoptionReceipt{}, model.Resource{}, err
	}
	site, err := s.activationResource(ctx, tx, resource)
	return out, site, err
}

func (s *Store) authorizeDomainAdoption(ctx context.Context, tx *sql.Tx, key api.ActivationKey, resource string,
	r api.TargetDomainAdoptionReceipt, auth api.DomainPreparationAuthorization) error {
	var raw string
	if err := tx.QueryRowContext(ctx, `SELECT t.payload FROM saas_target_handoff_domain_preparations p
 JOIN tasks t ON t.id=p.task_id AND t.resource_id=p.resource_id AND t.operation='site.saas-prepare' AND t.state='succeeded'
 WHERE p.node_id=? AND p.principal=? AND p.request_id=? AND p.site_id=? AND p.resource_id=? AND p.effect_stage=3`,
		key.Node, key.Principal, key.Request, key.Site, resource).Scan(&raw); err != nil {
		return err
	}
	var task model.Operation
	if s.decode(raw, &task) != nil {
		return api.ErrActivationConflict
	}
	adm, ok := SaaSDomainAdmissionFor(task)
	spec, usable := adm.PreparationSpec(key)
	if !ok || !usable || adm.Claim() != r.Installation.Source {
		return api.ErrActivationConflict
	}
	if auth == nil || !auth(adm.TargetHandoffDomainInput, spec) {
		return api.ErrActivationDenied
	}
	return nil
}

// Commit only the live-probed baseline. The source cannot be retired against
// a different target installation and a registration never enables access.
func (s *Store) RegisterTargetDomainAdoption(ctx context.Context, key api.ActivationKey, binding api.TargetDomainReleaseBinding,
	proof api.TargetDomainAdoptionBaseline, retired api.SourceDomainRetirementAttestation, ip string,
	auth api.DomainPreparationAuthorization) (api.TargetDomainAdoptionReceipt, error) {
	var empty api.TargetDomainAdoptionReceipt
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	current, err := s.targetDomainRuntimeRecord(ctx, tx, key, auth)
	if err != nil || current.binding != binding {
		return empty, errors.Join(err, api.ErrActivationConflict)
	}
	row, err := readTargetDomainRuntime(ctx, tx, key, current)
	if err != nil || row.State != "installed_disabled" || row.Proof == nil || *row.Proof != proof.Proof ||
		retired.Domain != (api.TargetDomainRuntimeEvidence{Source: binding.Target.Claim(), Spec: row.TargetDomainRuntimeSpec, Proof: proof.Proof, Task: row.Task}) ||
		!retired.Valid(time.Now()) {
		return empty, errors.Join(err, api.ErrActivationConflict)
	}
	site := current.site
	primary := site.Config.String("domains")
	digest, ok := proof.Aliases.PortableDomainDigest(primary)
	if !ok || digest != proof.Proof.Domains || primary != current.input.Input.Domains.Primary {
		return empty, api.ErrActivationConflict
	}
	if err := fenceSaaSDomainSiteExceptPreparation(ctx, tx, site.ID, true); err != nil {
		return empty, err
	}
	var busy bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM tasks WHERE resource_id IN (?,?) AND state IN('queued','running')
 UNION ALL SELECT 1 FROM saas_activations WHERE resource_id=?
 UNION ALL SELECT 1 FROM saas_site_alias_bindings WHERE resource_id=?)`, site.ID, binding.Target.Database, site.ID, site.ID).Scan(&busy); err != nil || busy {
		return empty, errors.Join(err, api.ErrActivationBusy)
	}
	set, err := targetDomainIngressSet(ctx, tx, key, current.input.Input)
	if err != nil || len(set.Members) != len(proof.Aliases.Bindings)+1 ||
		set.Members[0].Domain != primary || set.Members[0].Leaf != proof.PrimaryCertificate || set.Members[0].Expiry != proof.PrimaryEnd {
		return empty, errors.Join(err, api.ErrActivationConflict)
	}
	for index, alias := range proof.Aliases.Bindings {
		cert := set.Members[index+1]
		if cert.Domain != alias.Domain || cert.Leaf != alias.CertificateHash || cert.Expiry != alias.CertificateEnd {
			return empty, api.ErrActivationConflict
		}
	}
	out := api.TargetDomainAdoptionReceipt{Node: key.Node, Site: key.Site, Request: key.Request, State: "registered_disabled",
		Version: site.Revision + 1, Installation: retired.Domain, SourceRetired: retired.RetiredAt}
	if !out.Valid(key) {
		return empty, api.ErrActivationConflict
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return empty, err
	}
	now := Now()
	if _, err := tx.ExecContext(ctx, `INSERT INTO saas_target_handoff_domain_adoptions
 (node_id,principal,request_id,site_id,resource_id,runtime_task_id,base_version,result_version,alias_generation,receipt,created_at)
 VALUES(?,?,?,?,?,?,?,?,?,?,?)`, key.Node, key.Principal, key.Request, key.Site, site.ID, row.Task, site.Revision, out.Version,
		proof.Aliases.Generation, string(raw), now); err != nil {
		return empty, err
	}
	for index, alias := range proof.Aliases.Bindings {
		if _, err := tx.ExecContext(ctx, `INSERT INTO saas_site_alias_bindings
 (domain,resource_id,node_id,principal,site_id,version,redirect_http,certificate_sha256,certificate_not_after,ingress_sha256,adoption_request_id,certificate_task_id)
 VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, alias.Domain, site.ID, key.Node, key.Principal, key.Site, alias.Version, alias.RedirectHTTP,
			alias.CertificateHash, alias.CertificateEnd, proof.Proof.Ingress, key.Request, set.Members[index+1].Task); err != nil {
			return empty, err
		}
	}
	if result, err := tx.ExecContext(ctx, `DELETE FROM saas_target_handoff_domain_names WHERE node_id=? AND principal=? AND request_id=?`,
		key.Node, key.Principal, key.Request); err != nil {
		return empty, err
	} else if n, err := result.RowsAffected(); err != nil || n != int64(len(set.Members)) {
		return empty, errors.Join(err, api.ErrActivationConflict)
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_target_handoffs SET state='activated',updated_at=? WHERE receipt_id=? AND state='staged'`, now, binding.Receipt)); err != nil {
		return empty, err
	}
	spec, ok := binding.DisabledActivation(key, site.ID)
	if !ok {
		return empty, api.ErrActivationConflict
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO saas_activations
 (node_id,principal,site_id,request_id,resource_id,payload_sha256,task_id,base_version,result_version,manifest_sha256,started)
 VALUES(?,?,?,?,?,?,?,?,?,?,1)`, key.Node, key.Principal, key.Site, key.Request, site.ID, activationHash(spec), row.Task,
		site.Revision, out.Version, row.Manifest); err != nil {
		return empty, err
	}
	site.Config["tls"], site.Config["disabled"], site.Config["runtimeStatus"] = true, false, "ready"
	site.Config["saasPolicyMode"], site.Config["saasPolicyVersion"] = "disabled", proof.Proof.PolicyVersion
	site.Config["saasManagedRevision"], site.Config["configHash"] = key.Request, proof.Proof.ConfigHash
	site.Config["saasCertificateRequest"], site.Config["saasDomainCertificateRequest"] = key.Request, key.Request
	site.Config["saasTLSFingerprint"], site.Config["certificateProvider"] = proof.PrimaryCertificate, "acme"
	site.Config["certificateNotBefore"], site.Config["certificateExpires"] = proof.PrimaryStart, proof.PrimaryEnd
	delete(site.Config, "renderedConfig")
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE resources SET status='ready',config=?,revision=?,updated_at=?
 WHERE id=? AND revision=? AND status='stopped'`, s.encode(site.Config), out.Version, now, site.ID, site.Revision)); err != nil {
		return empty, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES(?,?,?,?)`,
		"saas.handoff.target.domains.adopt:"+key.Principal, site.ID, ip, now); err != nil {
		return empty, err
	}
	if !current.permitted(key, auth) || !retired.Valid(time.Now()) {
		return empty, api.ErrActivationDenied
	}
	return out, tx.Commit()
}

// A rollback or database mutation must trust the recorded authority for this
// site. Adoption establishes its first authority epoch without a domain switch.
func readManagedDomainEpoch(ctx context.Context, q queryRower, key api.ActivationKey, site model.Resource) (int, error) {
	if !key.Valid() || site.Config.String("saasDomainCertificateRequest") != key.Request {
		return 0, api.ErrActivationConflict
	}
	switched, err := readDomainSwitch(ctx, q, key, site.ID)
	if err == nil {
		if switched.State != "recorded" || switched.Domain != site.Config.String("domains") || switched.ResultVersion > site.Revision {
			return 0, api.ErrActivationConflict
		}
		return switched.ResultVersion, nil
	}
	if !errors.Is(err, api.ErrActivationMissing) {
		return 0, err
	}
	adopted, resource, err := readTargetDomainAdoption(ctx, q, key)
	if err != nil || resource != site.ID || adopted.Version > site.Revision {
		return 0, errors.Join(err, api.ErrActivationConflict)
	}
	var primary string
	err = q.QueryRowContext(ctx, `SELECT domain FROM saas_provisions WHERE node_id=? AND principal=? AND site_id=? AND request_id=? AND resource_id=?`,
		key.Node, key.Principal, key.Site, key.Request, site.ID).Scan(&primary)
	if err != nil || primary != site.Config.String("domains") {
		return 0, errors.Join(err, api.ErrActivationConflict)
	}
	return adopted.Version, nil
}
