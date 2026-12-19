package dao

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
	"opsview/internal/security"
)

const saasActivationOperation = "site.saas-managed-activate"

var activationDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)

func (s *Store) migrateV8() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`
 CREATE TABLE IF NOT EXISTS saas_activations (
   node_id TEXT NOT NULL, principal TEXT NOT NULL, site_id TEXT NOT NULL, request_id TEXT NOT NULL,
   resource_id TEXT NOT NULL, payload_sha256 TEXT NOT NULL, task_id TEXT NOT NULL UNIQUE,
   base_version INTEGER NOT NULL, result_version INTEGER NOT NULL DEFAULT 0,
   manifest_sha256 TEXT NOT NULL, started INTEGER NOT NULL DEFAULT 0,
   PRIMARY KEY(node_id, principal, request_id)
 );
 CREATE INDEX IF NOT EXISTS saas_activations_resource ON saas_activations(resource_id,result_version);
 PRAGMA user_version=8;`); err != nil {
		return err
	}
	return tx.Commit()
}

func readActivation(ctx context.Context, q queryRower, key saasintegration.ActivationKey) (saasintegration.ActivationRecord, string, string, error) {
	record := saasintegration.ActivationRecord{Node: key.Node, Site: key.Site, Request: key.Request}
	var ownerSite, resource, digest, updated string
	err := q.QueryRowContext(ctx, `SELECT a.site_id,a.resource_id,a.payload_sha256,a.task_id,COALESCE(t.state,'interrupted'),
	  CASE WHEN a.result_version>0 THEN a.result_version ELSE a.base_version END,a.manifest_sha256,a.started,
	  EXISTS(SELECT 1 FROM saas_domain_switches d WHERE d.task_id=a.task_id),
	  COALESCE((SELECT h.receipt_id FROM saas_target_handoffs h WHERE h.node_id=a.node_id AND h.principal=a.principal
	    AND h.site_id=a.site_id AND h.request_id=a.request_id AND h.resource_id=a.resource_id),''),COALESCE(t.updated_at,'')
  FROM saas_activations a LEFT JOIN tasks t ON t.id=a.task_id
  WHERE a.node_id=? AND a.principal=? AND a.request_id=?`, key.Node, key.Principal, key.Request).
		Scan(&ownerSite, &resource, &digest, &record.Task, &record.State, &record.ResourceVersion, &record.Manifest, &record.Started, &record.DomainSwitch, &record.TargetHandoff, &updated)
	if errors.Is(err, sql.ErrNoRows) || err == nil && ownerSite != key.Site {
		return saasintegration.ActivationRecord{}, "", "", saasintegration.ErrActivationMissing
	}
	if err == nil && record.State == "succeeded" {
		record.State = "recorded"
	}
	record.Fault = saasintegration.NewTaskFault(record.Task, record.State, "activate", "ACTIVATION_FAILED", "", updated)
	return record, resource, digest, err
}

func (s *Store) SaaSActivationStatus(ctx context.Context, key saasintegration.ActivationKey) (saasintegration.ActivationRecord, error) {
	if !key.Valid() {
		return saasintegration.ActivationRecord{}, saasintegration.ErrActivationMissing
	}
	r, _, _, err := readActivation(ctx, s.DB, key)
	return r, err
}

func activationHash(spec saasintegration.ActivationSpec) string {
	b, _ := json.Marshal(spec)
	return security.Hash(string(b))
}

// Activation requests and the site's operation locks share one transaction.
// The external handler must supply the resource identifier from its ownership
// resolver, not from the request body. Execution and final HTTPS verification
// are deliberately separate from this acceptance transaction.
func (s *Store) SubmitSaaSActivation(ctx context.Context, key saasintegration.ActivationKey, spec saasintegration.ActivationSpec, resource string, grant saasintegration.ProvisionGrant, ip string, authorize func() bool) (saasintegration.ActivationRecord, error) {
	var none saasintegration.ActivationRecord
	if !key.Valid() || !spec.Valid() || resource == "" {
		return none, saasintegration.ErrActivationConflict
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return none, err
	}
	defer tx.Rollback()
	if authorize == nil || !authorize() {
		return none, saasintegration.ErrActivationDenied
	}
	previous, ref, digest, err := readActivation(ctx, tx, key)
	if err == nil {
		if ref != resource || digest != activationHash(spec) {
			return none, saasintegration.ErrActivationConflict
		}
		return previous, nil
	}
	if !errors.Is(err, saasintegration.ErrActivationMissing) {
		return none, err
	}
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT 1 FROM saas_activations WHERE node_id=? AND principal=? AND request_id=?
 UNION ALL SELECT 1 FROM saas_target_handoff_domain_claims c WHERE (c.site_id=? AND NOT EXISTS(
 SELECT 1 FROM saas_target_handoff_domain_adoptions d WHERE d.node_id=c.node_id AND d.principal=c.principal AND d.request_id=c.request_id))
 OR (c.node_id=? AND c.principal=? AND c.request_id=?)
 )`, key.Node, key.Principal, key.Request, key.Site, key.Node, key.Principal, key.Request).Scan(&exists); err != nil {
		return none, err
	}
	if exists {
		return none, saasintegration.ErrActivationConflict
	}
	site, err := s.activationResource(ctx, tx, resource)
	if errors.Is(err, sql.ErrNoRows) || err == nil && (site.Revision != spec.ResourceVersion || !activationDigest.MatchString(site.Config.String("configHash"))) {
		return none, saasintegration.ErrActivationConflict
	}
	if err != nil {
		return none, err
	}
	if !activationSiteAvailable(site) {
		return none, saasintegration.ErrActivationConflict
	}
	if err := fenceSaaSDatabaseRecycle(ctx, tx, resource); err != nil {
		return none, err
	}
	if pending, err := activationPending(ctx, tx, resource); err != nil {
		return none, err
	} else if pending {
		return none, saasintegration.ErrActivationBusy
	}

	if pending, err := certificateRenewalPending(ctx, tx, resource); err != nil {
		return none, err
	} else if pending {
		return none, saasintegration.ErrActivationBusy
	}
	if pending, err := sitePolicyPending(ctx, tx, resource); err != nil {
		return none, err
	} else if pending {
		return none, saasintegration.ErrActivationBusy
	}
	var active, activeNode, activePrincipal, activeSite string
	var liveVersion int
	err = tx.QueryRowContext(ctx, `SELECT a.request_id,a.node_id,a.principal,a.site_id,a.result_version FROM saas_activations a
  JOIN tasks t ON t.id=a.task_id WHERE a.resource_id=? AND t.state='succeeded' AND a.result_version>0 ORDER BY a.result_version DESC LIMIT 1`, resource).
		Scan(&active, &activeNode, &activePrincipal, &activeSite, &liveVersion)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return none, err
	}
	// For the first release, keep a manually operating site untouched. Explicit
	// adoption of an existing live site is a different lifecycle operation.
	if active != spec.Expected || active == "" && (site.Status != "stopped" || !site.Config.Bool("disabled")) ||
		active != "" && (activeNode != key.Node || activePrincipal != key.Principal || activeSite != key.Site || liveVersion != site.Revision) {
		return none, saasintegration.ErrActivationConflict
	}
	manifest := spec.Manifest
	if spec.Rollback != "" {
		var archivedVersion int
		err = tx.QueryRowContext(ctx, `SELECT a.manifest_sha256,a.result_version FROM saas_activations a JOIN tasks t ON t.id=a.task_id
  WHERE a.resource_id=? AND a.request_id=? AND a.node_id=? AND a.principal=? AND a.site_id=? AND a.result_version>0 AND t.state='succeeded'
    AND NOT EXISTS(SELECT 1 FROM saas_release_retirements r WHERE r.target_task=a.task_id)`,
			resource, spec.Rollback, key.Node, key.Principal, key.Site).Scan(&manifest, &archivedVersion)
		if errors.Is(err, sql.ErrNoRows) {
			return none, saasintegration.ErrActivationConflict
		}
		if err != nil {
			return none, err
		}
		if epoch := site.Config.String("saasDomainCertificateRequest"); epoch != "" {
			bound := key
			bound.Request = epoch
			epochVersion, err := readManagedDomainEpoch(ctx, tx, bound, site)
			if err != nil || archivedVersion < epochVersion {
				return none, saasintegration.ErrActivationConflict
			}
		}
	}
	if exists, err := releasedManifestReclaimed(ctx, tx, resource, manifest); err != nil || exists {
		return none, errors.Join(saasintegration.ErrActivationConflict, err)
	}
	if !authorize() {
		return none, saasintegration.ErrActivationDenied
	}
	target, err := s.validateTargetHandoffActivation(ctx, tx, key, resource, spec)
	if err != nil {
		return none, err
	}
	op := model.Operation{Name: saasActivationOperation, Resource: site, Params: model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request,
		"saasExpected": spec.Expected, "saasCandidate": spec.Candidate, "saasManifest": manifest, "saasRollback": spec.Rollback,
		"saasCertificate": grant.Fingerprint, "saasCertificateExpiry": grant.Expires,
	}}
	if spec.TargetHandoff != "" {
		op.Params["saasTargetHandoffReceipt"] = spec.TargetHandoff
		op.Params["saasKeepDisabled"] = spec.KeepDisabled
		op.Params["saasTargetHandoffBinding"] = target
	}
	task, err := s.enqueueTxWithHolds(tx, op, "", "", "", spec.TargetHandoff)
	if err != nil {
		return none, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO saas_activations(node_id,principal,site_id,request_id,resource_id,payload_sha256,task_id,base_version,manifest_sha256) VALUES(?,?,?,?,?,?,?,?,?)`,
		key.Node, key.Principal, key.Site, key.Request, resource, activationHash(spec), task.ID, site.Revision, manifest); err != nil {
		return none, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES('saas.activation.submit',?,?,?)`, resource, ip, Now()); err != nil {
		return none, err
	}
	out := saasintegration.ActivationRecord{Node: key.Node, Site: key.Site, Request: key.Request, Task: task.ID, State: "queued", ResourceVersion: site.Revision, Manifest: manifest, TargetHandoff: spec.TargetHandoff}
	return out, tx.Commit()
}

func (s *Store) activationResource(ctx context.Context, q queryRower, resource string) (model.Resource, error) {
	var site model.Resource
	if err := fenceSaaSSiteDetached(ctx, q, resource); err != nil {
		return site, err
	}
	var config string
	err := q.QueryRowContext(ctx, `SELECT id,kind,name,status,config,revision,created_at,updated_at FROM resources WHERE id=? AND kind='site'`, resource).
		Scan(&site.ID, &site.Kind, &site.Name, &site.Status, &config, &site.Revision, &site.CreatedAt, &site.UpdatedAt)
	if err == nil {
		err = s.decode(config, &site.Config)
	}
	return site, err
}

// The worker must first verify the exact live ingress. This transaction
// publishes the new resource revision and its matching task receipt together.
func (s *Store) CompleteSaaSActivation(ctx context.Context, key saasintegration.ActivationKey, resource, task, manifest, configHash string, authorize func() bool, handoffProof ...string) error {
	return s.completeSaaSActivation(ctx, key, resource, task, manifest, configHash, "", authorize, handoffProof...)
}

func (s *Store) CompleteSaaSSiteProject(ctx context.Context, key saasintegration.ActivationKey, resource, task, manifest, configHash, projectRoot string, authorize func() bool, handoffProof ...string) error {
	if projectRoot != "" && !saasruntime.ValidSiteProjectRoot(projectRoot) {
		return saasintegration.ErrActivationConflict
	}
	return s.completeSaaSActivation(ctx, key, resource, task, manifest, configHash, projectRoot, authorize, handoffProof...)
}

func (s *Store) completeSaaSActivation(ctx context.Context, key saasintegration.ActivationKey, resource, task, manifest, configHash, projectRoot string, authorize func() bool, handoffProof ...string) error {
	if !key.Valid() || !activationDigest.MatchString(manifest) || !activationDigest.MatchString(configHash) || authorize == nil {
		return saasintegration.ErrActivationConflict
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if !authorize() {
		return saasintegration.ErrActivationDenied
	}
	record, ref, _, err := readActivation(ctx, tx, key)
	if err != nil {
		return err
	}
	if ref != resource || record.Task != task || record.Manifest != manifest || record.State != "running" || !record.Started || record.DomainSwitch {
		return saasintegration.ErrActivationConflict
	}
	site, err := s.activationResource(ctx, tx, ref)
	if err != nil {
		return err
	}
	if site.Revision != record.ResourceVersion || !activationSiteAvailable(site) {
		return saasintegration.ErrActivationConflict
	}
	if pending, err := certificateRenewalPending(ctx, tx, ref); err != nil {
		return err
	} else if pending {
		return saasintegration.ErrActivationBusy
	}
	if pending, err := sitePolicyPending(ctx, tx, ref); err != nil {
		return err
	} else if pending {
		return saasintegration.ErrActivationBusy
	}
	var targetReceipt string
	err = tx.QueryRowContext(ctx, `SELECT receipt_id FROM saas_target_handoffs
 WHERE resource_id=? AND node_id=? AND principal=? AND site_id=? AND request_id=? AND state='staged'`,
		resource, key.Node, key.Principal, key.Site, key.Request).Scan(&targetReceipt)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if len(handoffProof) > 2 || targetReceipt == "" && (len(handoffProof) > 1 || len(handoffProof) == 1 && handoffProof[0] != "") ||
		targetReceipt != "" && (len(handoffProof) == 0 || handoffProof[0] != targetReceipt) ||
		targetReceipt != record.TargetHandoff {
		return saasintegration.ErrActivationConflict
	}
	if targetReceipt != "" {
		staged, binding, err := readTargetHandoff(ctx, tx, key, resource)
		if err != nil || staged.Receipt != targetReceipt || binding.Claim().Manifest != manifest ||
			!binding.IsMySQL() && len(handoffProof) != 1 || binding.IsMySQL() &&
			(len(handoffProof) != 2 || handoffProof[1] != binding.MySQL.Database.Content) {
			return errors.Join(saasintegration.ErrActivationConflict, err)
		}
		if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_target_handoffs SET state='activated',updated_at=?
 WHERE receipt_id=? AND state='staged'`, Now(), targetReceipt)); err != nil {
			return err
		}
	}
	if targetReceipt != "" {
		site.Config["saasPolicyMode"] = "disabled"
		site.Config["saasPolicyVersion"] = SiteInitialPolicyVersion(site)
	}
	site.Config["disabled"] = false
	site.Config["runtimeStatus"] = "ready"
	site.Config["configHash"] = configHash
	site.Config["saasManagedRevision"] = key.Request
	if projectRoot != "" {
		site.Config["saasProjectRoot"] = projectRoot
	} else {
		delete(site.Config, "saasProjectRoot")
	}
	delete(site.Config, "renderedConfig")
	now := Now()
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE resources SET status='ready',config=?,revision=revision+1,updated_at=? WHERE id=? AND revision=?`, s.encode(site.Config), now, ref, site.Revision)); err != nil {
		return err
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state='succeeded',error='',updated_at=? WHERE id=? AND resource_id=? AND state='running' AND operation=?`, now, task, ref, saasActivationOperation)); err != nil {
		return err
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_activations SET result_version=? WHERE task_id=? AND result_version=0`, site.Revision+1, task)); err != nil {
		return err
	}
	if !authorize() {
		return saasintegration.ErrActivationDenied
	}
	return tx.Commit()
}

func activationSiteAvailable(site model.Resource) bool {
	return site.Config.Bool("tls") && activationSitePolicyAvailable(site)
}

func activationSitePolicyAvailable(site model.Resource) bool {
	if site.Config.String("type") != "static" || site.Config.Bool("expirySuspended") || SitePolicyMode(site) != "enabled" {
		return false
	}
	end := site.Config.String("expiresAt")
	if end == "" {
		return true
	}
	deadline, err := time.Parse(time.RFC3339, end)
	return err == nil && deadline.After(time.Now())
}

func activationWriteOne(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return saasintegration.ErrActivationConflict
	}
	return nil
}

// Continue requeues only the original interrupted task. When the task was
// already claimed the worker must inspect the protected journal and the live
// ingress before attempting any write; result uncertainty is never a new job.
func (s *Store) ContinueSaaSActivation(ctx context.Context, key saasintegration.ActivationKey, resource string, grant saasintegration.ProvisionGrant, ip string, authorize func() bool) (saasintegration.ActivationRecord, error) {
	var none saasintegration.ActivationRecord
	if !key.Valid() || authorize == nil {
		return none, saasintegration.ErrActivationDenied
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return none, err
	}
	defer tx.Rollback()
	if !authorize() {
		return none, saasintegration.ErrActivationDenied
	}
	record, ref, _, err := readActivation(ctx, tx, key)
	if err != nil {
		return none, err
	}
	if ref != resource || record.State != "interrupted" && !(record.State == "cancelled" && (record.Started || record.TargetHandoff != "")) {
		return none, saasintegration.ErrActivationConflict
	}
	if err := fenceSaaSDatabaseRecycle(ctx, tx, ref); err != nil {
		return none, err
	}
	current, err := s.activationResource(ctx, tx, ref)
	if err != nil || current.Revision != record.ResourceVersion || !activationSiteAvailable(current) {
		return none, errors.Join(saasintegration.ErrActivationConflict, err)
	}
	if pending, err := certificateRenewalPending(ctx, tx, ref); err != nil {
		return none, err
	} else if pending {
		return none, saasintegration.ErrActivationBusy
	}
	if pending, err := sitePolicyPending(ctx, tx, ref); err != nil {
		return none, err
	} else if pending {
		return none, saasintegration.ErrActivationBusy
	}
	var payload string
	if err := tx.QueryRowContext(ctx, `SELECT payload FROM tasks WHERE id=? AND resource_id=? AND operation=?`, record.Task, ref, saasActivationOperation).Scan(&payload); err != nil {
		return none, err
	}
	var op model.Operation
	if err := s.decode(payload, &op); err != nil {
		return none, err
	}
	if op.Resource.ID != ref || op.Resource.Revision != current.Revision || op.Params.String("saasNode") != key.Node || op.Params.String("saasPrincipal") != key.Principal ||
		op.Params.String("saasSite") != key.Site || op.Params.String("saasRequest") != key.Request || op.Params.String("saasManifest") != record.Manifest ||
		op.Params.String("saasTargetHandoffReceipt") != record.TargetHandoff || op.Params.Bool("saasKeepDisabled") != (record.TargetHandoff != "") || op.Params.Bool("saasDomainSwitch") {
		return none, saasintegration.ErrActivationConflict
	}
	for _, k := range s.taskKeys(tx, op) {
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_resource_locks l JOIN tasks t ON t.id=l.task_id
  WHERE l.resource_key=? AND t.state IN ('queued','running') AND t.id<>?)`, k, record.Task).Scan(&exists); err != nil {
			return none, err
		}
		if exists {
			return none, saasintegration.ErrActivationBusy
		}
	}
	op.Params["saasResume"] = record.Started
	op.Params["saasCertificate"] = grant.Fingerprint
	op.Params["saasCertificateExpiry"] = grant.Expires
	if !authorize() {
		return none, saasintegration.ErrActivationDenied
	}
	now := Now()
	from := record.State
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state='queued',error='',payload=?,updated_at=? WHERE id=? AND state=?`, s.encode(op), now, record.Task, from)); err != nil {
		return none, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES('saas.activation.continue',?,?,?)`, ref, ip, now); err != nil {
		return none, err
	}
	record.State = "queued"
	return record, tx.Commit()
}

func (s *Store) ValidateSaaSActivation(ctx context.Context, task model.Task, op model.Operation, key saasintegration.ActivationKey) error {
	if !key.Valid() || task.Operation != saasActivationOperation || op.Name != saasActivationOperation {
		return saasintegration.ErrActivationConflict
	}
	r, resource, digest, err := readActivation(ctx, s.DB, key)
	if err != nil {
		return err
	}
	spec := saasintegration.ActivationSpec{
		ResourceVersion: op.Resource.Revision, Expected: op.Params.String("saasExpected"), Candidate: op.Params.String("saasCandidate"),
		Rollback: op.Params.String("saasRollback"), Manifest: r.Manifest, TargetHandoff: op.Params.String("saasTargetHandoffReceipt"), KeepDisabled: op.Params.Bool("saasKeepDisabled"),
	}
	if spec.Rollback != "" {
		spec.Manifest = ""
	}
	if !spec.Valid() || r.Task != task.ID || resource != op.Resource.ID || resource != task.ResourceID || !r.Started || r.State != "running" ||
		r.ResourceVersion != spec.ResourceVersion || r.Manifest != op.Params.String("saasManifest") || digest != activationHash(spec) {
		return saasintegration.ErrActivationConflict
	}
	target, err := s.validateTargetHandoffActivation(ctx, s.DB, key, resource, spec)
	if err != nil {
		return err
	}
	if spec.TargetHandoff != "" {
		var supplied saasintegration.SaaSTargetHandoffBinding
		raw, err := json.Marshal(op.Params["saasTargetHandoffBinding"])
		if err != nil || json.Unmarshal(raw, &supplied) != nil || supplied != target || target.Ingress != op.Resource.Config.String("configHash") {
			return saasintegration.ErrActivationConflict
		}
	}
	if pending, err := certificateRenewalPending(ctx, s.DB, resource); err != nil {
		return err
	} else if pending {
		return saasintegration.ErrActivationBusy
	}
	if pending, err := sitePolicyPending(ctx, s.DB, resource); err != nil {
		return err
	} else if pending {
		return saasintegration.ErrActivationBusy
	}
	site, err := s.activationResource(ctx, s.DB, resource)
	if err != nil {
		return err
	}
	if site.Revision != spec.ResourceVersion || !activationSiteAvailable(site) {
		return saasintegration.ErrActivationConflict
	}
	return nil
}

func (s *Store) BoundSaaSActivationStatus(ctx context.Context, key saasintegration.ActivationKey, resource string) (saasintegration.ActivationRecord, error) {
	if !key.Valid() || resource == "" {
		return saasintegration.ActivationRecord{}, saasintegration.ErrActivationMissing
	}
	r, ref, _, err := readActivation(ctx, s.DB, key)
	if err == nil && ref != resource {
		return saasintegration.ActivationRecord{}, saasintegration.ErrActivationMissing
	}
	return r, err
}

// List only committed receipts, scoped to the bound resource and owner. These
// rows do not assert the current ingress, which requires a live status query.
func (s *Store) ListSaaSManagedVersions(ctx context.Context, key saasintegration.ProvisionKey, resource string, before int) (saasintegration.ManagedVersions, error) {
	out := saasintegration.ManagedVersions{Node: key.Node, Site: key.Site, Versions: []saasintegration.ManagedVersion{}}
	rows, err := s.DB.QueryContext(ctx, `SELECT a.request_id,a.result_version,a.manifest_sha256,COALESCE(r.retired_at,''),COALESCE(c.reclaimed_at,'') FROM saas_activations a
 JOIN tasks t ON t.id=a.task_id AND t.resource_id=a.resource_id AND (t.operation=? OR EXISTS(
 SELECT 1 FROM saas_target_handoff_domain_adoptions d WHERE d.runtime_task_id=a.task_id AND d.resource_id=a.resource_id))
 LEFT JOIN saas_release_retirements r ON r.target_task=a.task_id
 LEFT JOIN saas_release_reclaims c ON c.resource_id=a.resource_id AND c.manifest=a.manifest_sha256 AND c.reclaimed_at<>''
 WHERE a.node_id=? AND a.principal=? AND a.site_id=? AND a.resource_id=? AND t.state='succeeded'
 AND a.result_version>0 AND (?=0 OR a.result_version<?)
 ORDER BY a.result_version DESC LIMIT ?`, saasActivationOperation, key.Node, key.Principal, key.Site, resource, before, before, saasintegration.ManagedVersionPageSize+1)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var v saasintegration.ManagedVersion
		if err := rows.Scan(&v.Revision, &v.ResourceVersion, &v.Manifest, &v.RetiredAt, &v.ReclaimedAt); err != nil {
			return out, err
		}
		if len(out.Versions) == saasintegration.ManagedVersionPageSize {
			out.NextBefore = out.Versions[len(out.Versions)-1].ResourceVersion
			break
		}
		out.Versions = append(out.Versions, v)
	}
	return out, rows.Err()
}
