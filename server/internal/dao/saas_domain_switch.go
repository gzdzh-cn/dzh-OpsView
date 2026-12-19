package dao

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"reflect"
	"strings"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/security"
)

func (s *Store) migrateV20() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`
CREATE TABLE IF NOT EXISTS saas_domain_switches (
 task_id TEXT PRIMARY KEY REFERENCES saas_activations(task_id),
 resource_id TEXT NOT NULL, original_domain TEXT NOT NULL, new_domain TEXT NOT NULL,
 expected_revision TEXT NOT NULL, expected_manifest TEXT NOT NULL, candidate TEXT NOT NULL,
 phase TEXT NOT NULL DEFAULT 'certificate', certificate TEXT NOT NULL DEFAULT '', blocker TEXT NOT NULL DEFAULT '',
 reserved INTEGER NOT NULL DEFAULT 1 CHECK(reserved IN (0,1))
);
CREATE UNIQUE INDEX IF NOT EXISTS saas_domain_switch_target ON saas_domain_switches(new_domain) WHERE reserved=1;
CREATE UNIQUE INDEX IF NOT EXISTS saas_domain_switch_site ON saas_domain_switches(resource_id) WHERE reserved=1;
PRAGMA user_version=20;`); err != nil {
		return err
	}
	return tx.Commit()
}

// Domain switches produce a regular activation receipt on success, but have
// separate inputs, authorization and recovery. Ordinary activation routes
// cannot advance a domain switch.
func readDomainSwitch(ctx context.Context, q queryRower, key saasintegration.ActivationKey, resource string) (saasintegration.DomainSwitchRecord, error) {
	out := saasintegration.DomainSwitchRecord{Node: key.Node, Site: key.Site, Request: key.Request}
	var started, reserved bool
	var updated string
	err := q.QueryRowContext(ctx, `SELECT a.task_id,COALESCE(t.state,'interrupted'),a.base_version,a.result_version,a.started,
 a.manifest_sha256,d.original_domain,d.new_domain,d.expected_revision,d.expected_manifest,d.candidate,d.phase,d.certificate,d.blocker,d.reserved,COALESCE(t.updated_at,'')
 FROM saas_activations a JOIN saas_domain_switches d ON d.task_id=a.task_id AND d.resource_id=a.resource_id
 LEFT JOIN tasks t ON t.id=a.task_id AND t.resource_id=a.resource_id AND t.operation=?
 WHERE a.node_id=? AND a.principal=? AND a.site_id=? AND a.request_id=? AND a.resource_id=?`,
		saasActivationOperation, key.Node, key.Principal, key.Site, key.Request, resource).
		Scan(&out.Task, &out.State, &out.Version, &out.ResultVersion, &started, &out.NewManifest, &out.Previous, &out.Domain,
			&out.Active, &out.Manifest, &out.Candidate, &out.Phase, &out.Certificate, &out.Blocker, &reserved, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return out, saasintegration.ErrActivationMissing
	}
	if err != nil {
		return out, err
	}
	out.CanCancel = reserved && !started && out.State == "queued"
	out.CanContinue = reserved && (out.State == "interrupted" || out.State == "cancelled" && started)
	if out.State == "succeeded" {
		out.State = "recorded"
		if out.Phase != "complete" || out.ResultVersion != out.Version+1 || reserved {
			return out, saasintegration.ErrActivationConflict
		}
	}
	out.Fault = saasintegration.NewTaskFault(out.Task, out.State, "domain_binding", "DOMAIN_BINDING_FAILED", out.Blocker, updated)
	return out, nil
}

func (s *Store) DomainSwitchStatus(ctx context.Context, key saasintegration.ActivationKey, resource string) (saasintegration.DomainSwitchRecord, error) {
	if !key.Valid() {
		return saasintegration.DomainSwitchRecord{}, saasintegration.ErrActivationMissing
	}
	return readDomainSwitch(ctx, s.DB, key, resource)
}

func domainSwitchDigest(spec saasintegration.DomainSwitchSpec) string {
	b, _ := json.Marshal(spec)
	return security.Hash("domain-switch:" + string(b))
}

func (s *Store) SubmitDomainSwitch(ctx context.Context, key saasintegration.ActivationKey, resource string, spec saasintegration.DomainSwitchSpec,
	grant saasintegration.ProvisionGrant, ip string, taken func(model.Config, int, string) (bool, bool), authorize func() bool) (saasintegration.DomainSwitchRecord, error) {
	var none saasintegration.DomainSwitchRecord
	if !key.Valid() || !spec.Valid() || key.Request == spec.Active || key.Request == spec.Candidate || taken == nil {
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
	prior, err := readDomainSwitch(ctx, tx, key, resource)
	if err == nil {
		if prior.DomainSwitchSpec != spec {
			return none, saasintegration.ErrActivationConflict
		}
		return prior, nil
	}
	if !errors.Is(err, saasintegration.ErrActivationMissing) {
		return none, err
	}
	var used bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_activations WHERE node_id=? AND principal=? AND request_id=?)`, key.Node, key.Principal, key.Request).Scan(&used); err != nil {
		return none, err
	}
	if used {
		return none, saasintegration.ErrActivationConflict
	}
	base := key
	base.Request = spec.Active
	if cleared, err := releasedManifestReclaimed(ctx, tx, resource, spec.NewManifest); err != nil || cleared {
		return none, errors.Join(saasintegration.ErrActivationConflict, err)
	}
	site, err := s.checkSaaSDomainBaselineTx(ctx, tx, base, resource, spec.DomainChangeSpec, taken)
	if err != nil {
		return none, err
	}
	if site.Config.Bool("disabled") || site.Status != "ready" || !authorize() {
		return none, saasintegration.ErrActivationConflict
	}
	op := model.Operation{Name: saasActivationOperation, Resource: site, Params: model.Config{
		"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request,
		"saasExpected": spec.Active, "saasManifest": spec.Manifest, "saasCandidate": spec.Candidate,
		"newDomain": spec.Domain, "newManifest": spec.NewManifest, "saasDomainSwitch": true,
		"saasCertificate": grant.Fingerprint, "saasCertificateExpiry": grant.Expires,
	}}
	task, err := s.enqueueTx(tx, op)
	if err != nil {
		return none, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO saas_activations(node_id,principal,site_id,request_id,resource_id,payload_sha256,task_id,base_version,manifest_sha256) VALUES(?,?,?,?,?,?,?,?,?)`,
		key.Node, key.Principal, key.Site, key.Request, resource, domainSwitchDigest(spec), task.ID, spec.Version, spec.NewManifest); err != nil {
		return none, err
	}
	original := site.Config.String("domains")
	if _, err := tx.ExecContext(ctx, `INSERT INTO saas_domain_switches(task_id,resource_id,original_domain,new_domain,expected_revision,expected_manifest,candidate) VALUES(?,?,?,?,?,?,?)`,
		task.ID, resource, original, spec.Domain, spec.Active, spec.Manifest, spec.Candidate); err != nil {
		return none, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES('saas.domain.submit',?,?,?)`, resource, ip, Now()); err != nil {
		return none, err
	}
	if !authorize() {
		return none, saasintegration.ErrActivationDenied
	}
	out := saasintegration.DomainSwitchRecord{Node: key.Node, Site: key.Site, Request: key.Request, Task: task.ID, State: "queued",
		Phase: "certificate", DomainSwitchSpec: spec, Previous: original, CanCancel: true}
	return out, tx.Commit()
}

func (s *Store) validateDomainSwitch(ctx context.Context, tx *sql.Tx, key saasintegration.ActivationKey, op model.Operation,
	r saasintegration.DomainSwitchRecord, taken func(model.Config, int, string) (bool, bool)) (model.Resource, error) {
	if !key.Valid() || !r.DomainSwitchSpec.Valid() || op.Name != saasActivationOperation || !op.Params.Bool("saasDomainSwitch") ||
		op.Params.String("saasNode") != key.Node || op.Params.String("saasPrincipal") != key.Principal || op.Params.String("saasSite") != key.Site ||
		op.Params.String("saasRequest") != key.Request || op.Params.String("newDomain") != r.Domain || op.Params.String("newManifest") != r.NewManifest ||
		op.Params.String("saasManifest") != r.Manifest || op.Params.String("saasExpected") != r.Active || op.Params.String("saasCandidate") != r.Candidate ||
		op.Resource.Revision != r.Version || op.Resource.Config.String("domains") != r.Previous || taken == nil {
		return model.Resource{}, saasintegration.ErrActivationConflict
	}
	site, err := s.activationResource(ctx, tx, op.Resource.ID)
	if err != nil {
		return site, err
	}
	if site.Revision != r.Version || site.Status != "ready" || !activationSiteAvailable(site) || site.Config.Bool("disabled") ||
		site.Config.String("domains") != r.Previous || site.Config.String("saasManagedRevision") != r.Active ||
		!reflect.DeepEqual(site.Config, op.Resource.Config) {
		return site, saasintegration.ErrActivationConflict
	}
	rec, ref, digest, err := readActivation(ctx, tx, key)
	if err != nil || rec.Task != r.Task || ref != site.ID || digest != domainSwitchDigest(r.DomainSwitchSpec) || rec.Manifest != r.NewManifest {
		return site, saasintegration.ErrActivationConflict
	}
	base := key
	base.Request = r.Active
	rec, ref, _, err = readActivation(ctx, tx, base)
	if err != nil || ref != site.ID || rec.State != "recorded" || rec.ResourceVersion != r.Version || rec.Manifest != r.Manifest {
		return site, saasintegration.ErrActivationConflict
	}
	if err := fenceSaaSDatabaseRecycle(ctx, tx, site.ID); err != nil {
		return site, err
	}
	for _, test := range []func(context.Context, queryRower, string) (bool, error){certificateRenewalPending, sitePolicyPending, saasSiteAliasPending} {
		pending, err := test(ctx, tx, site.ID)
		if err != nil {
			return site, err
		}
		if pending {
			return site, saasintegration.ErrActivationBusy
		}
	}
	err = s.checkSaaSAuthority(ctx, tx, 80, r.Domain, site.ID, taken)
	if errors.Is(err, saasintegration.ErrProvisionConflict) {
		err = saasintegration.ErrDomainTaken
	}
	return site, err
}

func (s *Store) ValidateDomainSwitch(ctx context.Context, key saasintegration.ActivationKey, task model.Task, op model.Operation, taken func(model.Config, int, string) (bool, bool)) (saasintegration.DomainSwitchRecord, error) {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return saasintegration.DomainSwitchRecord{}, err
	}
	defer tx.Rollback()
	out, err := readDomainSwitch(ctx, tx, key, task.ResourceID)
	if err != nil {
		return out, err
	}
	if out.Task != task.ID || out.State != "running" || task.Operation != saasActivationOperation || op.Resource.ID != task.ResourceID {
		return out, saasintegration.ErrActivationConflict
	}
	_, err = s.validateDomainSwitch(ctx, tx, key, op, out, taken)
	return out, err
}

func (s *Store) AdvanceDomainSwitch(ctx context.Context, task, from, to, certificate string, authorize func() bool) error {
	if !activationDigest.MatchString(certificate) || !(from == "certificate" && to == "candidate" || from == "candidate" && to == "switch") {
		return saasintegration.ErrActivationConflict
	}
	if authorize == nil || !authorize() {
		return saasintegration.ErrActivationDenied
	}
	return activationWriteOne(s.DB.ExecContext(ctx, `UPDATE saas_domain_switches SET phase=?,certificate=?,blocker='' WHERE task_id=? AND phase=?
 AND reserved=1 AND (certificate='' OR certificate=?) AND EXISTS(SELECT 1 FROM tasks WHERE id=? AND operation=? AND state='running')`,
		to, certificate, task, from, certificate, task, saasActivationOperation))
}

func (s *Store) FinishDomainSwitch(ctx context.Context, task, state, blocker, detail string) error {
	if state != "interrupted" && state != "failed" {
		return saasintegration.ErrActivationConflict
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state=?,error=?,updated_at=? WHERE id=? AND operation=? AND state='running'`,
		state, detail, Now(), task, saasActivationOperation)); err != nil {
		return err
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_domain_switches SET blocker=?,reserved=? WHERE task_id=? AND reserved=1`, blocker, state == "interrupted", task)); err != nil {
		return err
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at)
 SELECT ?,resource_id,'local-task',? FROM saas_domain_switches WHERE task_id=?`, "saas.domain."+state, Now(), task)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.WakeAlerts()
	return nil
}

func (s *Store) CompleteDomainSwitch(ctx context.Context, key saasintegration.ActivationKey, op model.Operation, task string, result model.Config,
	taken func(model.Config, int, string) (bool, bool), authorize func() bool) error {
	if authorize == nil || !authorize() {
		return saasintegration.ErrActivationDenied
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	r, err := readDomainSwitch(ctx, tx, key, op.Resource.ID)
	if err != nil {
		return err
	}
	if r.Task != task || r.State != "running" || r.Phase != "switch" || result.String("state") != "active" || result.String("active_revision") != key.Request ||
		result.String("manifest_sha256") != r.NewManifest || result.String("new_domain") != r.Domain || result.String("certificate_sha256") != r.Certificate ||
		!activationDigest.MatchString(r.Certificate) || !activationDigest.MatchString(result.String("configHash")) || !activationDigest.MatchString(result.String("policy_sha256")) {
		return saasintegration.ErrActivationConflict
	}
	before, err := s.validateDomainSwitch(ctx, tx, key, op, r, taken)
	if err != nil {
		return err
	}
	start, startErr := time.Parse(time.RFC3339, result.String("certificate_not_before"))
	end, endErr := time.Parse(time.RFC3339, result.String("certificate_not_after"))
	now := time.Now()
	if startErr != nil || endErr != nil || start.After(now) || end.Sub(now) < 5*time.Minute ||
		result.Int("policy_version") != SitePolicyVersion(before)+1 || result.String("configHash") == before.Config.String("configHash") {
		return saasintegration.ErrActivationConflict
	}
	before.Config["domains"] = r.Domain
	before.Config["saasManagedRevision"] = key.Request
	before.Config["saasDomainCertificateRequest"] = key.Request
	before.Config["saasCertificateRequest"] = key.Request
	before.Config["saasTLSFingerprint"] = r.Certificate
	before.Config["certificateProvider"] = "acme"
	before.Config["certificateNotBefore"], before.Config["certificateExpires"] = result.String("certificate_not_before"), result.String("certificate_not_after")
	before.Config["saasPolicyVersion"], before.Config["saasPolicyDigest"] = result.Int("policy_version"), result.String("policy_sha256")
	before.Config["configHash"] = result.String("configHash")
	delete(before.Config, "renderedConfig")
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE resources SET config=?,revision=revision+1,updated_at=? WHERE id=? AND revision=?`,
		s.encode(before.Config), Now(), before.ID, r.Version)); err != nil {
		return err
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state='succeeded',error='',updated_at=? WHERE id=? AND operation=? AND state='running'`,
		Now(), task, saasActivationOperation)); err != nil {
		return err
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_activations SET result_version=? WHERE task_id=? AND result_version=0 AND started=1`, r.Version+1, task)); err != nil {
		return err
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_domain_switches SET phase='complete',blocker='',reserved=0 WHERE task_id=? AND phase='switch' AND reserved=1`, task)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES('saas.domain.complete',?,'local-task',?)`, before.ID, Now()); err != nil {
		return err
	}
	if !authorize() {
		return saasintegration.ErrActivationDenied
	}
	return tx.Commit()
}

func (s *Store) CancelDomainSwitch(ctx context.Context, key saasintegration.ActivationKey, resource, ip string, authorize func() bool) (saasintegration.DomainSwitchRecord, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return saasintegration.DomainSwitchRecord{}, err
	}
	defer tx.Rollback()
	out, err := readDomainSwitch(ctx, tx, key, resource)
	if err != nil {
		return out, err
	}
	if authorize == nil || !authorize() {
		return out, saasintegration.ErrActivationDenied
	}
	if out.State == "cancelled" && !out.CanContinue {
		return out, nil
	}
	if !out.CanCancel {
		return out, saasintegration.ErrActivationConflict
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_domain_switches SET reserved=0 WHERE task_id=? AND reserved=1`, out.Task)); err != nil {
		return out, err
	}
	if err := s.cancelQueuedSaaSTask(ctx, tx, out.Task, resource, saasActivationOperation, "saas.domain.cancel", out.State, false, ip, authorize); err != nil {
		return out, err
	}
	out.State, out.CanCancel = "cancelled", false
	return out, nil
}

func (s *Store) ContinueDomainSwitch(ctx context.Context, key saasintegration.ActivationKey, resource string, grant saasintegration.ProvisionGrant,
	ip string, taken func(model.Config, int, string) (bool, bool), authorize func() bool) (saasintegration.DomainSwitchRecord, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return saasintegration.DomainSwitchRecord{}, err
	}
	defer tx.Rollback()
	out, err := readDomainSwitch(ctx, tx, key, resource)
	if err != nil {
		return out, err
	}
	if authorize == nil || !authorize() {
		return out, saasintegration.ErrActivationDenied
	}
	if !out.CanContinue {
		return out, saasintegration.ErrActivationConflict
	}
	var payload string
	if err := tx.QueryRowContext(ctx, `SELECT payload FROM tasks WHERE id=? AND resource_id=? AND operation=?`, out.Task, resource, saasActivationOperation).Scan(&payload); err != nil {
		return out, err
	}
	var op model.Operation
	if err := s.decode(payload, &op); err != nil {
		return out, err
	}
	if _, err := s.validateDomainSwitch(ctx, tx, key, op, out, taken); err != nil {
		return out, err
	}
	for _, lock := range s.taskKeys(tx, op) {
		var busy bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_resource_locks l JOIN tasks t ON t.id=l.task_id
 WHERE l.resource_key=? AND t.state IN ('queued','running') AND t.id<>?)`, lock, out.Task).Scan(&busy); err != nil {
			return out, err
		}
		if busy {
			return out, saasintegration.ErrActivationBusy
		}
	}
	op.Params["saasCertificate"], op.Params["saasCertificateExpiry"] = grant.Fingerprint, grant.Expires
	now := Now()
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state='queued',error='',payload=?,updated_at=? WHERE id=? AND state=?`,
		s.encode(op), now, out.Task, out.State)); err != nil {
		return out, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES('saas.domain.continue',?,?,?)`, resource, ip, now); err != nil {
		return out, err
	}
	if !authorize() {
		return out, saasintegration.ErrActivationDenied
	}
	out.State, out.CanContinue = "queued", false
	return out, tx.Commit()
}

func fenceSaaSDomainSite(ctx context.Context, q queryRower, id string) error {
	return fenceSaaSDomainSiteExceptPreparation(ctx, q, id, false)
}

func fenceSaaSDomainSiteExceptPreparation(ctx context.Context, q queryRower, id string, exempt bool) error {
	if !exempt {
		if err := fenceSaaSDomainPreparation(ctx, q, id); err != nil {
			return err
		}
	}
	if err := fenceSaaSReleaseReclaim(ctx, q, id, ""); err != nil {
		return err
	}
	var pending bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_domain_switches WHERE resource_id=? AND reserved=1
 UNION ALL SELECT 1 FROM saas_site_alias_requests WHERE resource_id=? AND state IN ('reserved','started'))`, id, id).Scan(&pending); err != nil {
		return err
	}
	if pending {
		return saasintegration.ErrActivationBusy
	}
	return nil
}

// Panel writes participate in the same reservation as machine admission.
// These are normalized Host names, independent of port or document root.
// The site's ordinary validator still checks the rest of the binding syntax.
func fenceSaaSDomainBindings(tx *sql.Tx, site model.Resource) error {
	return fenceSaaSDomainBindingsExceptClaim(tx, site, nil)
}

func fenceSaaSDomainBindingsExceptClaim(tx *sql.Tx, site model.Resource, own *saasintegration.ProvisionKey) error {
	var key saasintegration.ProvisionKey
	if own != nil {
		key = *own
	}
	rows, err := tx.Query(`SELECT new_domain FROM saas_domain_switches WHERE resource_id!=? AND reserved=1
 UNION SELECT domain FROM saas_site_alias_requests WHERE domain<>'' AND state IN ('reserved','started')
 UNION SELECT domain FROM saas_site_alias_bindings
 UNION SELECT domain FROM saas_target_handoff_domain_names WHERE NOT(domain=? AND node_id=? AND principal=? AND request_id=?)`,
		site.ID, site.Config.String("domains"), key.Node, key.Principal, key.Request)
	if err != nil {
		return err
	}
	defer rows.Close()
	var pending []string
	for rows.Next() {
		var host string
		if err := rows.Scan(&host); err != nil {
			return err
		}
		pending = append(pending, host)
	}
	if err := rows.Err(); err != nil || len(pending) == 0 {
		return err
	}
	var extra []struct{ Host string }
	raw, err := json.Marshal(site.Config["subdirectoryBindings"])
	if err != nil || json.Unmarshal(raw, &extra) != nil {
		return saasintegration.ErrDomainTaken
	}
	bindings := strings.Fields(site.Config.String("domains"))
	for _, child := range extra {
		bindings = append(bindings, child.Host)
	}
	for _, input := range bindings {
		host := strings.ToLower(strings.TrimSpace(input))
		if name, _, err := net.SplitHostPort(host); err == nil {
			host = name
		}
		for _, target := range pending {
			if host == target || strings.HasPrefix(host, "*.") && strings.HasSuffix(target, host[1:]) {
				return saasintegration.ErrDomainTaken
			}
		}
	}
	return nil
}
