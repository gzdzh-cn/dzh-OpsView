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

func (s *Store) migrateV35() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`
CREATE TABLE IF NOT EXISTS saas_target_handoff_domain_preparations (
 node_id TEXT NOT NULL, principal TEXT NOT NULL, site_id TEXT NOT NULL UNIQUE, request_id TEXT NOT NULL,
 resource_id TEXT NOT NULL UNIQUE, database_id TEXT NOT NULL, task_id TEXT NOT NULL UNIQUE, admission_sha256 TEXT NOT NULL,
 effect_stage INTEGER NOT NULL DEFAULT 0 CHECK(effect_stage BETWEEN 0 AND 3),
 PRIMARY KEY(node_id,principal,request_id),
 FOREIGN KEY(node_id,principal,request_id) REFERENCES saas_target_handoff_domain_claims(node_id,principal,request_id),
 FOREIGN KEY(task_id) REFERENCES saas_provisions(task_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS saas_target_domain_preparation_db ON saas_target_handoff_domain_preparations(database_id) WHERE database_id<>'';
PRAGMA user_version=35;`); err != nil {
		return err
	}
	return tx.Commit()
}

type domainPreparation struct {
	Admission api.TargetHandoffDomainAdmission
	Proof     string
}

func domainPrepareKey(k api.ActivationKey) api.ProvisionKey {
	return api.ProvisionKey{Node: k.Node, Principal: k.Principal, Site: k.Site, Request: k.Request}
}

func activationKeyForPrepare(k api.ProvisionKey) api.ActivationKey {
	return api.ActivationKey{Node: k.Node, Principal: k.Principal, Site: k.Site, Request: k.Request}
}

func domainPreparationExists(ctx context.Context, q queryRower, key api.ProvisionKey) (bool, error) {
	var found bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_target_handoff_domain_preparations
 WHERE node_id=? AND principal=? AND request_id=?)`, key.Node, key.Principal, key.Request).Scan(&found)
	return found, err
}

func fenceSaaSDomainPreparation(ctx context.Context, q queryRower, resource string) error {
	var found bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM saas_target_handoff_domain_preparations p
 WHERE (p.resource_id=? OR (p.database_id<>'' AND p.database_id=?))
 AND NOT EXISTS(SELECT 1 FROM saas_target_handoff_domain_adoptions a WHERE a.resource_id=p.resource_id))`, resource, resource).Scan(&found)
	if err == nil && found {
		return api.ErrActivationBusy
	}
	return err
}

func readPreparationHold(ctx context.Context, tx *sql.Tx, key api.ActivationKey, p domainPreparation) (api.TargetHandoffDomainReservation, error) {
	r, _, err := readSaaSHandoffDomainReservationTx(ctx, tx, key, func(api.TargetHandoffDomainInput, string) bool { return true })
	if err == nil && (!r.Valid(key, p.Admission.TargetHandoffDomainInput) || r.ProofSHA != p.Proof || r.MySQLInstance != p.Admission.TargetMySQL()) {
		err = api.ErrActivationConflict
	}
	return r, err
}

// A verified admission can prepare only the primary entrance; the full
// reservation remains intact throughout. There is no ordinary preflight token.
func (s *Store) SubmitSaaSHandoffDomainPreparation(ctx context.Context, key api.ActivationKey,
	in api.TargetHandoffDomainAdmission, nginx string, nginxRevision, mysqlRevision int, grant api.ProvisionGrant,
	ip string, authorize func() bool, taken func(model.Config, int, string) (bool, bool)) (api.ProvisionReceipt, error) {
	var empty api.ProvisionReceipt
	spec, ok := in.PreparationSpec(key)
	proof, _ := in.Digest(key)
	if !ok || taken == nil || authorize == nil || !authorize() {
		return empty, api.ErrProvisionDenied
	}
	p := domainPreparation{in, proof}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	held, err := readPreparationHold(ctx, tx, key, p)
	if err != nil {
		return empty, err
	}
	pk := domainPrepareKey(key)
	if out, err := s.readDomainPreparationTx(ctx, tx, key, &p, func(api.TargetHandoffDomainInput, api.ProvisionSpec) bool { return authorize() }); !errors.Is(err, api.ErrProvisionMissing) {
		return out, err
	}
	deadline, _ := api.DomainHandoffDeadline(in.SiteExpiresAt)
	if !deadline.After(time.Now()) {
		return empty, api.ErrProvisionPreflight
	}
	if held.Nginx != nginx || held.NginxRevision != nginxRevision {
		return empty, api.ErrProvisionPreflight
	}
	if detached, err := isSaaSSiteDetached(ctx, tx, key.Node, key.Site, ""); err != nil || detached {
		return empty, errors.Join(err, api.ErrProvisionDenied)
	}
	if abandoned, err := isSaaSProvisionAbandoned(ctx, tx, pk); err != nil || abandoned {
		return empty, errors.Join(err, api.ErrProvisionAbandoned)
	}
	inst, err := s.saasProvisionInstance(ctx, tx, nginx, "nginx", nginxRevision)
	if err != nil || inst.Config.Int("port") != 80 {
		return empty, errors.Join(err, api.ErrProvisionPreflight)
	}
	if spec.MySQL != "" {
		if _, err := s.saasProvisionInstance(ctx, tx, spec.MySQL, "mysql", mysqlRevision); err != nil {
			return empty, err
		}
	} else if mysqlRevision != 0 {
		return empty, api.ErrProvisionConflict
	}
	for _, domain := range in.Domains.Names() {
		if err := s.checkSaaSAuthorityExceptClaim(ctx, tx, 80, domain, "", taken, &pk); err != nil {
			return empty, err
		}
	}
	out, err := s.insertSaaSProvisionTx(ctx, tx, pk, spec, nginx, nginxRevision, mysqlRevision, grant, ip, authorize, &p)
	if err != nil {
		return out, err
	}
	out.DomainAdmission = p.Proof
	if !authorize() {
		return empty, api.ErrProvisionDenied
	}
	return out, tx.Commit()
}

func SaaSDomainAdmissionFor(op model.Operation) (api.TargetHandoffDomainAdmission, bool) {
	var in api.TargetHandoffDomainAdmission
	raw, exists := op.Params["saasDomainAdmission"]
	if !exists {
		return in, false
	}
	data, err := json.Marshal(raw)
	if err == nil {
		_ = json.Unmarshal(data, &in)
	}
	return in, true // invalid data will fail closed as an invalid admission
}

// Cross-check the provenance, encrypted task payload and unchanged complete
// reservation. This is used for both the worker and the dedicated readback.
func (s *Store) validateDomainPreparationTx(ctx context.Context, tx *sql.Tx, key api.ActivationKey, task string,
	op model.Operation) (*domainPreparation, error) {
	in, marked := SaaSDomainAdmissionFor(op)
	var proof, resource, database, originTask string
	err := tx.QueryRowContext(ctx, `SELECT resource_id,database_id,task_id,admission_sha256 FROM saas_target_handoff_domain_preparations
 WHERE node_id=? AND principal=? AND site_id=? AND request_id=?`, key.Node, key.Principal, key.Site, key.Request).
		Scan(&resource, &database, &originTask, &proof)
	if !marked && errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil || !marked || task != originTask || op.Resource.ID != resource || op.Resource.Config.String("databaseId") != database {
		return nil, errors.Join(err, api.ErrProvisionConflict)
	}
	digest, ok := in.Digest(key)
	spec, valid := in.PreparationSpec(key)
	if !ok || !valid || digest != proof || provisionPayload(spec) != provisionPayload(SaaSProvisionSpecFor(op)) {
		return nil, api.ErrProvisionConflict
	}
	p := domainPreparation{in, proof}
	r, err := readPreparationHold(ctx, tx, key, p)
	if err != nil || r.Nginx != op.Resource.Config.String("instanceId") || r.NginxRevision != op.Params.Int("saasNginxRevision") {
		return nil, errors.Join(err, api.ErrProvisionConflict)
	}
	return &p, nil
}

func (s *Store) ReadSaaSHandoffDomainPreparation(ctx context.Context, key api.ActivationKey, expected *api.TargetHandoffDomainAdmission,
	authorize func(api.TargetHandoffDomainInput, api.ProvisionSpec) bool) (api.ProvisionReceipt, error) {
	var exact *domainPreparation
	if expected != nil {
		digest, ok := expected.Digest(key)
		if !ok {
			return api.ProvisionReceipt{}, api.ErrProvisionConflict
		}
		exact = &domainPreparation{*expected, digest}
	}
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return api.ProvisionReceipt{}, err
	}
	defer tx.Rollback()
	return s.readDomainPreparationTx(ctx, tx, key, exact, authorize)
}

func (s *Store) readDomainPreparationTx(ctx context.Context, tx *sql.Tx, key api.ActivationKey, exact *domainPreparation,
	authorize func(api.TargetHandoffDomainInput, api.ProvisionSpec) bool) (api.ProvisionReceipt, error) {
	pk := domainPrepareKey(key)
	r, site, digest, err := readSaaSProvision(ctx, tx, pk)
	if err != nil {
		return api.ProvisionReceipt{}, err
	}
	if site != key.Site {
		return api.ProvisionReceipt{}, api.ErrProvisionConflict
	}
	var enc string
	if err := tx.QueryRowContext(ctx, `SELECT payload FROM tasks WHERE id=? AND operation='site.saas-prepare'`, r.Task).Scan(&enc); err != nil {
		return api.ProvisionReceipt{}, err
	}
	var op model.Operation
	if err := s.decode(enc, &op); err != nil {
		return api.ProvisionReceipt{}, err
	}
	p, err := s.validateDomainPreparationTx(ctx, tx, key, r.Task, op)
	if err != nil || p == nil || exact != nil && p.Proof != exact.Proof {
		return api.ProvisionReceipt{}, errors.Join(err, api.ErrProvisionConflict)
	}
	spec := SaaSProvisionSpecFor(op)
	if provisionPayload(spec) != digest || authorize == nil || !authorize(p.Admission.TargetHandoffDomainInput, spec) {
		return api.ProvisionReceipt{}, api.ErrProvisionDenied
	}
	if err := readDomainPreparationContinuation(ctx, tx, &r); err != nil {
		return api.ProvisionReceipt{}, err
	}
	r.DomainAdmission = p.Proof
	return r, nil
}

// Persist the boundary before each executor side effect. A lease taken before
// the boundary is safe to resume; a crossed boundary requires observation.
const (
	DomainPrepareReserved = iota
	DomainPrepareDatabaseStarted
	DomainPrepareDatabaseReady
	DomainPrepareSiteStarted
)

func readDomainPreparationContinuation(ctx context.Context, q queryRower, r *api.ProvisionReceipt) error {
	var phase int
	var pending bool
	err := q.QueryRowContext(ctx, `SELECT p.effect_stage, r.status='pending' FROM saas_target_handoff_domain_preparations p
 JOIN resources r ON r.id=p.resource_id WHERE p.task_id=?`, r.Task).Scan(&phase, &pending)
	if err != nil {
		return err
	}
	recoverable := pending && (r.State == "failed" || r.State == "interrupted" || r.State == "cancelled")
	r.CanResume = recoverable && (phase == DomainPrepareReserved || phase == DomainPrepareDatabaseReady)
	r.CanReconcile = recoverable && (phase == DomainPrepareDatabaseStarted || phase == DomainPrepareSiteStarted)
	return nil
}

func (s *Store) SaaSDomainPreparationStage(ctx context.Context, task string) (int, error) {
	var stage int
	err := s.DB.QueryRowContext(ctx, `SELECT p.effect_stage FROM saas_target_handoff_domain_preparations p
 JOIN tasks t ON t.id=p.task_id WHERE p.task_id=? AND t.state='running' AND t.operation='site.saas-prepare'`, task).Scan(&stage)
	return stage, err
}

func (s *Store) StartSaaSDomainPreparationEffect(ctx context.Context, task string, stage int) error {
	if stage != DomainPrepareDatabaseStarted && stage != DomainPrepareSiteStarted {
		return ErrRevision
	}
	return activationWriteOne(s.DB.ExecContext(ctx, `UPDATE saas_target_handoff_domain_preparations
 SET effect_stage=? WHERE task_id=?
 AND ((?=1 AND effect_stage=0 AND database_id<>'') OR
      (?=3 AND ((database_id='' AND effect_stage=0) OR (database_id<>'' AND effect_stage=2))))
 AND EXISTS(SELECT 1 FROM tasks t WHERE t.id=task_id AND t.state='running' AND t.operation='site.saas-prepare')`, stage, task, stage, stage))
}

// Only the original running task may record the empty database. The next
// effect is safe to start only once the resource and its phase both commit.
func (s *Store) CompleteSaaSHandoffPreparationDatabase(task string, db model.Resource) error {
	if db.Kind != "database" || db.Status != "ready" {
		return ErrRevision
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	err = activationWriteOne(tx.Exec(`UPDATE saas_target_handoff_domain_preparations SET effect_stage=2
 WHERE task_id=? AND database_id=? AND effect_stage=1
 AND EXISTS(SELECT 1 FROM tasks t WHERE t.id=task_id AND t.state='running' AND t.operation='site.saas-prepare')`, task, db.ID))
	if err != nil {
		return err
	}
	err = activationWriteOne(tx.Exec(`UPDATE resources SET config=?,status='ready',revision=revision+1,updated_at=?
 WHERE id=? AND kind='database' AND status='pending' AND revision=?`, s.encode(db.Config), Now(), db.ID, db.Revision))
	if err != nil {
		return err
	}
	return tx.Commit()
}
