package dao

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
)

func (s *Store) migrateV38() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`
CREATE TABLE IF NOT EXISTS saas_target_handoff_domain_runtime (
 node_id TEXT NOT NULL, principal TEXT NOT NULL, request_id TEXT NOT NULL,
 task_id TEXT NOT NULL UNIQUE, payload_receipt_id TEXT NOT NULL UNIQUE,
 resource_version INTEGER NOT NULL, manifest_sha256 TEXT NOT NULL, proof TEXT NOT NULL DEFAULT '',
 PRIMARY KEY(node_id,principal,request_id),
 FOREIGN KEY(node_id,principal,request_id) REFERENCES saas_target_handoff_domain_preparations(node_id,principal,request_id),
 FOREIGN KEY(payload_receipt_id) REFERENCES saas_target_handoffs(receipt_id),
 FOREIGN KEY(task_id) REFERENCES tasks(id)
);
PRAGMA user_version=38;`); err != nil {
		return err
	}
	return tx.Commit()
}

type targetDomainRuntimeRecord struct {
	site    model.Resource
	binding api.TargetDomainReleaseBinding
	input   TargetDomainPayloadBinding
}

func (s *Store) targetDomainRuntimeRecord(ctx context.Context, tx *sql.Tx, key api.ActivationKey, auth api.DomainPreparationAuthorization) (targetDomainRuntimeRecord, error) {
	var none targetDomainRuntimeRecord
	payload, err := s.targetDomainPayload(ctx, tx, key, auth)
	if err != nil {
		return none, err
	}
	target := payload.Binding
	row, stored, err := readTargetHandoff(ctx, tx, key, target.Resource)
	if err != nil || stored != target || row.State != "staged" {
		return none, errors.Join(err, api.ErrActivationConflict)
	}
	site, err := s.activationResource(ctx, tx, target.Resource)
	if err != nil || site.Revision != target.Version || site.Config.String("configHash") != target.Ingress {
		return none, errors.Join(err, api.ErrActivationConflict)
	}
	return targetDomainRuntimeRecord{site, api.TargetDomainReleaseBinding{Target: target, Receipt: row.Receipt}, payload}, nil
}

func (r targetDomainRuntimeRecord) permitted(key api.ActivationKey, auth api.DomainPreparationAuthorization) bool {
	spec, ok := r.input.Input.PreparationSpec(key)
	return ok && auth != nil && auth(r.input.Input.TargetHandoffDomainInput, spec)
}

func readTargetDomainRuntime(ctx context.Context, tx *sql.Tx, key api.ActivationKey, current targetDomainRuntimeRecord) (api.TargetDomainRuntimeReceipt, error) {
	out := api.TargetDomainRuntimeReceipt{Node: key.Node, Site: key.Site, Request: key.Request}
	var proof string
	err := tx.QueryRowContext(ctx, `SELECT r.task_id,r.payload_receipt_id,r.resource_version,r.manifest_sha256,t.state,r.proof
 FROM saas_target_handoff_domain_runtime r JOIN saas_target_handoff_domain_preparations p USING(node_id,principal,request_id)
 JOIN tasks t ON t.id=r.task_id AND t.resource_id=p.resource_id AND t.operation=?
 WHERE p.node_id=? AND p.principal=? AND p.site_id=? AND p.request_id=?`, api.TargetHandoffDomainRuntimeInstall,
		key.Node, key.Principal, key.Site, key.Request).Scan(&out.Task, &out.Payload, &out.Version, &out.Manifest, &out.State, &proof)
	if errors.Is(err, sql.ErrNoRows) {
		return out, api.ErrActivationMissing
	}
	if err != nil {
		return out, err
	}
	if out.State == "succeeded" {
		out.State = "installed_disabled"
		if json.Unmarshal([]byte(proof), &out.Proof) != nil {
			return out, api.ErrActivationConflict
		}
	} else if proof != "" {
		return out, api.ErrActivationConflict
	}
	if !out.Valid(key) || out.TargetDomainRuntimeSpec != current.binding.RuntimeSpec() ||
		out.Proof != nil && !current.matches(*out.Proof) {
		return out, api.ErrActivationConflict
	}
	return out, nil
}

func (r targetDomainRuntimeRecord) matches(proof api.TargetDomainRuntimeProof) bool {
	q := r.binding.Target
	return proof.Domains == q.Claim().DomainsSHA && proof.Certificates == q.Group.Set &&
		proof.Ingress != q.Group.Ingress && proof.PolicyVersion == SiteInitialPolicyVersion(r.site) &&
		proof.MySQLContent == q.MySQL.Database.Content
}

func (s *Store) ValidateTargetDomainRuntime(ctx context.Context, key api.ActivationKey, auth api.DomainPreparationAuthorization) (model.Resource, api.TargetDomainReleaseBinding, api.TargetDomainRuntimeReceipt, error) {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return model.Resource{}, api.TargetDomainReleaseBinding{}, api.TargetDomainRuntimeReceipt{}, err
	}
	defer tx.Rollback()
	current, err := s.targetDomainRuntimeRecord(ctx, tx, key, auth)
	if err != nil {
		return current.site, current.binding, api.TargetDomainRuntimeReceipt{}, err
	}
	out, err := readTargetDomainRuntime(ctx, tx, key, current)
	return current.site, current.binding, out, err
}

func (s *Store) QueueTargetDomainRuntime(ctx context.Context, key api.ActivationKey, in api.TargetDomainRuntimeSpec,
	grant api.ProvisionGrant, ip string, resume bool, auth api.DomainPreparationAuthorization) (api.TargetDomainRuntimeReceipt, error) {
	var out api.TargetDomainRuntimeReceipt
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	current, err := s.targetDomainRuntimeRecord(ctx, tx, key, auth)
	if err != nil {
		return out, err
	}
	if in != current.binding.RuntimeSpec() {
		return out, api.ErrActivationConflict
	}
	out, err = readTargetDomainRuntime(ctx, tx, key, current)
	if err == nil {
		if !resume || out.State == "queued" || out.State == "running" || out.State == "installed_disabled" {
			return out, nil
		}
	} else if !errors.Is(err, api.ErrActivationMissing) || resume {
		return out, err
	}

	site, binding := current.site, current.binding
	op := model.Operation{Name: api.TargetHandoffDomainRuntimeInstall, Resource: site,
		Params: model.Config{"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request,
			"saasDomainRelease": binding, "saasCertificate": grant.Fingerprint, "saasCertificateExpiry": grant.Expires}}
	action := "saas.handoff.target.domains.restore:"
	if resume {
		var locked bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_resource_locks a JOIN task_resource_locks b ON a.resource_key=b.resource_key
 JOIN tasks t ON t.id=b.task_id WHERE a.task_id=? AND t.state IN ('queued','running'))`, out.Task).Scan(&locked); err != nil {
			return out, err
		}
		if locked {
			return out, api.ErrActivationBusy
		}
		if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state='queued',error='',payload=?,updated_at=?
 WHERE id=? AND operation=? AND state IN ('interrupted','failed','cancelled')`, s.encode(op), Now(), out.Task, op.Name)); err != nil {
			return out, err
		}
		out.State = "queued"
		action = "saas.handoff.target.domains.restore.continue:"
	} else {
		task, err := s.enqueueTxWithDomainPreparation(tx, op, "", "", "", binding.Receipt, site.ID)
		if err != nil {
			return out, errors.Join(err, api.ErrActivationBusy)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO saas_target_handoff_domain_runtime
 (node_id,principal,request_id,task_id,payload_receipt_id,resource_version,manifest_sha256) VALUES(?,?,?,?,?,?,?)`,
			key.Node, key.Principal, key.Request, task.ID, in.Payload, in.Version, in.Manifest); err != nil {
			return out, err
		}
		out = api.TargetDomainRuntimeReceipt{TargetDomainRuntimeSpec: in, Node: key.Node, Site: key.Site, Request: key.Request, Task: task.ID, State: "queued"}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES(?,?,?,?)`, action+key.Principal, site.ID, ip, Now()); err != nil {
		return out, err
	}
	if !current.permitted(key, auth) {
		return out, api.ErrActivationDenied
	}
	return out, tx.Commit()
}

func (s *Store) CompleteTargetDomainRuntime(ctx context.Context, key api.ActivationKey, binding api.TargetDomainReleaseBinding,
	task string, proof api.TargetDomainRuntimeProof, auth api.DomainPreparationAuthorization) error {
	if !proof.Valid(key) {
		return api.ErrActivationConflict
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	current, err := s.targetDomainRuntimeRecord(ctx, tx, key, auth)
	if err != nil || current.binding != binding || !current.matches(proof) {
		return errors.Join(err, api.ErrActivationConflict)
	}
	row, err := readTargetDomainRuntime(ctx, tx, key, current)
	if err != nil || row.Task != task || row.State != "running" {
		return errors.Join(err, api.ErrActivationConflict)
	}
	raw, err := json.Marshal(proof)
	if err != nil {
		return err
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_target_handoff_domain_runtime SET proof=?
 WHERE task_id=? AND proof=''`, string(raw), task)); err != nil {
		return err
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state='succeeded',error='',updated_at=?
 WHERE id=? AND resource_id=? AND operation=? AND state='running'`, Now(), task, current.site.ID, api.TargetHandoffDomainRuntimeInstall)); err != nil {
		return err
	}
	if !current.permitted(key, auth) {
		return api.ErrActivationDenied
	}
	return tx.Commit()
}
