package dao

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
)

func (s *Store) migrateV37() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`
CREATE TABLE IF NOT EXISTS saas_target_handoff_domain_ingress (
 node_id TEXT NOT NULL, principal TEXT NOT NULL, request_id TEXT NOT NULL,
 task_id TEXT NOT NULL UNIQUE, resource_version INTEGER NOT NULL, admission_sha256 TEXT NOT NULL,
 cert_set_sha256 TEXT NOT NULL, ingress_sha256 TEXT NOT NULL DEFAULT '',
 PRIMARY KEY(node_id,principal,request_id),
 FOREIGN KEY(node_id,principal,request_id) REFERENCES saas_target_handoff_domain_preparations(node_id,principal,request_id),
 FOREIGN KEY(task_id) REFERENCES tasks(id)
);
PRAGMA user_version=37;`); err != nil {
		return err
	}
	return tx.Commit()
}

func readTargetDomainIngress(ctx context.Context, tx *sql.Tx, key api.ActivationKey) (api.TargetHandoffDomainIngressReceipt, error) {
	out := api.TargetHandoffDomainIngressReceipt{Node: key.Node, Site: key.Site, Request: key.Request}
	err := tx.QueryRowContext(ctx, `SELECT i.task_id,i.resource_version,i.admission_sha256,i.cert_set_sha256,t.state,i.ingress_sha256
 FROM saas_target_handoff_domain_ingress i JOIN saas_target_handoff_domain_preparations p USING(node_id,principal,request_id)
 JOIN tasks t ON t.id=i.task_id AND t.resource_id=p.resource_id AND t.operation=?
 WHERE p.node_id=? AND p.principal=? AND p.site_id=? AND p.request_id=?`, api.TargetHandoffDomainIngressOperation,
		key.Node, key.Principal, key.Site, key.Request).Scan(&out.Task, &out.Version, &out.Admission, &out.CertificateSet, &out.State, &out.Ingress)
	if errors.Is(err, sql.ErrNoRows) {
		return out, api.ErrActivationMissing
	}
	if err != nil {
		return out, err
	}
	if out.State == "succeeded" {
		out.State = "ingress_stopped"
	}
	if !out.Valid(key) {
		return out, api.ErrActivationConflict
	}
	return out, nil
}

func (s *Store) targetDomainIngressReceipt(ctx context.Context, tx *sql.Tx, key api.ActivationKey, use *api.TargetHandoffDomainIngressSpec,
	auth api.DomainPreparationAuthorization) (model.Resource, api.ProvisionReceipt, api.TargetHandoffDomainIngressReceipt, error) {
	domain := ""
	var exact *api.TargetHandoffDomainCertificateSpec
	if use != nil {
		if !use.Valid(key) {
			return model.Resource{}, api.ProvisionReceipt{}, api.TargetHandoffDomainIngressReceipt{}, api.ErrActivationConflict
		}
		domain, exact = use.Domains.Primary, &use.TargetHandoffDomainCertificateSpec
	}
	site, prep, err := s.targetDomainCertificateSite(ctx, tx, key, domain, exact, auth)
	if err != nil {
		return site, prep, api.TargetHandoffDomainIngressReceipt{}, err
	}
	out, err := readTargetDomainIngress(ctx, tx, key)
	if err == nil && (out.Version != prep.Revision || out.Admission != prep.DomainAdmission || use != nil && out.CertificateSet != use.CertificateSet) {
		err = api.ErrActivationConflict
	}
	return site, prep, out, err
}

func (s *Store) ReadSaaSTargetDomainIngress(ctx context.Context, key api.ActivationKey, auth api.DomainPreparationAuthorization) (api.TargetHandoffDomainIngressReceipt, error) {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return api.TargetHandoffDomainIngressReceipt{}, err
	}
	defer tx.Rollback()
	_, _, out, err := s.targetDomainIngressReceipt(ctx, tx, key, nil, auth)
	return out, err
}

func targetDomainIngressSet(ctx context.Context, tx *sql.Tx, key api.ActivationKey, in api.TargetHandoffDomainIngressSpec) (api.TargetHandoffDomainCertificateSet, error) {
	set, err := assembleTargetDomainCertificates(ctx, tx, key, in.TargetHandoffDomainCertificateSpec)
	if err != nil {
		return set, err
	}
	digest, ok := set.Digest(key, in.TargetHandoffDomainAdmission, time.Now())
	if !ok || digest != in.CertificateSet {
		return set, api.ErrActivationConflict
	}
	return set, nil
}

func (s *Store) QueueSaaSTargetDomainIngress(ctx context.Context, key api.ActivationKey, in api.TargetHandoffDomainIngressSpec, grant api.ProvisionGrant,
	ip string, resume bool, auth api.DomainPreparationAuthorization) (api.TargetHandoffDomainIngressReceipt, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return api.TargetHandoffDomainIngressReceipt{}, err
	}
	defer tx.Rollback()
	site, prep, out, err := s.targetDomainIngressReceipt(ctx, tx, key, &in, auth)
	if err == nil {
		if !resume || out.State == "queued" || out.State == "running" || out.State == "ingress_stopped" {
			return out, nil
		}
	} else if site.ID == "" || prep.Task == "" || !errors.Is(err, api.ErrActivationMissing) || resume {
		return out, err
	}
	if _, err := targetDomainIngressSet(ctx, tx, key, in); err != nil {
		return out, err
	}
	param := model.Config{"saasNode": key.Node, "saasPrincipal": key.Principal, "saasSite": key.Site, "saasRequest": key.Request,
		"saasAdmission": in.TargetHandoffDomainAdmission, "saasCertificateSetSHA": in.CertificateSet,
		"saasCertificate": grant.Fingerprint, "saasCertificateExpiry": grant.Expires}
	op := model.Operation{Name: api.TargetHandoffDomainIngressOperation, Resource: site, Params: param}
	action := "saas.handoff.target.domains.install:"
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
		action = "saas.handoff.target.domains.install.continue:"
	} else {
		task, err := s.enqueueTxWithDomainPreparation(tx, op, "", "", "", "", site.ID)
		if err != nil {
			return out, errors.Join(api.ErrActivationBusy, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO saas_target_handoff_domain_ingress
 (node_id,principal,request_id,task_id,resource_version,admission_sha256,cert_set_sha256) VALUES(?,?,?,?,?,?,?)`,
			key.Node, key.Principal, key.Request, task.ID, prep.Revision, prep.DomainAdmission, in.CertificateSet); err != nil {
			return out, err
		}
		out = api.TargetHandoffDomainIngressReceipt{Node: key.Node, Site: key.Site, Request: key.Request, Task: task.ID,
			Version: prep.Revision, Admission: prep.DomainAdmission, CertificateSet: in.CertificateSet, State: "queued"}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit(action,resource_id,ip,created_at) VALUES(?,?,?,?)`, action+key.Principal, site.ID, ip, Now()); err != nil {
		return out, err
	}
	spec, ok := in.PreparationSpec(key)
	if !ok || auth == nil || !auth(in.TargetHandoffDomainInput, spec) {
		return out, api.ErrActivationDenied
	}
	return out, tx.Commit()
}

func (s *Store) ValidateSaaSTargetDomainIngress(ctx context.Context, key api.ActivationKey, in api.TargetHandoffDomainIngressSpec,
	task, siteID, phase string, auth api.DomainPreparationAuthorization) (model.Resource, api.TargetHandoffDomainIngressReceipt, api.TargetHandoffDomainCertificateSet, error) {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return model.Resource{}, api.TargetHandoffDomainIngressReceipt{}, api.TargetHandoffDomainCertificateSet{}, err
	}
	defer tx.Rollback()
	site, _, out, err := s.targetDomainIngressReceipt(ctx, tx, key, &in, auth)
	if err != nil {
		return site, out, api.TargetHandoffDomainCertificateSet{}, err
	}
	if out.State != phase || task != "" && out.Task != task || siteID != "" && site.ID != siteID {
		return site, out, api.TargetHandoffDomainCertificateSet{}, api.ErrActivationConflict
	}
	set, err := targetDomainIngressSet(ctx, tx, key, in)
	return site, out, set, err
}

func (s *Store) CompleteSaaSTargetDomainIngress(ctx context.Context, key api.ActivationKey, site model.Resource, in api.TargetHandoffDomainIngressSpec,
	out api.TargetHandoffDomainIngressReceipt, auth api.DomainPreparationAuthorization) error {
	if !out.Valid(key) || out.Verified || out.State != "ingress_stopped" {
		return api.ErrActivationConflict
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	current, _, row, err := s.targetDomainIngressReceipt(ctx, tx, key, &in, auth)
	expected := out
	expected.State, expected.Ingress = "running", ""
	if err != nil || row != expected || current.ID != site.ID || current.Revision != site.Revision {
		return errors.Join(err, api.ErrActivationConflict)
	}
	if _, err := targetDomainIngressSet(ctx, tx, key, in); err != nil {
		return err
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE saas_target_handoff_domain_ingress SET ingress_sha256=?
 WHERE task_id=? AND ingress_sha256=''`, out.Ingress, out.Task)); err != nil {
		return err
	}
	if err := activationWriteOne(tx.ExecContext(ctx, `UPDATE tasks SET state='succeeded',error='',updated_at=? WHERE id=? AND resource_id=? AND operation=? AND state='running'`,
		Now(), out.Task, site.ID, api.TargetHandoffDomainIngressOperation)); err != nil {
		return err
	}
	spec, ok := in.PreparationSpec(key)
	if !ok || auth == nil || !auth(in.TargetHandoffDomainInput, spec) {
		return api.ErrActivationDenied
	}
	return tx.Commit()
}
