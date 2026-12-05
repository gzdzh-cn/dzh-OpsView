package dao

import (
	"context"
	"database/sql"
	"errors"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
)

type TargetDomainPayloadBinding struct {
	Binding api.SaaSTargetHandoffBinding
	Input   api.TargetHandoffDomainIngressSpec
	Receipt api.TargetHandoffDomainIngressReceipt
}

// Resolve the held preparation only for this dedicated protocol. Resource
// IDs or certificate paths are never supplied or returned by its machine API.
func (s *Store) TargetDomainPayload(ctx context.Context, key api.ActivationKey, auth api.DomainPreparationAuthorization) (TargetDomainPayloadBinding, error) {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return TargetDomainPayloadBinding{}, err
	}
	defer tx.Rollback()
	return s.targetDomainPayload(ctx, tx, key, auth)
}

func (s *Store) targetDomainPayload(ctx context.Context, tx *sql.Tx, key api.ActivationKey, auth api.DomainPreparationAuthorization) (TargetDomainPayloadBinding, error) {
	var none TargetDomainPayloadBinding
	var sealed string
	err := tx.QueryRowContext(ctx, `SELECT t.payload FROM saas_target_handoff_domain_preparations p
 JOIN tasks t ON t.id=p.task_id AND t.resource_id=p.resource_id AND t.operation='site.saas-prepare' AND t.state='succeeded'
 WHERE p.node_id=? AND p.principal=? AND p.request_id=? AND p.site_id=? AND p.effect_stage=3`, key.Node, key.Principal, key.Request, key.Site).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return none, api.ErrActivationMissing
	}
	if err != nil {
		return none, err
	}
	var task model.Operation
	if err := s.decode(sealed, &task); err != nil {
		return none, err
	}
	admit, ok := SaaSDomainAdmissionFor(task)
	if !ok || !admit.Valid(key) {
		return none, api.ErrActivationConflict
	}
	site, prep, receipt, err := s.targetDomainIngressReceipt(ctx, tx, key, nil, auth)
	if err != nil {
		return none, err
	}
	in := api.TargetHandoffDomainIngressSpec{TargetHandoffDomainCertificateSpec: api.TargetHandoffDomainCertificateSpec{
		TargetHandoffDomainAdmission: admit, ResourceVersion: prep.Revision}, CertificateSet: receipt.CertificateSet}
	proof, ok := admit.Digest(key)
	if !ok || receipt.State != "ingress_stopped" || receipt.Admission != proof ||
		site.ID != task.Resource.ID || !activationSitePolicyAvailable(site) {
		return none, api.ErrActivationConflict
	}
	if _, err := targetDomainIngressSet(ctx, tx, key, in); err != nil {
		return none, err
	}
	// Recheck the original node and Nginx revision, too. The read-only
	// ingress task history alone does not qualify a target for data transfer.
	if fresh, _, err := s.targetDomainCertificateSite(ctx, tx, key, admit.Domains.Primary, &in.TargetHandoffDomainCertificateSpec, auth); err != nil || fresh.ID != site.ID || fresh.Revision != site.Revision {
		return none, errors.Join(err, api.ErrActivationConflict)
	}
	binding := api.SaaSTargetHandoffBinding{Attestation: admit.Attestation, MySQL: admit.MySQL, Principal: key.Principal,
		Resource: site.ID, Version: site.Revision, Ingress: site.Config.String("configHash"),
		Group: api.TargetHandoffGroupProof{Task: receipt.Task, Admission: receipt.Admission, Set: receipt.CertificateSet, Ingress: receipt.Ingress}}
	if binding.IsMySQL() {
		db, err := s.saasDedicatedDatabaseBindingTx(ctx, tx, domainPrepareKey(key), site.ID, false)
		d := binding.MySQL.Database
		if err != nil || db.Config.String("instanceId") != d.TargetServer || db.Config.String("saasMySQLTargetRequest") != key.Request ||
			site.Config.String("saasMySQLTargetRequest") != key.Request || db.Config.String("privilege") != d.Privilege ||
			db.Config.String("encoding") != d.Charset || db.Config.String("collation") != d.Collation ||
			db.Config.Bool("saasMySQLMessages") != d.Messages || site.Config.Bool("saasMySQLMessages") != d.Messages {
			return none, errors.Join(err, api.ErrActivationConflict)
		}
		if pending, err := databaseMutationPending(ctx, tx, db.ID); err != nil || pending {
			return none, errors.Join(err, api.ErrActivationBusy)
		}
		binding.Database, binding.DatabaseVersion = db.ID, db.Revision
	} else if site.Config.String("databaseId") != "" {
		return none, api.ErrActivationConflict
	}
	if !binding.For(key, site.ID) {
		return none, api.ErrActivationConflict
	}
	return TargetDomainPayloadBinding{binding, in, receipt}, nil
}
