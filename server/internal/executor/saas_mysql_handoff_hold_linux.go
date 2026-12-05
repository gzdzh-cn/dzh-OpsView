//go:build linux

package executor

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/security"
)

const saasMySQLHandoffHold = "mysql-target-hold.json"

type saasMySQLHandoffHoldBinding struct {
	Target                        saasintegration.ActivationKey
	SiteResource, Database        string
	SiteRevision, DatabaseVersion int
	Signature                     string
}

type saasMySQLHandoffHoldReceipt struct {
	Binding             saasMySQLHandoffHoldBinding
	TargetServer        saasMySQLMigrationServer
	TargetAccount       saasMySQLRecycleObservation
	EmptyTarget, Staged saasMySQLDatabaseSnapshot
	Schema              string
}

func saasMySQLHandoffPrepared(key saasintegration.ActivationKey, site, ref model.Resource) bool {
	return site.Kind == "site" && saasID.MatchString(site.ID) && site.Status == "stopped" && site.Revision >= 1 &&
		site.Config.Bool("disabled") && site.Config.String("databaseId") == ref.ID && site.Config.String("saasManagedRevision") == "" &&
		saasDigest.MatchString(site.Config.String("saasPrepareProof")) &&
		site.Config.String("saasPrepareOwner") == saasPreparedOwnerDigest(key.Node, key.Principal, key.Site, site.ID)
}

// Prove an isolated candidate and bind it to the prepared target's identity.
// The caller must hold both site and DB locks. verifyStopped checks the actual
// HTTP/HTTPS entrance and suspended site/relay services at the same baseline.
// No target tables or accounts are modified. A repeat reads the private hold,
// so a lost response never imports again or substitutes another scratch schema.
func (e *Engine) holdSaaSMySQLHandoffTarget(ctx context.Context, key saasintegration.ActivationKey, a saasintegration.MySQLHandoffAttestation,
	peer ed25519.PublicKey, site, ref model.Resource, control, bundle *os.Root, vault *security.Vault,
	write bool, verifyStopped func() error) (saasMySQLHandoffHoldReceipt, error) {
	var empty saasMySQLHandoffHoldReceipt
	if !key.Valid() || key.Node != a.TargetNode || key.Site != a.Site || key.Request != a.TargetRequest || !a.Verify(peer) ||
		!saasMySQLHandoffPrepared(key, site, ref) ||
		site.Config.Bool("saasMySQLMessages") != a.Database.Messages || ref.Revision < 1 || verifyStopped == nil ||
		control == nil || saasCheckManagedDir(control, ".", 0, 0, 0700) != nil {
		return empty, errSaaSConflict
	}
	binding := saasMySQLHandoffHoldBinding{Target: key, SiteResource: site.ID, SiteRevision: site.Revision, Database: ref.ID,
		DatabaseVersion: ref.Revision, Signature: a.Signature}
	checkTarget := func() (saasMySQLHandoffHoldReceipt, model.Resource, error) {
		if err := verifyStopped(); err != nil {
			return empty, model.Resource{}, err
		}
		actual, instance, ok := e.saasMySQLLocalDatabase(ref, key.Site)
		if !ok || actual.Config.String("password") != ref.Config.String("password") || instance.ID != a.Database.TargetServer ||
			actual.Config.Bool("saasMySQLMessages") != a.Database.Messages {
			return empty, model.Resource{}, errSaaSConflict
		}
		server, err := e.saasMySQLMigrationServer(ctx, instance, true)
		if err != nil || server.UUID == a.Database.ServerUUID || server.CaseMode != a.Database.CaseMode {
			return empty, model.Resource{}, errSaaSConflict
		}
		account, err := e.saasMySQLObserveRecycle(ctx, instance, actual, key.Site)
		if err != nil || !account.Present || account.Server != server.UUID || account.Level != a.Database.Privilege ||
			e.saasMySQLIsolatedRecycle(ctx, instance, actual) != nil {
			return empty, model.Resource{}, errSaaSConflict
		}
		tables, err := e.saasMySQLRestoreTables(ctx, instance, actual.Name)
		if err != nil || len(tables) != 0 {
			return empty, model.Resource{}, fmt.Errorf("MySQL handoff target is not empty: %w", errSaaSConflict)
		}
		if n, err := e.saasMySQLRecycleSessions(ctx, instance, actual); err != nil || n != 0 {
			return empty, model.Resource{}, errSaaSConflict
		}
		baseline, err := e.saasMySQLRecycleSnapshot(ctx, instance, actual)
		if err != nil || baseline.Charset != a.Database.Charset || baseline.Collation != a.Database.Collation {
			return empty, model.Resource{}, fmt.Errorf("MySQL handoff target schema settings do not match: %w", errSaaSConflict)
		}
		return saasMySQLHandoffHoldReceipt{Binding: binding, TargetServer: server, TargetAccount: account, EmptyTarget: baseline}, instance, nil
	}
	proven, instance, err := checkTarget()
	if err != nil {
		return empty, err
	}
	matchStage := func(r saasMySQLHandoffHoldReceipt) error {
		if !saasRestoreStageName.MatchString(r.Schema) || r.Staged.Content != a.Database.Content ||
			e.saasMySQLMigrationNoHeldGrants(ctx, instance, r.Schema, r.Schema) != nil {
			return errSaaSConflict
		}
		live, err := e.saasMySQLRecycleSnapshot(ctx, instance, model.Resource{Name: r.Schema})
		if err != nil || live != r.Staged {
			return fmt.Errorf("MySQL handoff staged schema drift: %w", errSaaSConflict)
		}
		return nil
	}
	var saved saasMySQLHandoffHoldReceipt
	err = saasLoad(control, saasMySQLHandoffHold, &saved)
	if err == nil {
		baseline := saved
		baseline.Staged, baseline.Schema = saasMySQLDatabaseSnapshot{}, ""
		if baseline != proven {
			return empty, errSaaSConflict
		}
		if err := matchStage(saved); err != nil {
			return empty, err
		}
		return saved, nil
	}
	if !write || !errors.Is(err, os.ErrNotExist) {
		return empty, err
	}
	if err := e.stageSaaSMySQLHandoff(ctx, key, a, peer, bundle, vault, func(schema string, snapshot saasMySQLDatabaseSnapshot) error {
		if current, _, err := checkTarget(); err != nil || current != proven {
			return errors.Join(errSaaSConflict, err)
		}
		saved = proven
		saved.Schema, saved.Staged = schema, snapshot
		if err := matchStage(saved); err != nil {
			return err
		}
		return saasJSON(control, saasMySQLHandoffHold, saved)
	}); err != nil {
		return empty, err
	}
	return saved, nil
}
