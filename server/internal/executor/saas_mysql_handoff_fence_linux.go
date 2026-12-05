//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"os"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

const saasMySQLHandoffFence = "mysql-source-fence.json"

type saasMySQLHandoffFenceBinding struct {
	Source                             saasintegration.ActivationKey
	TargetNode, TargetRequest          string
	TargetInstance, Database, Instance string
	DatabaseVersion                    int
}

type saasMySQLHandoffFenceReceipt struct {
	Binding     saasMySQLHandoffFenceBinding
	Observation saasMySQLRecycleObservation
	Phase       string
}

// The caller holds the original site and database locks and supplies the
// durable site handoff directory, not the disposable capture directory.
// Readback may verify only a settled fence; a worker continuing the original
// request can finish an interrupted account lock. This never unlocks a source.
func (e *Engine) fenceSaaSMySQLHandoff(ctx context.Context, source saasintegration.ActivationKey, target, request, targetInstance string,
	ref model.Resource, control *os.Root, write bool, verifyStopped func() error) error {
	if !source.Valid() || !saasID.MatchString(target) || target == source.Node || !saasID.MatchString(request) ||
		request == source.Request || !saasID.MatchString(targetInstance) || ref.Revision < 1 || verifyStopped == nil ||
		control == nil || saasCheckManagedDir(control, ".", 0, 0, 0700) != nil {
		return errSaaSConflict
	}
	actual, instance, ok := e.saasMySQLLocalDatabase(ref, source.Site)
	if !ok || actual.Config.String("password") != ref.Config.String("password") {
		return fmt.Errorf("MySQL handoff source database binding: %w", errSaaSConflict)
	}
	key := saasMySQLHandoffFenceBinding{Source: source, TargetNode: target, TargetRequest: request, TargetInstance: targetInstance,
		Database: actual.ID, Instance: instance.ID, DatabaseVersion: ref.Revision}
	observe := func() (saasMySQLRecycleObservation, error) {
		if err := verifyStopped(); err != nil {
			return saasMySQLRecycleObservation{}, err
		}
		got, err := e.saasMySQLObserveRecycle(ctx, instance, actual, source.Site)
		if err != nil || !got.Present || e.saasMySQLIsolatedRecycle(ctx, instance, actual) != nil {
			return got, fmt.Errorf("MySQL handoff source ownership or grant changed: %w", errSaaSConflict)
		}
		if n, err := e.saasMySQLRecycleSessions(ctx, instance, actual); err != nil || n != 0 {
			return got, fmt.Errorf("MySQL handoff source sessions remain: %w", errSaaSConflict)
		}
		return got, ctx.Err()
	}
	var receipt saasMySQLHandoffFenceReceipt
	err := saasLoad(control, saasMySQLHandoffFence, &receipt)
	observed, readErr := observe()
	if readErr != nil {
		return readErr
	}
	if errors.Is(err, os.ErrNotExist) && write {
		if observed.Locked || e.saasProbeMySQLAccount(ctx, instance, actual.Name,
			actual.Config.String("username"), actual.Config.String("password")) != "verified" {
			return fmt.Errorf("MySQL handoff source account is not available to fence: %w", errSaaSConflict)
		}
		receipt = saasMySQLHandoffFenceReceipt{Binding: key, Observation: observed, Phase: "pending"}
		if err := saasJSON(control, saasMySQLHandoffFence, receipt); err != nil {
			return err
		}
	} else if err != nil || receipt.Binding != key || receipt.Phase != "pending" && receipt.Phase != "locked" {
		return fmt.Errorf("MySQL handoff fence does not belong to this request: %w", errSaaSConflict)
	}
	want := receipt.Observation
	// Check the server, account fingerprint, privileges and schema presence.
	// The recorded observation is always the one taken before locking.
	baseline := observed
	baseline.Locked = false
	if want.Locked || baseline != want {
		return fmt.Errorf("MySQL handoff source account drift: %w", errSaaSConflict)
	}
	if receipt.Phase == "locked" {
		if !observed.Locked {
			return fmt.Errorf("MySQL handoff source fence no longer holds: %w", errSaaSConflict)
		}
		return nil
	}
	if !write {
		return errSaaSConflict
	}
	if err := verifyStopped(); err != nil {
		return err
	}
	want.Locked = true
	if !observed.Locked {
		if err := e.dbRun(ctx, instance, "", "ALTER USER "+sqlLiteral(actual.Config.String("username"))+"@'127.0.0.1' ACCOUNT LOCK;"); err != nil {
			return fmt.Errorf("MySQL handoff source lock requires readback: %w", errSaaSConflict)
		}
	}
	if got, err := observe(); err != nil || got != want {
		return errors.Join(errSaaSConflict, err)
	}
	receipt.Phase = "locked"
	return saasJSON(control, saasMySQLHandoffFence, receipt)
}
