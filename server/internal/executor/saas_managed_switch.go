package executor

import (
	"context"
	"errors"
	"os"
	"time"

	"opsview/internal/model"
)

// The entry in conf/sites is the real registered OpsView resource, not a
// parallel test virtual host. The caller holds the site/task locks and must
// prove the candidate, authorization and managed runtime before switching.
type saasManagedChange struct {
	Resource, Instance, Request string
	Old, New                    saasActivated
	Before, After               string // expected digest of each owned ingress
}

type saasManagedJournal struct {
	Change saasManagedChange
	Phase  string
}

const saasManagedProbeComplete = "SaaS managed ingress verified; committing switch receipt"

// saasSwitchManagedIngress takes exact, executor-rendered ingress bytes. DNS,
// TLS and the runtime are checked by the caller; probe verifies what is loaded
// on the actual listener. It can never use a successful candidate as a probe.
func (e *Engine) saasSwitchManagedIngress(ctx context.Context, site, ingress *os.Root, inst model.Resource, change saasManagedChange, before, after []byte, probe func(context.Context, saasActivated) error, log func(string)) (string, error) {
	return e.saasSwitchManagedIngressWithProbeBudget(ctx, site, ingress, inst, change, before, after, 4*time.Second, probe, log)
}

func (e *Engine) saasSwitchManagedIngressWithProbeBudget(ctx context.Context, site, ingress *os.Root, inst model.Resource, change saasManagedChange, before, after []byte, probeBudget time.Duration, probe func(context.Context, saasActivated) error, log func(string)) (string, error) {
	validVersion := func(v saasActivated) bool {
		return saasID.MatchString(v.Revision) && saasDigest.MatchString(v.Manifest)
	}
	if !saasID.MatchString(change.Resource) || !saasID.MatchString(change.Instance) || change.Instance != inst.ID ||
		!saasID.MatchString(change.Request) || change.New.Revision != change.Request || !validVersion(change.New) ||
		(change.Old != (saasActivated{}) && !validVersion(change.Old)) || change.New.Revision == change.Old.Revision ||
		change.Before != saasHash(before) || change.After != saasHash(after) || change.Before == change.After ||
		len(before) == 0 || len(after) == 0 || len(before) > 16<<20 || len(after) > 16<<20 || probe == nil {
		return "conflict", errSaaSConflict
	}
	if err := ctx.Err(); err != nil {
		return "reconcile", err
	}
	if err := saasMkdir(site, "switches", 0700); err != nil {
		return "reconcile", err
	}
	const pending = "pending-ingress.json"
	entry := "switches/" + change.Request + ".json"
	conf := change.Resource + ".conf"
	readConfig := func() (string, error) {
		b, err := saasRead(ingress, conf, 16<<20)
		return saasHash(b), err
	}
	actual, err := readConfig()
	if err != nil || (actual != change.Before && actual != change.After) {
		return "drift", errors.Join(errSaaSConflict, err)
	}

	runProbe := func(parent context.Context, version saasActivated) error {
		bound, cancel := context.WithTimeout(parent, probeBudget)
		defer cancel()
		return probe(bound, version)
	}
	reload := func(parent context.Context) error {
		bound, cancel := context.WithTimeout(parent, 5*time.Second)
		defer cancel()
		if err := e.webConfig(bound, inst, log, false); err != nil {
			return err
		}
		return e.webConfig(bound, inst, log, true)
	}
	var journal, receipt saasManagedJournal
	hasPending, hasReceipt := false, false
	if err := saasLoad(site, pending, &journal); err == nil {
		if journal.Change != change || (journal.Phase != "switching" && journal.Phase != "restoring") {
			return "reconcile", errSaaSConflict
		}
		hasPending = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return "reconcile", err
	}
	if err := saasLoad(site, entry, &receipt); err == nil {
		if receipt.Change != change || (receipt.Phase != "active" && receipt.Phase != "rolled_back") {
			return "conflict", errSaaSConflict
		}
		hasReceipt = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return "reconcile", err
	}
	if hasReceipt {
		expected, target := change.After, change.New
		if receipt.Phase == "rolled_back" {
			expected, target = change.Before, change.Old
		}
		if actual != expected {
			// A retry of a completed request must never reactivate it. Callers
			// can use the archived receipt for history without changing ingress.
			return "reconcile", errSaaSConflict
		}
		if err := runProbe(ctx, target); err != nil {
			return "reconcile", err
		}
		if hasPending {
			if err := saasFinishManagedSwitch(site, pending); err != nil {
				return "reconcile", err
			}
		}
		return receipt.Phase, nil
	}
	if !hasPending {
		if actual != change.Before {
			return "drift", errSaaSConflict
		}
		if err := runProbe(ctx, change.Old); err != nil {
			return "drift", errors.Join(errSaaSConflict, err)
		}
		for name, data := range map[string][]byte{".before": before, ".after": after} {
			if err := saasStoreIngressProof(site, "switches/"+change.Request+name, data); err != nil {
				return "reconcile", err
			}
		}
		journal = saasManagedJournal{Change: change, Phase: "switching"}
		if err := saasJSON(site, pending, journal); err != nil {
			return "reconcile", err
		}
	}
	persist := func(parent context.Context, phase, hash string) (string, error) {
		if err := parent.Err(); err != nil {
			return "reconcile", err
		}
		actual, err := readConfig()
		if err != nil || actual != hash {
			return "drift", errors.Join(err, errSaaSConflict)
		}
		if err := saasJSON(site, entry, saasManagedJournal{Change: change, Phase: phase}); err != nil {
			return "reconcile", err
		}
		if err := saasFinishManagedSwitch(site, pending); err != nil {
			return "reconcile", err
		}
		return phase, nil
	}
	if journal.Phase == "switching" {
		var attempted bool
		if hasPending && actual == change.After {
			// After a lost response, the running ingress is authoritative. A
			// successful read can finish this same request without a reload.
			attempted = runProbe(ctx, change.New) == nil
		}
		if !attempted && ctx.Err() == nil {
			observed, err := readConfig()
			if err != nil || observed != actual {
				return "drift", errors.Join(err, errSaaSConflict)
			}
			if actual == change.Before {
				if err := saasAtomic(ingress, conf, 0644, after); err != nil {
					return "reconcile", err
				}
			}
			attempted = reload(ctx) == nil && runProbe(ctx, change.New) == nil
		}
		if attempted {
			log(saasManagedProbeComplete)
			if ctx.Err() == nil {
				state, err := persist(ctx, "active", change.After)
				if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
					return state, err
				}
			}
		}
		journal.Phase = "restoring"
		if err := saasJSON(site, pending, journal); err != nil {
			return "reconcile", err
		}
	}
	// An activation mismatch is final only after the old entry is loaded
	// again. Cancellation (including authorization revocation) is not
	// permission to leave an uncommitted replacement running. Finish only the
	// verified rollback with a fresh bounded context. A crash in this phase
	// resumes restoration and cannot reactivate the abandoned candidate.
	restore, cancel := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second+2*probeBudget)
	defer cancel()
	actual, err = readConfig()
	if err != nil || (actual != change.Before && actual != change.After) {
		return "drift", errors.Join(err, errSaaSConflict)
	}
	if actual != change.Before {
		if err := saasAtomic(ingress, conf, 0644, before); err != nil {
			return "reconcile", err
		}
		if err := reload(restore); err != nil {
			return "reconcile", err
		}
	} else if runProbe(restore, change.Old) != nil {
		if err := reload(restore); err != nil {
			return "reconcile", err
		}
	}
	if err := runProbe(restore, change.Old); err != nil {
		return "reconcile", err
	}
	return persist(restore, "rolled_back", change.Before)
}

// Config copies are protected by the site's executor lock and persist before
// the pending marker. A continuation can reconstruct exact ingress bytes even
// if the previous file has already been replaced or a caller has disconnected.
func saasStoreIngressProof(site *os.Root, name string, data []byte) error {
	prior, err := saasRead(site, name, 16<<20)
	if err == nil {
		if saasHash(prior) != saasHash(data) {
			return errSaaSConflict
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return saasAtomic(site, name, 0600, data)
}

func saasFinishManagedSwitch(site *os.Root, pending string) error {
	if err := site.Remove(pending); err != nil {
		return err
	}
	return saasSyncDir(site, ".")
}
