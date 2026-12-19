//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasruntime"
)

const (
	saasSecondaryProbeComplete = "SaaS secondary ingress verified; committing switch receipt"
	saasSecondaryPending       = "pending-secondary.json"
	saasSecondaryHTTPSBudget   = 14 * time.Second
	saasSecondaryDrainBudget   = 25 * time.Second
	saasSecondaryProofBudget   = saasSecondaryHTTPSBudget + 30*time.Second
)

type saasSecondarySnapshot struct {
	Conf, Grant []byte
}

type saasSecondaryDigest struct {
	Conf, Grant string
}

func (s saasSecondarySnapshot) digest() saasSecondaryDigest {
	return saasSecondaryDigest{Conf: saasHash(s.Conf), Grant: saasHash(s.Grant)}
}

type saasSecondarySwitch struct {
	Owner                saasCandidateOwner
	Instance, Request    string
	Primary, PrimaryHash string
	Publication          saasActivated
	Before, After        saasSecondaryDigest
}

type saasSecondaryJournal struct {
	Change saasSecondarySwitch
	Phase  string
}

func (s saasSecondarySnapshot) valid(change saasSecondarySwitch) bool {
	if len(s.Conf) == 0 || len(s.Grant) == 0 {
		return len(s.Conf) == 0 && len(s.Grant) == 0
	}
	var grant saasruntime.LocalAliases
	if len(s.Conf) > 16<<20 || len(s.Grant) > 16<<10 || json.Unmarshal(s.Grant, &grant) != nil || !grant.Valid() ||
		grant.Site != change.Owner.Site || grant.Primary != change.Primary {
		return false
	}
	formatted, err := json.Marshal(grant)
	return err == nil && bytes.Equal(formatted, s.Grant)
}

// Both snapshots are minted by the executor from its own certificate and
// route registry. probe independently observes the active primary and all
// affected authorities; on removal it must also prove the old workers gone.
// Caller holds siteMu and reserves the same site and native Nginx instance.
func (e *Engine) saasSwitchSecondaryIngress(ctx context.Context, managed, work, ingress *os.Root, inst model.Resource, gid int,
	change saasSecondarySwitch, before, after saasSecondarySnapshot,
	probe func(context.Context, bool) error, log func(string)) (string, error) {
	keyValid := saasID.MatchString(change.Owner.Node) && saasID.MatchString(change.Owner.Principal) &&
		saasID.MatchString(change.Owner.Site) && saasID.MatchString(change.Owner.Resource)
	if !keyValid || !saasID.MatchString(change.Instance) || change.Instance != inst.ID || !saasID.MatchString(change.Request) ||
		!saasID.MatchString(change.Publication.Revision) || change.Request == change.Publication.Revision ||
		!saasDigest.MatchString(change.Publication.Manifest) || !saasDigest.MatchString(change.PrimaryHash) || gid < 0 ||
		probe == nil || !before.valid(change) || !after.valid(change) || change.Before != before.digest() || change.After != after.digest() ||
		change.Before == change.After {
		return "conflict", errSaaSConflict
	}
	if err := ctx.Err(); err != nil {
		return "reconcile", err
	}
	if _, err := managed.Lstat("pending-ingress.json"); !errors.Is(err, os.ErrNotExist) {
		return "reconcile", errSaaSConflict
	}
	resource := change.Owner.Resource
	conf := resource + ".conf"
	grant := saasruntime.LocalAliasFile
	readIngress := func() ([]byte, []byte, error) {
		raw, err := saasRead(ingress, conf, 16<<20)
		main, secondary, splitErr := saasSplitIngress(raw)
		if err != nil || splitErr != nil || saasHash(main) != change.PrimaryHash {
			return nil, nil, errors.Join(errSaaSConflict, err, splitErr)
		}
		return main, secondary, nil
	}
	readLive := func() (saasSecondarySnapshot, error) {
		_, config, err := readIngress()
		if err != nil {
			return saasSecondarySnapshot{}, err
		}
		access, err := saasSecondaryReadOptional(managed, grant, 16<<10)
		if err != nil || len(access) != 0 && !saasManagedFile(managed, grant, gid) {
			return saasSecondarySnapshot{}, errors.Join(errSaaSConflict, err)
		}
		actual := saasSecondarySnapshot{Conf: config, Grant: access}
		h := actual.digest()
		if (h.Conf != change.Before.Conf && h.Conf != change.After.Conf) ||
			(h.Grant != change.Before.Grant && h.Grant != change.After.Grant) {
			return saasSecondarySnapshot{}, errSaaSConflict
		}
		return actual, nil
	}
	boundedProbe := func(ctx context.Context, current bool) error {
		bound, stop := context.WithTimeout(ctx, saasSecondaryProofBudget)
		defer stop()
		return probe(bound, current)
	}
	actual, err := readLive()
	if err != nil {
		return "drift", err
	}
	var journal, receipt saasSecondaryJournal
	hasPending := true
	if err := saasLoad(managed, saasSecondaryPending, &journal); errors.Is(err, os.ErrNotExist) {
		hasPending = false
	} else if err != nil || journal.Change != change || (journal.Phase != "switching" && journal.Phase != "restoring") {
		return "reconcile", errSaaSConflict
	} else {
		oldProof, newProof, err := saasReadSecondarySnapshots(work, change)
		if err != nil {
			return "reconcile", err
		}
		before, after = oldProof, newProof
	}
	const receiptName = "secondary-receipt.json"
	if err := saasLoad(work, receiptName, &receipt); err == nil {
		if receipt.Change != change || (receipt.Phase != "active" && receipt.Phase != "rolled_back") {
			return "conflict", errSaaSConflict
		}
		current := receipt.Phase == "active"
		want := change.Before
		if current {
			want = change.After
		}
		if actual.digest() != want || boundedProbe(ctx, current) != nil {
			return "reconcile", errSaaSConflict
		}
		if hasPending {
			if err := saasFinishManagedSwitch(managed, saasSecondaryPending); err != nil {
				return "reconcile", err
			}
		}
		return receipt.Phase, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "reconcile", err
	}
	if !hasPending {
		if actual.digest() != change.Before || boundedProbe(ctx, false) != nil {
			return "drift", errSaaSConflict
		}
		for name, contents := range map[string][]byte{"secondary-before.conf": before.Conf, "secondary-before.grant": before.Grant,
			"secondary-after.conf": after.Conf, "secondary-after.grant": after.Grant} {
			if err := saasStoreIngressProof(work, name, contents); err != nil {
				return "reconcile", err
			}
		}
		journal = saasSecondaryJournal{Change: change, Phase: "switching"}
		if err := saasJSON(managed, saasSecondaryPending, journal); err != nil {
			return "reconcile", err
		}
	}

	writeGrant := func(from, to []byte) error {
		if bytes.Equal(from, to) {
			return nil
		}
		if len(to) == 0 {
			if err := managed.Remove(grant); err != nil {
				return err
			}
			return saasSyncDir(managed, ".")
		}
		base := ""
		if len(from) != 0 {
			base = saasHash(from)
		}
		return saasReplaceManagedFile(managed, grant, to, gid, base)
	}
	apply := func(ctx context.Context, target saasSecondarySnapshot) error {
		now, err := readLive()
		if err != nil {
			return err
		}
		if !bytes.Equal(now.Conf, target.Conf) {
			main, secondary, err := readIngress()
			if err != nil || !bytes.Equal(secondary, now.Conf) {
				return errors.Join(errSaaSConflict, err)
			}
			combined, err := saasCombineIngress(main, target.Conf)
			if err != nil {
				return err
			}
			if err := saasAtomic(ingress, conf, 0644, combined); err != nil {
				return err
			}
		}
		reload, stop := context.WithTimeout(ctx, 8*time.Second)
		defer stop()
		if err := e.webConfig(reload, inst, log, false); err != nil {
			return err
		}
		if err := e.webConfig(reload, inst, log, true); err != nil {
			return err
		}
		latest, err := readLive()
		if err != nil || !bytes.Equal(latest.Conf, target.Conf) || !bytes.Equal(latest.Grant, now.Grant) {
			return errors.Join(errSaaSConflict, err)
		}
		return writeGrant(now.Grant, target.Grant)
	}
	finish := func(ctx context.Context, phase string, want saasSecondaryDigest) (string, error) {
		if err := ctx.Err(); err != nil {
			return "reconcile", err
		}
		actual, err := readLive()
		if err != nil || actual.digest() != want {
			return "drift", errors.Join(errSaaSConflict, err)
		}
		if err := saasJSON(work, receiptName, saasSecondaryJournal{Change: change, Phase: phase}); err != nil {
			return "reconcile", err
		}
		if err := saasFinishManagedSwitch(managed, saasSecondaryPending); err != nil {
			return "reconcile", err
		}
		return phase, nil
	}
	if journal.Phase == "switching" {
		observed := hasPending && actual.digest() == change.After && boundedProbe(ctx, true) == nil
		if !observed && ctx.Err() == nil {
			observed = apply(ctx, after) == nil && boundedProbe(ctx, true) == nil
		}
		if observed {
			log(saasSecondaryProbeComplete)
			if ctx.Err() == nil {
				state, err := finish(ctx, "active", change.After)
				if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
					return state, err
				}
			}
		}
		journal.Phase = "restoring"
		if err := saasJSON(managed, saasSecondaryPending, journal); err != nil {
			return "reconcile", err
		}
	}
	restore, stop := context.WithTimeout(context.WithoutCancel(ctx), 2*saasSecondaryProofBudget+8*time.Second)
	defer stop()
	actual, err = readLive()
	if err != nil {
		return "drift", err
	}
	if actual.digest() != change.Before || boundedProbe(restore, false) != nil {
		if err := apply(restore, before); err != nil {
			return "reconcile", err
		}
		if err := boundedProbe(restore, false); err != nil {
			return "reconcile", err
		}
	}
	return finish(restore, "rolled_back", change.Before)
}

func saasSecondaryReadOptional(root *os.Root, name string, max int64) ([]byte, error) {
	b, err := saasRead(root, name, max)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil || len(b) == 0 {
		return nil, errors.Join(errSaaSConflict, err)
	}
	return b, nil
}

// A restarted caller can recover the exact inputs even when the vhost and
// grant files are already partially replaced. No path comes from the caller.
func saasReadSecondarySnapshots(work *os.Root, change saasSecondarySwitch) (saasSecondarySnapshot, saasSecondarySnapshot, error) {
	read := func(stage string, expected saasSecondaryDigest) (saasSecondarySnapshot, error) {
		conf, configErr := saasRead(work, "secondary-"+stage+".conf", 16<<20)
		grant, grantErr := saasRead(work, "secondary-"+stage+".grant", 16<<10)
		out := saasSecondarySnapshot{Conf: conf, Grant: grant}
		if configErr != nil || grantErr != nil || out.digest() != expected || !out.valid(change) {
			return saasSecondarySnapshot{}, errors.Join(errSaaSConflict, configErr, grantErr)
		}
		return out, nil
	}
	before, err := read("before", change.Before)
	if err != nil {
		return before, saasSecondarySnapshot{}, err
	}
	after, err := read("after", change.After)
	return before, after, err
}
