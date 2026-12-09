package executor

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"time"

	"opsview/internal/model"
)

const saasCertificateProbeComplete = "SaaS prepared HTTPS verified; committing executor state"

type saasCertificateSwitch struct {
	Before, After, Fingerprint string
	State                      string
}

// The requester cannot supply any of these bytes. The proof and both
// configs are recorded before the first change to the prepared virtual host.
// A lost executor reply can only confirm or finish that exact switch.
func (e *Engine) installSaaSPreparedCertificate(ctx context.Context, root, workspace *os.Root, inst, stored model.Resource, base, configPath string, order saasCertificateOrder, issued saasCertificateIssued, actual []byte, verify func(context.Context) error, log func(string)) (model.Resource, error) {
	target := stored
	target.Config = maps.Clone(stored.Config)
	target.Config["probeToken"] = order.Key.Request
	target.Config["tls"] = true
	target.Config["certificateProvider"] = "acme"
	target.Config["saasCertificateRequest"] = order.Key.Request
	target.Config["certificateExpires"] = issued.NotAfter
	target.Config["certificateNotBefore"] = issued.NotBefore
	next := []byte(e.renderSite(target, inst, base))
	target.Config["renderedConfig"] = string(next)
	target.Config["configHash"] = saasHash(next)
	want := saasCertificateSwitch{Before: order.Baseline, After: saasHash(next), Fingerprint: issued.Fingerprint, State: "switching"}
	if len(next) == 0 || want.Before == want.After {
		return stored, errSaaSConflict
	}
	var switchState saasCertificateSwitch
	hasJournal := true
	switch err := saasLoad(workspace, "install.json", &switchState); {
	case errors.Is(err, os.ErrNotExist):
		hasJournal = false
		switchState = want
	case err != nil:
		return stored, err
	}
	if switchState.Before != want.Before || switchState.After != want.After || switchState.Fingerprint != want.Fingerprint ||
		(switchState.State != "switching" && switchState.State != "restoring") ||
		(saasHash(actual) != want.Before && (!hasJournal || saasHash(actual) != want.After)) {
		return stored, errSaaSConflict
	}
	if !hasJournal {
		if err := saasStoreIngressProof(workspace, "ingress.before", actual); err != nil {
			return stored, err
		}
		if err := saasStoreIngressProof(workspace, "ingress.after", next); err != nil {
			return stored, err
		}
	}
	before, err := saasRead(workspace, "ingress.before", 16<<20)
	if err != nil || saasHash(before) != want.Before {
		return stored, errSaaSConflict
	}
	after, err := saasRead(workspace, "ingress.after", 16<<20)
	if err != nil || !bytes.Equal(next, after) {
		return stored, errSaaSConflict
	}
	type certificateFile struct {
		name string
		max  int64
		mode os.FileMode
		data []byte
	}
	files := []certificateFile{{name: "cert/fullchain.pem", max: 256 << 10, mode: 0644}, {name: "cert/key.pem", max: 32 << 10, mode: 0600}}
	site, err := root.OpenRoot(filepath.Join("sites", stored.ID))
	if err != nil {
		return stored, err
	}
	defer site.Close()
	// On the first attempt there must be no certificate to overwrite.
	// Recovery accepts only bytes from this order, including a partial pair.
	for i := range files {
		f := &files[i]
		f.data, err = saasRead(workspace, f.name, f.max)
		if err != nil {
			return stored, err
		}
		b, err := saasRead(site, f.name, f.max)
		if !errors.Is(err, os.ErrNotExist) && (err != nil || !hasJournal || !bytes.Equal(b, f.data)) {
			return stored, errSaaSConflict
		}
	}
	if !hasJournal {
		if err := saasJSON(workspace, "install.json", switchState); err != nil {
			return stored, err
		}
	}
	check := func(expected ...string) error {
		b, err := saasRead(root, configPath, 16<<20)
		if err != nil {
			return err
		}
		for _, digest := range expected {
			if saasHash(b) == digest {
				return nil
			}
		}
		return errSaaSConflict
	}
	reload := func(ctx context.Context) error {
		if err := e.webConfig(ctx, inst, log, false); err != nil {
			return err
		}
		return e.webConfig(ctx, inst, log, true)
	}
	restore := func() error {
		recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 24*time.Second)
		defer cancel()
		if err := check(want.Before, want.After); err != nil {
			return err
		}
		if err := saasAtomic(root, configPath, 0644, before); err != nil {
			return err
		}
		if err := reload(recovery); err != nil {
			return err
		}
		if err := probeSaaSWebConfig(recovery, inst, before); err != nil {
			return err
		}
		if err := probeSaaSDisabled(recovery, inst, order.Domain); err != nil {
			return err
		}
		for _, f := range files {
			b, err := saasRead(site, f.name, f.max)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil || !bytes.Equal(b, f.data) {
				return errSaaSConflict
			}
			if err := site.Remove(f.name); err != nil {
				return err
			}
		}
		if err := saasSyncDir(site, "cert"); err != nil {
			return err
		}
		// A subsequent explicit continuation may install the same staged
		// certificate. It may never issue a second certificate.
		return saasJSON(workspace, "install.json", want)
	}
	if switchState.State == "restoring" {
		return stored, errors.Join(errSaaSConflict, restore())
	}
	fail := func(cause error) (model.Resource, error) {
		switchState.State = "restoring"
		if err := saasJSON(workspace, "install.json", switchState); err != nil {
			return stored, errors.Join(cause, err)
		}
		return stored, errors.Join(cause, restore())
	}
	probe := func() error {
		bound, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		return verify(bound)
	}
	installed := saasHash(actual) == want.After && probe() == nil
	if !installed {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		if err := check(saasHash(actual)); err != nil {
			return stored, err
		}
		for _, f := range files {
			if err := saasAtomic(site, f.name, f.mode, f.data); err != nil {
				return fail(err)
			}
		}
		if err := saasAtomic(root, configPath, 0644, next); err != nil {
			return fail(err)
		}
		if err := reload(ctx); err != nil {
			return fail(err)
		}
		if err := probe(); err != nil {
			return fail(err)
		}
	}
	if err := check(want.After); err != nil {
		return stored, err
	}
	log(saasCertificateProbeComplete)
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	if err := e.save(target); err != nil {
		return fail(err)
	}
	return target, nil
}
