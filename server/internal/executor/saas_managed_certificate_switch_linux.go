//go:build linux

package executor

import (
	"context"
	"errors"
	"io"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// saasCertificateBundle proves both files without including their contents in
// any task or journal. Use the established certificate and key proof before
// authorizing either bundle for this site.
type saasCertificateBundle struct {
	Chain string
	Key   string
}

func saasReadCertificateBundle(parent *os.Root, name string) (saasCertificateBundle, error) {
	var bundle saasCertificateBundle
	st, err := parent.Lstat(name)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return bundle, errSaaSConflict
	}
	dir, err := parent.OpenRoot(name)
	if err != nil {
		return bundle, err
	}
	defer dir.Close()
	fd, err := dir.Open(".")
	if err != nil {
		return bundle, err
	}
	entries, err := fd.ReadDir(3)
	closeErr := fd.Close()
	if err != nil && !errors.Is(err, io.EOF) || closeErr != nil || len(entries) != 2 {
		return bundle, errSaaSConflict
	}
	read := func(file string, max int64, forbidden os.FileMode) (string, error) {
		st, err := dir.Lstat(file)
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&forbidden != 0 {
			return "", errSaaSConflict
		}
		sys := st.Sys().(*syscall.Stat_t)
		if sys.Uid != 0 || sys.Nlink != 1 || st.Size() < 1 {
			return "", errSaaSConflict
		}
		raw, err := saasRead(dir, file, max)
		if err != nil {
			return "", err
		}
		return saasHash(raw), nil
	}
	bundle.Chain, err = read("fullchain.pem", 256<<10, 0022)
	if err != nil {
		return saasCertificateBundle{}, err
	}
	bundle.Key, err = read("key.pem", 32<<10, 0077)
	if err != nil {
		return saasCertificateBundle{}, err
	}
	return bundle, nil
}

type saasManagedCertificateChange struct {
	Owner   saasCandidateOwner
	Request string
	Release saasActivated
	Domain  string
	Before  saasCertificateBundle
	After   saasCertificateBundle
}

type saasManagedCertificateJournal struct {
	Change saasManagedCertificateChange
	Phase  string
}

// saasSwitchManagedCertificate is only the file and ingress transaction. The
// caller must hold the site lock, bind the request to the durable task and
// validate both certificates, the observed site/release, and the HTTPS/DNS
// targets independently. The request's directory must be prepared privately
// before entering. Its "bundle" folder exchanges atomically with the site's
// "cert", so the Nginx config always points at a complete pair. No contents
// from the request go in Nginx configuration. Keep the receipt and original
// bundle until the caller has committed its resource and task state.
func saasSwitchManagedCertificate(ctx context.Context, site, work *os.Root, change saasManagedCertificateChange,
	verify func(context.Context, saasCertificateBundle) error, reload func(context.Context) error, log func(string)) (string, error) {
	if !saasID.MatchString(change.Owner.Node) || !saasID.MatchString(change.Owner.Principal) || !saasID.MatchString(change.Owner.Site) ||
		!saasID.MatchString(change.Owner.Resource) || !saasID.MatchString(change.Request) || !saasID.MatchString(change.Release.Revision) ||
		!saasDigest.MatchString(change.Release.Manifest) || change.Domain == "" || change.Before == change.After ||
		!saasDigest.MatchString(change.Before.Chain) || !saasDigest.MatchString(change.Before.Key) ||
		!saasDigest.MatchString(change.After.Chain) || !saasDigest.MatchString(change.After.Key) || verify == nil || reload == nil {
		return "reconcile", errSaaSConflict
	}
	if err := ctx.Err(); err != nil {
		return "reconcile", err
	}
	save := func(phase string) error {
		return saasJSON(work, "switch.json", saasManagedCertificateJournal{Change: change, Phase: phase})
	}
	read := func() (bool, error) {
		main, err := saasReadCertificateBundle(site, "cert")
		if err != nil {
			return false, err
		}
		parked, err := saasReadCertificateBundle(work, "bundle")
		if err != nil {
			return false, err
		}
		switch {
		case main == change.Before && parked == change.After:
			return false, nil
		case main == change.After && parked == change.Before:
			return true, nil
		default:
			return false, errSaaSConflict
		}
	}
	state, err := read()
	if err != nil {
		return "reconcile", err
	}
	probe := func(parent context.Context, bundle saasCertificateBundle) error {
		timeout, cancel := context.WithTimeout(parent, 5*time.Second)
		defer cancel()
		return verify(timeout, bundle)
	}
	var journal saasManagedCertificateJournal
	if err := saasLoad(work, "switch.json", &journal); errors.Is(err, os.ErrNotExist) {
		if state {
			return "reconcile", errSaaSConflict
		}
		if err := probe(ctx, change.Before); err != nil {
			return "reconcile", err
		}
		if err := save("switching"); err != nil {
			return "reconcile", err
		}
		journal = saasManagedCertificateJournal{Change: change, Phase: "switching"}
	} else if err != nil || journal.Change != change {
		return "reconcile", errSaaSConflict
	}

	recheck := func(want bool) error {
		current, err := read()
		if err != nil || current != want {
			return errors.Join(errSaaSConflict, err)
		}
		return nil
	}
	exchange := func(parent context.Context, fromNew bool) error {
		if err := parent.Err(); err != nil {
			return err
		}
		if err := recheck(fromNew); err != nil {
			return err
		}
		left, err := site.Open(".")
		if err != nil {
			return err
		}
		defer left.Close()
		right, err := work.Open(".")
		if err != nil {
			return err
		}
		defer right.Close()
		// No rename fallback: skipping the atomic switch could leave an
		// absent or mixed key pair following an executor interruption.
		if err := unix.Renameat2(int(left.Fd()), "cert", int(right.Fd()), "bundle", unix.RENAME_EXCHANGE); err != nil {
			return err
		}
		return errors.Join(left.Sync(), right.Sync(), recheck(!fromNew))
	}
	restore := func() (string, error) {
		restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 24*time.Second)
		defer cancel()
		current, err := read()
		if err != nil {
			return "reconcile", err
		}
		if current {
			if err := exchange(restoreCtx, true); err != nil {
				return "reconcile", err
			}
		}
		// A successful old-certificate probe can come from a worker that
		// predates the candidate reload. The master may still be handling
		// that reload. Once the old files are restored, always tell it to
		// reload those files and prove the old HTTPS entry again.
		if err := reload(restoreCtx); err != nil {
			return "reconcile", err
		}
		if err := probe(restoreCtx, change.Before); err != nil {
			return "reconcile", err
		}
		if err := recheck(false); err != nil {
			return "reconcile", err
		}
		return "rolled_back", save("rolled_back")
	}
	fail := func(cause error) (string, error) {
		if err := save("restoring"); err != nil {
			return "reconcile", errors.Join(cause, err)
		}
		result, err := restore()
		if err != nil {
			return "reconcile", errors.Join(cause, err)
		}
		return result, nil
	}

	switch journal.Phase {
	case "rolled_back":
		if state || probe(ctx, change.Before) != nil {
			return "reconcile", errSaaSConflict
		}
		return "rolled_back", nil
	case "restoring":
		return restore()
	case "verified":
		if !state || probe(ctx, change.After) != nil {
			return "reconcile", errSaaSConflict
		}
		return "verified", nil
	case "switching":
	default:
		return "reconcile", errSaaSConflict
	}
	if !state {
		if err := exchange(ctx, false); err != nil {
			return fail(err)
		}
	}
	if !state || probe(ctx, change.After) != nil {
		if err := reload(ctx); err != nil {
			return fail(err)
		}
		if err := probe(ctx, change.After); err != nil {
			return fail(err)
		}
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	if err := recheck(true); err != nil {
		return "reconcile", err
	}
	log("SaaS managed HTTPS certificate verified before receipt")
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	if err := save("verified"); err != nil {
		return "reconcile", err
	}
	return "verified", nil
}
