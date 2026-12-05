package executor

import (
	"errors"
	"io"
	"os"
	"path/filepath"
)

// An unresolved managed switch owns the registered virtual host even when
// the panel lacks an active receipt. Legacy apply/delete/certificate paths
// must not replace its ingress or remove its previous configuration.
func (e *Engine) saasIngressManaged(resource string) (bool, error) {
	if !saasID.MatchString(resource) {
		return false, nil
	}
	// An executor-side staging receipt prevents legacy site mutations even
	// if the panel was restored from a snapshot taken before admission.
	for _, receipt := range []string{saasTargetHandoffFinal, saasMySQLTargetState} {
		handoff, err := safePath(e.Root, filepath.Join("saas-site-handoffs", resource, receipt))
		if err != nil {
			return false, err
		}
		if st, err := os.Lstat(handoff); err == nil {
			if !st.IsDir() || st.Mode().Perm() != 0700 {
				return false, errSaaSConflict
			}
			return true, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	dir, err := safePath(e.Root, filepath.Join("saas-managed", resource))
	if err != nil {
		return false, err
	}
	root, err := os.OpenRoot(dir)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer root.Close()
	for _, file := range []string{"pending-ingress.json", "active.json"} {
		if info, err := root.Lstat(file); err == nil {
			if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
				return false, errSaaSConflict
			}
			return true, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	// The process may have died after writing a successful switch receipt but
	// before the managed active snapshot was written.
	if st, err := root.Lstat("switches"); err == nil {
		if !st.IsDir() || st.Mode().Perm() != 0700 {
			return false, errSaaSConflict
		}
		dir, err := root.Open("switches")
		if err != nil {
			return false, err
		}
		defer dir.Close()
		entries, err := dir.ReadDir(768)
		if err != nil && !errors.Is(err, io.EOF) || len(entries) >= 768 {
			return false, errSaaSConflict
		}
		for _, entry := range entries {
			if filepath.Ext(entry.Name()) != ".json" {
				continue
			}
			var receipt saasManagedJournal
			if err := saasLoad(root, "switches/"+entry.Name(), &receipt); err != nil || receipt.Change.Resource != resource ||
				(receipt.Phase != "active" && receipt.Phase != "rolled_back") {
				return false, errSaaSConflict
			}
			if receipt.Phase == "active" {
				return true, nil
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	return false, nil
}
