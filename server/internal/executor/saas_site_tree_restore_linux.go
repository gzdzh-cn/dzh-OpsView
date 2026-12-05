//go:build linux

package executor

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"opsview/internal/saasruntime"
	"opsview/internal/security"
)

const saasManagedTreeStaged = "SaaS recovery staged the verified managed tree"

type saasTreeRestoreStage struct {
	Binding saasSiteBackupBinding
	Request string
	Archive string
}

// Open the original encrypted backup without trusting paths supplied by the
// caller. A restore can only use the archive hash already in the panel receipt.
func (e *Engine) originalSaaSSiteArchive(ctx context.Context, b saasSiteBackupBinding, expected string) (*os.Root, saasSiteBackupReceipt, error) {
	var empty saasSiteBackupReceipt
	if !b.valid() || !saasDigest.MatchString(expected) {
		return nil, empty, errSaaSConflict
	}
	base, err := safePath(e.Root, filepath.Join("saas-site-backups", b.Owner.Resource))
	if err != nil {
		return nil, empty, err
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return nil, empty, err
	}
	defer root.Close()
	var original saasSiteBackupReceipt
	if err := saasLoad(root, filepath.Join(b.Request, "receipt.json"), &original); err != nil || !original.Binding.valid() {
		return nil, empty, errors.Join(errSaaSConflict, err)
	}
	baseline := original.Binding
	baseline.SecondaryConf, baseline.SecondaryGrant, baseline.SecondaryRegistry = "", "", ""
	if baseline != b {
		return nil, empty, errSaaSConflict
	}
	receipt, err := readSaaSSiteBackup(ctx, root, original.Binding)
	if err != nil || receipt.SHA256 != expected {
		return nil, empty, errors.Join(errSaaSConflict, err)
	}
	archive, err := root.OpenRoot(b.Request)
	return archive, receipt, err
}

// A lost managed runtime tree can be reconstructed from the same pre-recycle
// archive, but only while the original ingress is demonstrably serving 410.
// The node's certificate directory, account and package services must still
// belong to this site. No surviving tree is overlaid or replaced.
func (e *Engine) restoreLostSaaSManagedTree(ctx context.Context, archive *os.Root, receipt saasSiteBackupReceipt, target saasManagedTarget,
	request, tombstone string, verifyParked func() error, emit func(string)) error {
	b := receipt.Binding
	if !saasID.MatchString(request) || request == b.Request {
		return errSaaSConflict
	}
	managedPath, err := safePath(e.Root, "saas-managed")
	if err != nil {
		return err
	}
	parent, err := os.OpenRoot(managedPath)
	if err != nil {
		return err
	}
	defer parent.Close()
	if saasCheckManagedDir(parent, ".", 0, 0, 0711) != nil || hasNestedMount(filepath.Join(managedPath, b.Owner.Resource)) {
		return errSaaSConflict
	}
	if _, err := parent.Lstat(b.Owner.Resource); !errors.Is(err, os.ErrNotExist) {
		return errSaaSConflict
	}
	if err := verifyParked(); err != nil {
		return err
	}
	uid, gid, err := e.saasRecoveryOwner(b.Owner.Resource)
	if err != nil {
		return err
	}
	stageName := ".restore-" + b.Owner.Resource + "-" + request
	journal := saasTreeRestoreStage{Binding: b, Request: request, Archive: receipt.SHA256}
	if err := clearSaaSTreeRestoreStage(parent, stageName, journal); err != nil {
		return err
	}
	if err := parent.Mkdir(stageName, 0700); err != nil {
		return err
	}
	defer parent.RemoveAll(stageName)
	stage, err := parent.OpenRoot(stageName)
	if err != nil {
		return err
	}
	defer stage.Close()
	if err := saasJSON(stage, "restore.json", journal); err != nil {
		return err
	}
	if err := saasSyncDir(parent, "."); err != nil {
		return err
	}
	if err := e.extractSaaSManagedTree(ctx, archive, stage, receipt, uid, gid); err != nil {
		return err
	}
	tree, err := stage.OpenRoot("managed")
	if err != nil {
		return err
	}
	defer tree.Close()
	var owner saasCandidateOwner
	var active saasManagedActive
	var binding saasSiteBackupBinding
	if saasLoad(tree, "owner.json", &owner) != nil || owner != b.Owner ||
		saasLoad(tree, "active.json", &active) != nil || active.Owner != owner ||
		active.Version != b.Installed || active.ConfigHash != b.Ingress || active.Certificate != target.Certificate ||
		saasLoad(stage, "entrance/binding.json", &binding) != nil || binding != b {
		return errSaaSConflict
	}
	policy, err := saasRead(tree, "policy.json", 64<<10)
	if err != nil || saasHash(policy) != b.Policy || !saasManagedFile(tree, "policy.json", gid) {
		return errSaaSConflict
	}
	ingress, err := saasRead(stage, "entrance/site.conf", 16<<20)
	if err != nil || !b.matchesIngress(ingress) ||
		!b.matchesAliasMetadata(tree, saasruntime.LocalAliasFile, saasSecondaryRegistryFile) ||
		b.SecondaryGrant != "" && !saasManagedFile(tree, saasruntime.LocalAliasFile, gid) {
		return errSaaSConflict
	}
	version, layout, err := saasManagedRollbackSource(tree.Name(), b.Installed.Revision, b.Installed.Manifest, b.Owner.Resource, b.Instance)
	if err != nil {
		return err
	}
	err = saasCheckVersion(ctx, version, b.Installed.Manifest, layout)
	if err = errors.Join(err, version.Close()); err != nil {
		return err
	}
	if err := saasruntime.VerifyStateSnapshot(ctx, filepath.Join(tree.Name(), "state", "messages.sqlite"), b.Owner.Site); err != nil {
		return err
	}
	services, err := e.saasOwnedRuntimeServices(ctx, tree, b)
	if err != nil {
		return err
	}
	if err := saasVerifySuspendedServices(ctx, services); err != nil {
		return err
	}
	if _, err := tree.Lstat("pending-ingress.json"); !errors.Is(err, os.ErrNotExist) {
		return errSaaSConflict
	}
	for _, name := range []string{siteLifecycleCurrent, "recycle-" + b.Request + ".json", "recycle-" + b.Request + ".conf"} {
		if _, err := tree.Lstat("lifecycle/" + name); !errors.Is(err, os.ErrNotExist) {
			return errSaaSConflict
		}
	}
	if err := saasMkdir(tree, "lifecycle", 0700); err != nil {
		return err
	}
	aliases, err := saasReadSecondaryRegistry(tree, b.Owner, target.Domain)
	if err != nil {
		return err
	}
	domainsSHA, err := aliases.portableDomainsSHA()
	if err != nil {
		return err
	}
	recycled := saasRecycleRecord{Binding: b, Archive: receipt.SHA256, Domain: target.Domain,
		Certificate: target.Certificate, Tombstone: tombstone, Phase: "recycled", Addresses: slices.Clone(target.Addresses),
		DomainsSHA: domainsSHA}
	if err := saasStoreIngressProof(tree, "lifecycle/recycle-"+b.Request+".conf", ingress); err != nil {
		return err
	}
	if err := saasJSON(tree, "lifecycle/recycle-"+b.Request+".json", recycled); err != nil {
		return err
	}
	if err := saasJSON(tree, "lifecycle/"+siteLifecycleCurrent, saasRecyclePointer{b.Request}); err != nil {
		return err
	}
	if err := saasSyncDir(tree, "."); err != nil {
		return err
	}
	emit(saasManagedTreeStaged)
	if err := verifyParked(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := renameFileEntry(stage, "managed", parent, b.Owner.Resource, true); err != nil {
		return err
	}
	return saasSyncDir(parent, ".")
}

func clearSaaSTreeRestoreStage(parent *os.Root, name string, want saasTreeRestoreStage) error {
	if err := saasCheckManagedDir(parent, name, 0, 0, 0700); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil || hasNestedMount(filepath.Join(parent.Name(), name)) {
		return errors.Join(errSaaSConflict, err)
	}
	dir, err := parent.OpenRoot(name)
	if err != nil {
		return err
	}
	defer dir.Close()
	var actual saasTreeRestoreStage
	err = saasLoad(dir, "restore.json", &actual)
	if errors.Is(err, os.ErrNotExist) {
		entries, openErr := dir.Open(".")
		if openErr != nil {
			return openErr
		}
		items, readErr := entries.ReadDir(2)
		if errors.Is(readErr, io.EOF) {
			readErr = nil
		}
		if err := errors.Join(readErr, entries.Close()); err != nil {
			return err
		}
		switch {
		case len(items) == 0:
			actual, err = want, nil
		case len(items) == 1 && items[0].Name() == "restore.json.next":
			err = saasLoad(dir, "restore.json.next", &actual)
		}
	}
	if err != nil || actual != want {
		return errSaaSConflict
	}
	if err := parent.RemoveAll(name); err != nil {
		return err
	}
	return saasSyncDir(parent, ".")
}

func (e *Engine) saasRecoveryOwner(resource string) (int, int, error) {
	e.siteUsersMu.Lock()
	defer e.siteUsersMu.Unlock()
	registry, err := e.readSiteAccounts()
	if err != nil {
		return 0, 0, err
	}
	account := registry.Accounts["ovs_"+resource[:12]]
	if account == nil || account.Site != resource || account.Phase != "active" {
		return 0, 0, errSaaSConflict
	}
	u, err := user.Lookup(account.Name)
	if err != nil || !siteAccountIdentity(u, account) {
		return 0, 0, errSaaSConflict
	}
	uid, e1 := strconv.Atoi(u.Uid)
	gid, e2 := strconv.Atoi(u.Gid)
	if e1 != nil || e2 != nil || uid <= 0 || gid <= 0 {
		return 0, 0, errSaaSConflict
	}
	return uid, gid, nil
}

func (e *Engine) extractSaaSManagedTree(ctx context.Context, archive, stage *os.Root, b saasSiteBackupReceipt, uid, gid int) error {
	st, err := archive.Lstat(saasSiteArchive)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() != b.Bytes {
		return errSaaSConflict
	}
	file, err := archive.Open(saasSiteArchive)
	if err != nil {
		return err
	}
	defer file.Close()
	if current, err := file.Stat(); err != nil || !os.SameFile(st, current) {
		return errSaaSConflict
	}
	vault, err := security.OpenVault(filepath.Join(e.Root, "backup.key"))
	if err != nil {
		return err
	}
	hash := sha256.New()
	input, writer := io.Pipe()
	defer input.Close()
	drained := make(chan error, 1)
	go func() {
		err := security.DecryptFileTo(vault, io.TeeReader(&contextReader{ctx: ctx, r: file}, hash), writer)
		_ = writer.CloseWithError(err)
		drained <- err
	}()
	if err := stageSaaSManagedTree(ctx, input, stage, uid, gid); err != nil {
		_ = input.CloseWithError(err)
		<-drained
		return err
	}
	if err := <-drained; err != nil {
		return err
	}
	if hex.EncodeToString(hash.Sum(nil)) != b.SHA256 {
		return errSaaSConflict
	}
	return ctx.Err()
}

func stageSaaSManagedTree(ctx context.Context, input io.Reader, stage *os.Root, uid, gid int) error {
	gz, err := gzip.NewReader(&contextReader{ctx: ctx, r: input})
	if err != nil {
		return err
	}
	defer gz.Close()
	reader := tar.NewReader(gz)
	seen := make(map[string]bool)
	var dirs []string
	var total int64
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		name, err := archiveName(header.Name)
		if err != nil || name != header.Name || seen[name] || len(seen) >= 1_000_000 || header.Size < 0 ||
			header.Size > fileArchiveLimit-total || header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeDir {
			return errSaaSConflict
		}
		seen[name] = true
		total += header.Size
		top, _, _ := strings.Cut(name, "/")
		switch top {
		case "site":
			continue // still-present original TLS and site tree; never overwrite
		case "entrance":
			if name != "entrance" && name != "entrance/binding.json" && name != "entrance/site.conf" {
				return errSaaSConflict
			}
		case "managed":
		default:
			return errSaaSConflict
		}
		mode := os.FileMode(header.Mode)
		owner, group := header.Uid, header.Gid
		switch name {
		case "managed/state":
			if header.Typeflag != tar.TypeDir || mode != 0700 || owner != 0 {
				return errSaaSConflict
			}
			owner, group = uid, gid
		case "managed/state/messages.sqlite":
			if header.Typeflag != tar.TypeReg || mode != 0600 || owner != 0 || header.Size < 1 {
				return errSaaSConflict
			}
			owner, group = uid, gid
		default:
			if strings.HasPrefix(name, "managed/state/") || owner != 0 || group != 0 && group != gid {
				return errSaaSConflict
			}
			if header.Typeflag == tar.TypeDir {
				if !slices.Contains([]os.FileMode{0700, 0750, 0751}, mode) {
					return errSaaSConflict
				}
			} else if !slices.Contains([]os.FileMode{0444, 0600, 0640}, mode) {
				return errSaaSConflict
			}
		}
		if header.Typeflag == tar.TypeDir {
			if err := stage.Mkdir(name, 0700); err != nil {
				return err
			}
			dirs = append(dirs, name)
		} else {
			if err := ensureRootSpace(stage, header.Size); err != nil {
				return err
			}
			if err := saasWriteNew(stage, name, mode, func(out io.Writer) error {
				_, err := io.CopyN(out, reader, header.Size)
				return err
			}); err != nil {
				return err
			}
		}
		if err := stage.Chown(name, owner, group); err != nil {
			return err
		}
		if err := stage.Chmod(name, mode); err != nil {
			return err
		}
	}
	for _, name := range slices.Backward(dirs) {
		if err := saasSyncDir(stage, name); err != nil {
			return err
		}
	}
	if err := saasCheckManagedDir(stage, "managed", 0, gid, 0751); err != nil {
		return err
	}
	if err := saasCheckManagedDir(stage, "managed/state", uid, gid, 0700); err != nil {
		return err
	}
	_, err = io.Copy(io.Discard, gz)
	return err
}
