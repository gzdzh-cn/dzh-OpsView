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
	"path/filepath"
	"time"

	"opsview/internal/saasruntime"
	"opsview/internal/security"
)

const saasSiteArchive = "site.ovb"
const saasSiteBackupSeal = "site.saas-backup-seal"

// Only a lifecycle worker holding the site lock may construct this binding.
// Paths are derived from executor registration, not from the machine request.
type saasSiteBackupBinding struct {
	Owner             saasCandidateOwner
	Request           string
	Instance          string
	Version           int
	Installed         saasActivated
	Ingress           string
	Policy            string
	SecondaryConf     string `json:",omitempty"`
	SecondaryGrant    string `json:",omitempty"`
	SecondaryRegistry string `json:",omitempty"`
}

func (b saasSiteBackupBinding) valid() bool {
	return saasID.MatchString(b.Owner.Node) && saasID.MatchString(b.Owner.Principal) && saasID.MatchString(b.Owner.Site) &&
		saasID.MatchString(b.Owner.Resource) && saasID.MatchString(b.Request) && saasID.MatchString(b.Instance) &&
		b.Version > 0 && saasID.MatchString(b.Installed.Revision) && saasDigest.MatchString(b.Installed.Manifest) &&
		saasDigest.MatchString(b.Ingress) && saasDigest.MatchString(b.Policy) &&
		(b.SecondaryConf == "" && b.SecondaryGrant == "" && b.SecondaryRegistry == "" ||
			saasDigest.MatchString(b.SecondaryConf) && saasDigest.MatchString(b.SecondaryGrant) && saasDigest.MatchString(b.SecondaryRegistry))
}

func (b saasSiteBackupBinding) matchesIngress(data []byte) bool {
	primary, secondary, err := saasSplitIngress(data)
	return err == nil && saasHash(primary) == b.Ingress &&
		(b.SecondaryConf == "" && len(secondary) == 0 || b.SecondaryConf != "" && len(secondary) != 0 && saasHash(secondary) == b.SecondaryConf)
}

func (b saasSiteBackupBinding) matchesAliasMetadata(managed *os.Root, grantFile, registryFile string) bool {
	if b.SecondaryConf == "" {
		return true
	}
	grant, grantErr := saasRead(managed, grantFile, 16<<10)
	registry, registryErr := saasRead(managed, registryFile, 32<<10)
	return grantErr == nil && registryErr == nil && saasHash(grant) == b.SecondaryGrant && saasHash(registry) == b.SecondaryRegistry
}

type saasSiteBackupReceipt struct {
	Binding saasSiteBackupBinding
	SHA256  string
	Bytes   int64
	Created time.Time
}

// sealSaaSSiteBackup creates an encrypted, site-scoped recovery archive before
// the lifecycle worker mutates the entry point or moves private data. The
// caller verifies that all public writers are disabled, before and after copy.
func (e *Engine) sealSaaSSiteBackup(ctx context.Context, b saasSiteBackupBinding, verifyStopped func() error) (saasSiteBackupReceipt, error) {
	var empty saasSiteBackupReceipt
	if !b.valid() || verifyStopped == nil {
		return empty, errSaaSConflict
	}
	r, err := os.OpenRoot(e.Root)
	if err != nil {
		return empty, err
	}
	defer r.Close()
	base := filepath.Join("saas-site-backups", b.Owner.Resource)
	for _, path := range []string{"saas-site-backups", base} {
		if err := saasMkdir(r, path, 0700); err != nil {
			return empty, err
		}
	}
	backups, err := r.OpenRoot(base)
	if err != nil {
		return empty, err
	}
	defer backups.Close()
	if _, err := backups.Lstat(b.Request); err == nil {
		receipt, err := readSaaSSiteBackup(ctx, backups, b)
		if err != nil {
			return empty, err
		}
		if err := clearSaaSSiteCapture(backups, b); err != nil {
			return empty, err
		}
		return receipt, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return empty, err
	}
	if err := verifyStopped(); err != nil {
		return empty, err
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	openSource := func(path string) (*os.Root, error) {
		name, err := safePath(e.Root, path)
		if err != nil {
			return nil, err
		}
		if hasNestedMount(name) {
			return nil, errSaaSConflict
		}
		return r.OpenRoot(path)
	}
	managed, err := openSource(filepath.Join("saas-managed", b.Owner.Resource))
	if err != nil {
		return empty, err
	}
	defer managed.Close()
	site, err := openSource(filepath.Join("sites", b.Owner.Resource))
	if err != nil {
		return empty, err
	}
	defer site.Close()
	var owner saasCandidateOwner
	var active saasManagedActive
	if saasLoad(managed, "owner.json", &owner) != nil || owner != b.Owner ||
		saasLoad(managed, "active.json", &active) != nil || active.Owner != b.Owner ||
		active.Version != b.Installed || active.ConfigHash != b.Ingress {
		return empty, errSaaSConflict
	}
	policy, err := saasRead(managed, "policy.json", 64<<10)
	if err != nil || saasHash(policy) != b.Policy {
		return empty, errSaaSConflict
	}
	ingressPath := filepath.Join("instances", b.Instance, "conf", "sites", b.Owner.Resource+".conf")
	if _, err := safePath(e.Root, ingressPath); err != nil {
		return empty, err
	}
	conf, err := saasRead(r, ingressPath, 16<<20)
	if err != nil || !b.matchesIngress(conf) ||
		!b.matchesAliasMetadata(managed, saasruntime.LocalAliasFile, saasSecondaryRegistryFile) {
		return empty, errSaaSConflict
	}

	// This private stage never satisfies a read of an original request. Only
	// an atomic rename can make a verified backup visible to the worker.
	capture := ".capture-" + b.Request
	if err := clearSaaSSiteCapture(backups, b); err != nil {
		return empty, err
	}
	if err := backups.Mkdir(capture, 0700); err != nil {
		return empty, err
	}
	defer backups.RemoveAll(capture)
	stage, err := backups.OpenRoot(capture)
	if err != nil {
		return empty, err
	}
	defer stage.Close()
	if err := saasJSON(stage, "capture.json", b); err != nil {
		return empty, err
	}
	if err := saasSyncDir(backups, "."); err != nil {
		return empty, err
	}
	temp := stage.Name()
	for _, dir := range []string{"state", "entrance", "sealed"} {
		if err := saasMkdir(stage, dir, 0700); err != nil {
			return empty, err
		}
	}
	if err := saasAtomic(stage, "entrance/site.conf", 0600, conf); err != nil {
		return empty, err
	}
	if err := saasJSON(stage, "entrance/binding.json", b); err != nil {
		return empty, err
	}
	if err := saasruntime.SnapshotState(ctx, filepath.Join(managed.Name(), "state"), filepath.Join(temp, "state"), b.Owner.Site); err != nil {
		return empty, err
	}
	snapshot, err := stage.OpenRoot("state")
	if err != nil {
		return empty, err
	}
	defer snapshot.Close()
	entrance, err := stage.OpenRoot("entrance")
	if err != nil {
		return empty, err
	}
	defer entrance.Close()
	plain := filepath.Join(temp, "site.tar.gz")
	if err := archiveScopes(ctx, plain, []archiveScope{
		{root: managed, prefix: "managed", excludes: []string{"state"}},
		{root: snapshot, prefix: "managed/state"},
		{root: site, prefix: "site"},
		{root: entrance, prefix: "entrance"},
	}); err != nil {
		return empty, err
	}
	vault, err := security.OpenVault(filepath.Join(e.Root, "backup.key"))
	if err != nil {
		return empty, err
	}
	archive := filepath.Join(temp, "sealed", saasSiteArchive)
	if err := encryptBackup(vault, plain, archive); err != nil {
		return empty, err
	}
	plainHash, _, err := saasSiteArchiveDigest(ctx, stage, "site.tar.gz")
	if err != nil {
		return empty, err
	}
	encrypted, err := stage.Open("sealed/" + saasSiteArchive)
	if err != nil {
		return empty, err
	}
	reopened := sha256.New()
	err = security.DecryptFileTo(vault, &contextReader{ctx: ctx, r: encrypted}, reopened)
	if err := errors.Join(err, encrypted.Close()); err != nil {
		return empty, err
	}
	if hex.EncodeToString(reopened.Sum(nil)) != plainHash {
		return empty, errSaaSConflict
	}
	if err := verifyArchiveTree(ctx, plain); err != nil {
		return empty, err
	}
	if err := verifySaaSSiteArchive(ctx, plain, stage, b); err != nil {
		return empty, err
	}
	if err := verifyStopped(); err != nil {
		return empty, err
	}
	sum, n, err := saasSiteArchiveDigest(ctx, stage, "sealed/"+saasSiteArchive)
	if err != nil {
		return empty, err
	}
	receipt := saasSiteBackupReceipt{Binding: b, SHA256: sum, Bytes: n, Created: time.Now().UTC()}
	sealed, err := stage.OpenRoot("sealed")
	if err != nil {
		return empty, err
	}
	defer sealed.Close()
	if b.SecondaryRegistry != "" {
		// Only the routing index is duplicated outside the ciphertext so the
		// tombstones can be verified before rebuilding a lost managed tree.
		// These bytes came from the verified archive; no TLS keys are copied.
		raw, err := saasRead(stage, "restored-secondary-registry.json", 32<<10)
		if err != nil || saasHash(raw) != b.SecondaryRegistry {
			return empty, errors.Join(errSaaSConflict, err)
		}
		if err := saasAtomic(sealed, saasSecondaryRegistryFile, 0600, raw); err != nil {
			return empty, err
		}
	}
	if err := saasJSON(sealed, "receipt.json", receipt); err != nil {
		return empty, err
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if err := renameFileEntry(stage, "sealed", backups, b.Request, true); err != nil {
		return empty, err
	}
	if err := saasSyncDir(backups, "."); err != nil {
		return empty, err
	}
	return receipt, nil
}

// Only this original request may discard its uncommitted work after an
// executor exit. Unexpected ownership, format and mounts are preserved for
// operator inspection. The caller holds the site lock.
func clearSaaSSiteCapture(base *os.Root, binding saasSiteBackupBinding) error {
	name := ".capture-" + binding.Request
	info, err := base.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || hasNestedMount(filepath.Join(base.Name(), name)) {
		return errSaaSConflict
	}
	dir, err := base.OpenRoot(name)
	if err != nil {
		return err
	}
	defer dir.Close()
	var found saasSiteBackupBinding
	err = saasLoad(dir, "capture.json", &found)
	if errors.Is(err, os.ErrNotExist) {
		// Before the journal becomes durable the directory can only be
		// empty or contain the journal's exact pending copy.
		f, openErr := dir.Open(".")
		if openErr != nil {
			return openErr
		}
		items, readErr := f.ReadDir(2)
		if errors.Is(readErr, io.EOF) {
			readErr = nil
		}
		if err = errors.Join(readErr, f.Close()); err != nil {
			return err
		}
		switch {
		case len(items) == 0:
			found = binding
			err = nil
		case len(items) == 1 && items[0].Name() == "capture.json.next":
			err = saasLoad(dir, "capture.json.next", &found)
		default:
			return errSaaSConflict
		}
	}
	if err != nil || found != binding {
		return errSaaSConflict
	}
	if err := base.RemoveAll(name); err != nil {
		return err
	}
	return saasSyncDir(base, ".")
}

func readSaaSSiteBackup(ctx context.Context, base *os.Root, binding saasSiteBackupBinding) (saasSiteBackupReceipt, error) {
	var receipt saasSiteBackupReceipt
	dir := binding.Request
	info, err := base.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return receipt, errSaaSConflict
	}
	if err := saasLoad(base, dir+"/receipt.json", &receipt); err != nil || receipt.Binding != binding ||
		!saasDigest.MatchString(receipt.SHA256) || receipt.Bytes < 1 || receipt.Created.IsZero() {
		return saasSiteBackupReceipt{}, errSaaSConflict
	}
	sum, n, err := saasSiteArchiveDigest(ctx, base, dir+"/"+saasSiteArchive)
	if err != nil {
		return saasSiteBackupReceipt{}, err
	}
	if sum != receipt.SHA256 || n != receipt.Bytes {
		return saasSiteBackupReceipt{}, errSaaSConflict
	}
	return receipt, saasSyncDir(base, ".")
}

func saasSiteArchiveDigest(ctx context.Context, root *os.Root, name string) (string, int64, error) {
	st, err := root.Lstat(name)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() < 1 || st.Size() > 2*fileArchiveLimit {
		return "", 0, errSaaSConflict
	}
	f, err := root.Open(name)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return "", 0, errSaaSConflict
	}
	h := sha256.New()
	n, err := io.CopyBuffer(h, &contextReader{ctx: ctx, r: io.LimitReader(f, st.Size()+1)}, make([]byte, 1<<20))
	if err != nil {
		return "", 0, errors.Join(errSaaSConflict, err)
	}
	if n != st.Size() {
		return "", 0, errSaaSConflict
	}
	return hex.EncodeToString(h.Sum(nil)), n, ctx.Err()
}

func verifySaaSSiteArchive(ctx context.Context, name string, stage *os.Root, b saasSiteBackupBinding) error {
	in, err := os.Open(name)
	if err != nil {
		return err
	}
	defer in.Close()
	gz, err := gzip.NewReader(in)
	if err != nil {
		return err
	}
	defer gz.Close()
	reader := tar.NewReader(&contextReader{ctx: ctx, r: gz})
	want := map[string]string{
		"managed/state/messages.sqlite": "restored.sqlite",
		"managed/active.json":           "restored-active.json",
		"managed/policy.json":           "restored-policy.json",
		"entrance/binding.json":         "restored-binding.json",
		"entrance/site.conf":            "restored-site.conf",
	}
	if b.SecondaryConf != "" {
		want["managed/"+saasruntime.LocalAliasFile] = "restored-aliases.json"
		want["managed/"+saasSecondaryRegistryFile] = "restored-secondary-registry.json"
	}
	seen := map[string]struct{}{}
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		clean, err := archiveName(header.Name)
		if err != nil || clean != header.Name {
			return errSaaSConflict
		}
		if _, ok := seen[clean]; ok {
			return errSaaSConflict
		}
		seen[clean] = struct{}{}
		if dst, ok := want[clean]; ok {
			if header.Typeflag != tar.TypeReg || header.Size < 1 {
				return errSaaSConflict
			}
			if err := saasWriteNew(stage, dst, 0600, func(w io.Writer) error {
				_, err := io.CopyN(w, reader, header.Size)
				return err
			}); err != nil {
				return err
			}
		}
	}
	var restoredBinding saasSiteBackupBinding
	var active saasManagedActive
	if saasLoad(stage, "restored-binding.json", &restoredBinding) != nil || restoredBinding != b ||
		saasLoad(stage, "restored-active.json", &active) != nil || active.Owner != b.Owner ||
		active.Version != b.Installed || active.ConfigHash != b.Ingress {
		return errSaaSConflict
	}
	ingress, ingressErr := saasRead(stage, "restored-site.conf", 16<<20)
	policy, policyErr := saasRead(stage, "restored-policy.json", 64<<10)
	if ingressErr != nil || policyErr != nil || !b.matchesIngress(ingress) || saasHash(policy) != b.Policy ||
		!b.matchesAliasMetadata(stage, "restored-aliases.json", "restored-secondary-registry.json") {
		return errSaaSConflict
	}
	return saasruntime.VerifyStateSnapshot(ctx, filepath.Join(stage.Name(), "restored.sqlite"), b.Owner.Site)
}
