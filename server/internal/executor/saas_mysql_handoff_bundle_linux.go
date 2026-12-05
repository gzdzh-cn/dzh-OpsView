//go:build linux

package executor

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"

	"opsview/internal/saasintegration"
	"opsview/internal/security"
)

const saasMySQLHandoffManifest = "mysql-source-seal.json"

// The source prepares this receipt in its exact request's private staging
// directory. A caller publishes the whole directory atomically only after
// checking the site, relay and source account still match the intent.
func sealSaaSMySQLHandoffBundle(ctx context.Context, root *os.Root, vault *security.Vault, claim saasintegration.MySQLHandoffClaim,
	signer ed25519.PrivateKey) (saasintegration.MySQLHandoffAttestation, error) {
	var empty saasintegration.MySQLHandoffAttestation
	if root == nil || saasCheckManagedDir(root, ".", 0, 0, 0700) != nil || vault == nil || !claim.Valid() {
		return empty, errSaaSConflict
	}
	if err := visitSaaSMySQLHandoffBundle(ctx, root, vault, claim, nil); err != nil {
		return empty, err
	}
	a, err := claim.Sign(signer)
	if err != nil {
		return empty, err
	}
	var original saasintegration.MySQLHandoffAttestation
	if err := saasLoad(root, saasMySQLHandoffManifest, &original); err == nil {
		if original != a {
			return empty, errSaaSConflict
		}
		return original, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return empty, err
	}
	if err := saasJSON(root, saasMySQLHandoffManifest, a); err != nil {
		return empty, err
	}
	return a, nil
}

// Stream only the sealed files for the original request. Source-local
// ciphertext is never sent (it contains node-local vault metadata). Read
// the signed manifest and verify both encrypted files completely before
// sending any plaintext. The receiver verifies the bytes independently.
func streamSaaSMySQLHandoffBundle(ctx context.Context, root *os.Root, vault *security.Vault, a saasintegration.MySQLHandoffAttestation,
	sourceKey ed25519.PublicKey, out io.Writer) error {
	if root == nil || saasCheckManagedDir(root, ".", 0, 0, 0700) != nil || vault == nil || out == nil || !a.Verify(sourceKey) {
		return errSaaSConflict
	}
	var persisted saasintegration.MySQLHandoffAttestation
	if err := saasLoad(root, saasMySQLHandoffManifest, &persisted); err != nil || persisted != a {
		return fmt.Errorf("MySQL handoff source receipt differs: %w", errSaaSConflict)
	}
	if err := visitSaaSMySQLHandoffBundle(ctx, root, vault, a.MySQLHandoffClaim, nil); err != nil {
		return err
	}
	return visitSaaSMySQLHandoffBundle(ctx, root, vault, a.MySQLHandoffClaim, out)
}

func visitSaaSMySQLHandoffBundle(ctx context.Context, root *os.Root, vault *security.Vault, claim saasintegration.MySQLHandoffClaim, out io.Writer) error {
	if out == nil {
		out = io.Discard
	}
	for _, part := range []struct {
		name, digest string
		size         int64
	}{
		{saasHandoffPayload, claim.Payload.SHA256, claim.Payload.Bytes},
		{saasMySQLHandoffCapture, claim.Database.DumpSHA256, claim.Database.DumpBytes},
	} {
		f, err := root.OpenFile(part.name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		var st unix.Stat_t
		// Check the actual opened inode, not a path lookup.
		if err := unix.Fstat(int(f.Fd()), &st); err != nil || st.Mode != unix.S_IFREG|0600 || st.Uid != 0 ||
			st.Gid != 0 || st.Nlink != 1 || st.Size <= part.size || st.Size > 4<<30 {
			return errors.Join(errSaaSConflict, f.Close())
		}
		digest := sha256.New()
		bounded := &saasMySQLHandoffDigest{h: io.MultiWriter(digest, out), left: part.size}
		err = security.DecryptFileTo(vault, &contextReader{ctx: ctx, r: f}, bounded)
		if err := errors.Join(err, f.Close()); err != nil || bounded.left != 0 || hex.EncodeToString(digest.Sum(nil)) != part.digest {
			return errors.Join(fmt.Errorf("MySQL handoff source payload differs: %w", errSaaSConflict), err)
		}
	}
	return ctx.Err()
}
