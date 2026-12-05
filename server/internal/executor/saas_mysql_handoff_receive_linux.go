//go:build linux

package executor

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"os"

	"opsview/internal/saasintegration"
	"opsview/internal/security"
)

const saasMySQLHandoffCompanion = "mysql-companion.sqlite"

// Receive into a new, request-owned private staging directory. The source's
// vault never leaves its node. Only the portable SQLite companion may exist
// as plaintext in this directory; the dump streams into the target vault.
// These files are inputs, not a staged/adopted database receipt.
func receiveSaaSMySQLHandoff(ctx context.Context, key saasintegration.ActivationKey, a saasintegration.MySQLHandoffAttestation,
	peer ed25519.PublicKey, quarantine *os.Root, vault *security.Vault, source io.Reader) (retErr error) {
	if !key.Valid() || key.Node != a.TargetNode || key.Site != a.Site || key.Request != a.TargetRequest ||
		!a.Verify(peer) || source == nil || vault == nil || quarantine == nil ||
		saasCheckManagedDir(quarantine, ".", 0, 0, 0700) != nil {
		return errSaaSConflict
	}
	open := func(name string) (*os.File, error) {
		return quarantine.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	}
	sqlite, err := open(saasMySQLHandoffCompanion)
	if err != nil {
		return err
	}
	var mysql *os.File
	defer func() {
		// At this point both handles are closed, including on receive errors.
		if retErr != nil {
			retErr = errors.Join(retErr, quarantine.Remove(saasMySQLHandoffCompanion))
			if mysql != nil {
				retErr = errors.Join(retErr, quarantine.Remove(saasMySQLHandoffCapture))
			}
			retErr = errors.Join(retErr, saasSyncDir(quarantine, "."))
		}
	}()
	mysql, err = open(saasMySQLHandoffCapture)
	if err != nil {
		return errors.Join(err, sqlite.Close())
	}
	dump, toVault := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := security.EncryptFileTo(vault, dump, mysql)
		_ = dump.CloseWithError(err)
		done <- err
	}()
	received := a.ReceiveMySQLHandoffPayload(ctx, peer, source, sqlite, toVault)
	_ = toVault.CloseWithError(received)
	encrypted := <-done
	if received != nil || encrypted != nil {
		return errors.Join(errSaaSConflict, received, encrypted, sqlite.Close(), mysql.Close())
	}
	if err := errors.Join(sqlite.Sync(), mysql.Sync(), sqlite.Close(), mysql.Close()); err != nil {
		return err
	}
	return saasSyncDir(quarantine, ".")
}
