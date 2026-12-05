//go:build linux

package executor

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"strings"
	"syscall"

	"opsview/internal/security"
)

const saasHandoffKeyDirectory = "saas-handoff-keys"
const saasHandoffSigningSeed = "signing.key"
const saasHandoffStagingKey = "staging.key"
const saasHandoffPeerDirectory = "saas-handoff-trust"

func readSaaSHandoffProtected(root *os.Root, path string, max int64) ([]byte, error) {
	file, err := root.OpenFile(path, fileNoFollow()|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	fi, err := file.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 || fi.Size() < 1 || fi.Size() > max {
		return nil, errSaaSConflict
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 {
		return nil, errSaaSConflict
	}
	data, err := io.ReadAll(io.LimitReader(file, max+1))
	if err != nil || int64(len(data)) != fi.Size() {
		return nil, errSaaSConflict
	}
	return data, nil
}

// Read or initialize a node-local key. Atomic no-replace publication prevents
// another executor invocation from rotating a key already pinned by a peer.
func (e *Engine) saasHandoffKey(name string, create bool) ([]byte, error) {
	if name != saasHandoffSigningSeed && name != saasHandoffStagingKey {
		return nil, errSaaSConflict
	}
	if os.Geteuid() != 0 || !saasSafeAbs(e.Root) {
		return nil, errSaaSConflict
	}
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	verify := saasCheckManagedDir
	if create {
		verify = saasManagedMkdir
	}
	if err := verify(root, saasHandoffKeyDirectory, 0, 0, 0700); err != nil {
		return nil, err
	}
	keys, err := root.OpenRoot(saasHandoffKeyDirectory)
	if err != nil {
		return nil, err
	}
	defer keys.Close()
	seed, err := readSaaSHandoffProtected(keys, name, ed25519.SeedSize)
	if create && errors.Is(err, os.ErrNotExist) {
		var fresh [ed25519.SeedSize]byte
		defer clear(fresh[:])
		if _, err := rand.Read(fresh[:]); err != nil {
			return nil, err
		}
		tmp := ".init-" + security.ID()
		defer keys.Remove(tmp)
		if err := saasWriteNew(keys, tmp, 0600, func(w io.Writer) error {
			_, err := w.Write(fresh[:])
			return err
		}); err != nil {
			return nil, err
		}
		if err := renameFileEntry(keys, tmp, keys, name, true); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if err := saasSyncDir(keys, "."); err != nil {
			return nil, err
		}
		seed, err = readSaaSHandoffProtected(keys, name, ed25519.SeedSize)
	}
	if err != nil {
		return nil, err
	}
	if len(seed) != ed25519.SeedSize {
		clear(seed)
		return nil, errSaaSConflict
	}
	return seed, nil
}

func (e *Engine) saasHandoffSigner() (ed25519.PrivateKey, error) {
	return e.openSaaSHandoffSigner(true)
}

func (e *Engine) openSaaSHandoffSigner(create bool) (ed25519.PrivateKey, error) {
	seed, err := e.saasHandoffKey(saasHandoffSigningSeed, create)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	return ed25519.NewKeyFromSeed(seed), nil
}

func (e *Engine) saasTargetHandoffVault(create bool) (*security.Vault, error) {
	key, err := e.saasHandoffKey(saasHandoffStagingKey, create)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return security.VaultFromKey(key)
}

// SaaSHandoffPublicKey is a local root-only operation. Trust is configured
// independently on each receiving node; it is never learned from a package.
func (e *Engine) SaaSHandoffPublicKey() (string, error) {
	key, err := e.saasHandoffSigner()
	if err != nil {
		return "", err
	}
	defer clear(key)
	return base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)), nil
}

func (e *Engine) saasHandoffPeerKey(node string) (ed25519.PublicKey, error) {
	if !saasID.MatchString(node) || !saasSafeAbs(e.Root) {
		return nil, errSaaSConflict
	}
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if err := saasCheckManagedDir(root, saasHandoffPeerDirectory, 0, 0, 0700); err != nil {
		return nil, err
	}
	peers, err := root.OpenRoot(saasHandoffPeerDirectory)
	if err != nil {
		return nil, err
	}
	defer peers.Close()
	buf, err := readSaaSHandoffProtected(peers, node+".pub", 44)
	if err != nil {
		return nil, err
	}
	pin := strings.TrimSuffix(string(buf), "\n")
	key, err := base64.RawURLEncoding.Strict().DecodeString(pin)
	if err != nil || len(key) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(key) != pin {
		return nil, errSaaSConflict
	}
	return ed25519.PublicKey(key), nil
}
