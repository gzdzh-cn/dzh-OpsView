package executor

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"opsview/internal/model"
	"opsview/internal/security"
)

const saasCaddyCertificatePrefix = " # opsview-saas-certificate "

var saasCaddyCertificateSource = regexp.MustCompile(`^(sites/[a-f0-9]{32}(/(domain-tls|secondary-tls)/[a-f0-9]{32})?|saas-target-domain-certificates/[a-f0-9]{32}/[a-f0-9]{32}/[a-f0-9]{64})/cert$`)

func saasCaddyTLSLine(certDir string) string {
	id := saasHash([]byte(certDir))
	dest := "{$XDG_DATA_HOME}/../conf/saas-tls/" + id + "/current"
	return fmt.Sprintf("%s%s\n tls %q %q\n", saasCaddyCertificatePrefix, certDir, dest+"/fullchain.pem", dest+"/key.pem")
}

func saasCaddyMirrorTLS(config []byte, certDir string) []byte {
	original := fmt.Appendf(nil, " tls %q %q\n", certDir+"/fullchain.pem", certDir+"/key.pem")
	return bytes.Replace(config, original, []byte(saasCaddyTLSLine(certDir)), 1)
}

// Keep the executor-owned key at 0600. Caddy receives a root-owned copy
// readable only by its dedicated service group. Provisioning reads the same
// owned on-disk configuration used by reload and rollback.
func (e *Engine) prepareSaaSCaddyCertificates(inst model.Resource, base string) error {
	siteConfigs, err := filepath.Glob(filepath.Join(base, "conf", "sites", "*.conf"))
	if err != nil {
		return err
	}
	var root *os.Root
	for _, path := range siteConfigs {
		conf, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for line := range strings.SplitSeq(string(conf), "\n") {
			source, found := strings.CutPrefix(line, saasCaddyCertificatePrefix)
			if !found {
				continue
			}
			relative, err := filepath.Rel(e.Root, source)
			if err != nil || !saasCaddyCertificateSource.MatchString(relative) {
				return errSaaSConflict
			}
			if checked, err := safePath(e.Root, relative); err != nil || checked != source {
				return errSaaSConflict
			}
			if root == nil {
				root, err = os.OpenRoot(e.Root)
				if err != nil {
					return err
				}
				defer root.Close()
			}
			if err := copySaaSCaddyCertificate(root, relative, base, saasHash([]byte(source)), webServiceUser(inst)); err != nil {
				return err
			}
		}
	}
	return nil
}

func copySaaSCaddyCertificate(root *os.Root, source, base, id, serviceUser string) error {
	chain, err := saasRead(root, filepath.Join(source, "fullchain.pem"), 256<<10)
	if err != nil {
		return err
	}
	keyFile := filepath.Join(source, "key.pem")
	st, err := root.Lstat(keyFile)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return errSaaSConflict
	}
	key, err := saasRead(root, keyFile, 32<<10)
	if err != nil {
		return err
	}
	if _, err := parseLibraryCertificate(chain, key); err != nil {
		return errSaaSConflict
	}
	group, err := user.LookupGroup(serviceUser)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil {
		return err
	}
	directory := filepath.Join(base, "conf", "saas-tls")
	if err := secureSaaSCaddyMirrorDir(directory, gid); err != nil {
		return err
	}
	directory = filepath.Join(directory, id)
	if err := secureSaaSCaddyMirrorDir(directory, gid); err != nil {
		return err
	}
	current := filepath.Join(directory, "current")
	if live, err := os.Readlink(current); err == nil && strings.HasPrefix(live, "pair-") && filepath.Base(live) == live {
		liveChain, chainErr := os.ReadFile(filepath.Join(directory, live, "fullchain.pem"))
		liveKey, keyErr := os.ReadFile(filepath.Join(directory, live, "key.pem"))
		if chainErr == nil && keyErr == nil && bytes.Equal(liveChain, chain) && bytes.Equal(liveKey, key) {
			return nil
		}
	}
	pair, err := os.MkdirTemp(directory, "pair-")
	if err != nil {
		return err
	}
	link := pair + ".current"
	committed := false
	defer func() {
		_ = os.Remove(link)
		if !committed {
			_ = os.RemoveAll(pair)
		}
	}()
	if err := secureSaaSCaddyMirrorDir(pair, gid); err != nil {
		return err
	}
	for name, content := range map[string][]byte{"fullchain.pem": chain, "key.pem": key} {
		path := filepath.Join(pair, name)
		if err := security.WriteAtomic(path, content, 0600); err != nil {
			return err
		}
		if err := os.Chown(path, 0, gid); err != nil {
			return err
		}
		if err := os.Chmod(path, 0640); err != nil {
			return err
		}
	}
	if err := os.Symlink(filepath.Base(pair), link); err != nil {
		return err
	}
	if err := os.Rename(link, current); err != nil {
		return err
	}
	committed = true
	mirror, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer mirror.Close()
	if err := saasSyncDir(mirror, "."); err != nil {
		return err
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() && strings.HasPrefix(entry.Name(), "pair-") && entry.Name() != filepath.Base(pair) {
			if err := mirror.RemoveAll(entry.Name()); err != nil {
				return err
			}
		}
	}
	return nil
}

func secureSaaSCaddyMirrorDir(path string, gid int) error {
	if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if st, err := os.Lstat(path); err != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return errSaaSConflict
	}
	if err := os.Chown(path, 0, gid); err != nil {
		return err
	}
	return os.Chmod(path, 0750)
}
