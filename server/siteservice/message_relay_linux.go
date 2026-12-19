//go:build linux

package siteservice

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"opsview/internal/saasruntime"
)

// The service receives files through systemd LoadCredential. Neither the
// private key nor the target is supplied by a release or HTTP API.
func runMessageRelay(directory string, localCredentials bool, open saasruntime.MessageStoreOpener) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	credentials := os.Getenv("CREDENTIALS_DIRECTORY")
	if localCredentials {
		var err error
		credentials, err = localRelayDirectory(directory)
		if err != nil {
			return err
		}
	}
	cfg, err := readRelayCredentials(credentials, localCredentials)
	if err != nil {
		return err
	}
	interval, retry := 15*time.Second, 15*time.Second
	timer := time.NewTimer(0)
	defer timer.Stop()
	missed := false
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
		}
		attempt, cancel := context.WithTimeout(ctx, 35*time.Second)
		_, err := saasruntime.FlushLocalMessagesWithStore(attempt, directory, cfg, 16, open)
		cancel()
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			if !missed {
				log.Print("留言待同步，将按原记录重试")
			}
			missed = true
			timer.Reset(retry)
			retry = min(5*time.Minute, 2*retry)
		} else {
			if missed {
				log.Print("留言同步连接恢复")
			}
			missed = false
			retry = interval
			timer.Reset(interval)
		}
	}
}

func localRelayDirectory(directory string) (string, error) {
	const base = "/etc/opsview/saas-relays"
	resource := filepath.Base(directory)
	if !regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(resource) {
		return "", errors.New("站点留言同步凭据目录无效")
	}
	credentials := filepath.Join(base, resource)
	for _, parent := range []string{"/etc", "/etc/opsview", base, credentials} {
		st, err := os.Lstat(parent)
		if err != nil || !st.IsDir() || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode().Perm()&0022 != 0 {
			return "", errors.New("站点留言同步凭据目录未受保护")
		}
		if parent == credentials && (st.Mode().Perm() != 0750 || st.Sys().(*syscall.Stat_t).Gid != uint32(os.Getegid())) {
			return "", errors.New("站点留言同步凭据目录权限无效")
		}
	}
	return credentials, nil
}

func readRelayCredentials(directory string, local bool) (saasruntime.MessageRelayConfig, error) {
	var result saasruntime.MessageRelayConfig
	fault := errors.New("站点留言同步凭据无效")
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return result, fault
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return result, fault
	}
	defer root.Close()
	read := func(name string, limit int64, private bool) ([]byte, error) {
		st, err := root.Lstat(name)
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 {
			return nil, fmt.Errorf("%w：检查 %s 的文件类型和权限", fault, name)
		}
		if local {
			owner := st.Sys().(*syscall.Stat_t)
			if owner.Uid != 0 || owner.Gid != uint32(os.Getegid()) || st.Mode().Perm() != 0440 {
				return nil, fmt.Errorf("%w：检查 %s 的本站归属和权限", fault, name)
			}
		} else if private && st.Mode().Perm()&0077 != 0 {
			return nil, fmt.Errorf("%w：检查 %s 的读取权限", fault, name)
		}
		f, err := root.Open(name)
		if err != nil {
			return nil, fault
		}
		defer f.Close()
		if same, err := f.Stat(); err != nil || !os.SameFile(st, same) {
			return nil, fault
		}
		data, err := io.ReadAll(io.LimitReader(f, limit+1))
		if err != nil || len(data) < 1 || int64(len(data)) > limit {
			return nil, fault
		}
		return data, nil
	}
	raw, err := read("relay.json", 4096, false)
	if err != nil {
		return result, err
	}
	var config struct {
		Node       string   `json:"node_id"`
		Site       string   `json:"site_id"`
		Origin     string   `json:"origin"`
		ServerPins []string `json:"server_spki_sha256"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&config) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
		return result, fault
	}
	ca, err := read("relay-ca.pem", 64<<10, false)
	if err != nil {
		return result, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return result, fault
	}
	cert, err := read("relay-client.pem", 32<<10, false)
	if err != nil {
		return result, err
	}
	key, err := read("relay-client.key", 32<<10, true)
	if err != nil {
		return result, err
	}
	defer clear(key)
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return result, fault
	}
	return saasruntime.MessageRelayConfig{Node: config.Node, Site: config.Site, Origin: config.Origin, ServerPins: config.ServerPins, Roots: roots, ClientCertificate: pair}, nil
}
