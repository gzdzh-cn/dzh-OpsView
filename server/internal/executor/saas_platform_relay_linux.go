//go:build linux

package executor

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasruntime"
)

const platformIssuerRoot = "/etc/opsview/saas-public-issuers"
const siteRelayRoot = "/etc/opsview/saas-relays"

var errPlatformRelay = errors.New("站点到 SaaS 的 HTTPS 通道未通过校验")

type platformRelayProfile struct {
	Node       string   `json:"node_id"`
	Origin     string   `json:"origin"`
	ServerPins []string `json:"server_spki_sha256"`
}

type platformRelayFiles struct {
	Config, ServerCA, ClientCert, ClientKey []byte
}

func readPlatformIssuer(owner saasCandidateOwner) (saasruntime.MessageRelayConfig, platformRelayFiles, error) {
	var cfg saasruntime.MessageRelayConfig
	var files platformRelayFiles
	if os.Geteuid() != 0 || !saasID.MatchString(owner.Node) || !saasID.MatchString(owner.Principal) || !saasID.MatchString(owner.Site) {
		return cfg, files, errPlatformRelay
	}
	profilePath := filepath.Join(platformIssuerRoot, owner.Principal)
	for _, directory := range []string{"/etc", "/etc/opsview", platformIssuerRoot, profilePath} {
		st, err := os.Lstat(directory)
		if err != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
			return cfg, files, errPlatformRelay
		}
	}
	root, err := os.OpenRoot(profilePath)
	if err != nil {
		return cfg, files, errPlatformRelay
	}
	defer root.Close()
	read := func(name string, max int64) ([]byte, error) {
		path := filepath.Join(profilePath, name)
		if !saasProtectedFile(path, false) {
			return nil, errPlatformRelay
		}
		return saasRead(root, name, max)
	}
	raw, err := read("relay.json", 4096)
	var profile platformRelayProfile
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err != nil || decoder.Decode(&profile) != nil || decoder.Decode(new(any)) != io.EOF || profile.Node != owner.Node {
		return cfg, files, errPlatformRelay
	}
	issuerCert, err := read("client-ca.pem", 64<<10)
	if err != nil {
		return cfg, files, errPlatformRelay
	}
	info, err := root.Lstat("client-ca.key")
	if err != nil || info.Mode().Perm()&0077 != 0 {
		return cfg, files, errPlatformRelay
	}
	issuerKey, err := read("client-ca.key", 64<<10)
	if err != nil {
		return cfg, files, errPlatformRelay
	}
	defer clear(issuerKey)
	issuer, err := tls.X509KeyPair(issuerCert, issuerKey)
	if err != nil || len(issuer.Certificate) != 1 {
		return cfg, files, errPlatformRelay
	}
	signer, ok := issuer.PrivateKey.(crypto.Signer)
	authority, err := x509.ParseCertificate(issuer.Certificate[0])
	if !ok || err != nil || !authority.IsCA || authority.KeyUsage&x509.KeyUsageCertSign == 0 {
		return cfg, files, errPlatformRelay
	}
	now := time.Now()
	expiry := min(now.AddDate(1, 0, 0).Unix(), authority.NotAfter.Unix())
	if now.Before(authority.NotBefore) || expiry <= now.Add(time.Hour).Unix() {
		return cfg, files, errPlatformRelay
	}
	serverCA, err := read("relay-ca.pem", 64<<10)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(serverCA) {
		return cfg, files, errPlatformRelay
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return cfg, files, errPlatformRelay
	}
	defer clear(private)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return cfg, files, errPlatformRelay
	}
	serial.Add(serial, big.NewInt(1))
	leaf := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: owner.Site},
		NotBefore: now.Add(-time.Minute), NotAfter: time.Unix(expiry, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, authority, public, signer)
	if err != nil {
		return cfg, files, errPlatformRelay
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return cfg, files, errPlatformRelay
	}
	defer clear(key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		clear(keyPEM)
		return cfg, files, errPlatformRelay
	}
	cfg = saasruntime.MessageRelayConfig{Node: owner.Node, Site: owner.Site, Origin: profile.Origin, ServerPins: profile.ServerPins, Roots: roots, ClientCertificate: pair}
	jsonConfig, err := json.Marshal(struct {
		platformRelayProfile
		Site string `json:"site_id"`
	}{profile, owner.Site})
	if err != nil {
		clear(keyPEM)
		return cfg, files, errPlatformRelay
	}
	return cfg, platformRelayFiles{jsonConfig, serverCA, certPEM, keyPEM}, nil
}

func (e *Engine) saasPlatformRelayPreflight(ctx context.Context, op model.Operation) (model.Config, error) {
	owner := saasCandidateOwner{Node: op.Params.String("saasNode"), Principal: op.Params.String("saasPrincipal"), Site: op.Params.String("saasSite")}
	cfg, files, err := readPlatformIssuer(owner)
	defer clear(files.ClientKey)
	if err != nil || saasruntime.CheckPlatformPublic(ctx, cfg) != nil {
		return model.Config{"blocker": "PLATFORM_RELAY_NOT_READY"}, nil
	}
	return model.Config{}, nil
}

func ensureSaaSPlatformRelay(ctx context.Context, owner saasCandidateOwner, gid int) error {
	if err := saasCheckRelayIdentity(owner.Resource, owner.Node, owner.Site, gid); err == nil {
		return nil
	}
	if !saasID.MatchString(owner.Resource) || gid < 100 {
		return errPlatformRelay
	}
	cfg, files, err := readPlatformIssuer(owner)
	defer clear(files.ClientKey)
	if err != nil || saasruntime.CheckPlatformPublic(ctx, cfg) != nil {
		return errPlatformRelay
	}
	if err := os.Mkdir(siteRelayRoot, 0711); err == nil {
		if os.Chmod(siteRelayRoot, 0711) != nil {
			return errPlatformRelay
		}
	} else if !errors.Is(err, os.ErrExist) {
		return errPlatformRelay
	}
	st, err := os.Lstat(siteRelayRoot)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 || st.Mode().Perm()&0001 == 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return errPlatformRelay
	}
	stage, err := os.MkdirTemp(siteRelayRoot, ".public-")
	if err != nil {
		return errPlatformRelay
	}
	defer os.RemoveAll(stage)
	for name, content := range map[string][]byte{
		"relay.json": files.Config, "relay-ca.pem": files.ServerCA,
		"relay-client.pem": files.ClientCert, "relay-client.key": files.ClientKey,
	} {
		p := filepath.Join(stage, name)
		if err := os.WriteFile(p, content, 0400); err != nil || os.Chown(p, 0, gid) != nil || os.Chmod(p, 0440) != nil {
			return errPlatformRelay
		}
	}
	if os.Chown(stage, 0, gid) != nil || os.Chmod(stage, 0750) != nil {
		return errPlatformRelay
	}
	target := filepath.Join(siteRelayRoot, owner.Resource)
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		return errPlatformRelay
	}
	if err := os.Rename(stage, target); err != nil {
		return errPlatformRelay
	}
	return saasCheckRelayIdentity(owner.Resource, owner.Node, owner.Site, gid)
}
