package saasruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const messageSyncPath = "/api/v1/integrations/opsview/sites/"

var errMessageRelay = errors.New("SaaS did not confirm the original message")

// MessagePush is the machine-to-machine wire representation. Payload is
// encoded as base64 by JSON so intermediate encoders never change its digest.
type MessagePush struct {
	Node    string `json:"node_id"`
	Site    string `json:"site_id"`
	ID      string `json:"message_id"`
	SHA256  string `json:"sha256"`
	Payload []byte `json:"payload"`
}

type MessagePushReceipt struct {
	Node   string `json:"node_id"`
	Site   string `json:"site_id"`
	ID     string `json:"message_id"`
	SHA256 string `json:"sha256"`
}

type MessageRelayConfig struct {
	Node, Site, Origin string
	ServerPins         []string
	Roots              *x509.CertPool
	ClientCertificate  tls.Certificate
}

type MessageRelay struct {
	store    *MessageStore
	node     string
	endpoint string
	client   *http.Client
}

func NewMessageRelay(store *MessageStore, cfg MessageRelayConfig) (*MessageRelay, error) {
	if store == nil || cfg.Site != store.site {
		return nil, errors.New("invalid site message relay identity")
	}
	origin, client, err := siteRelayClient(cfg)
	if err != nil {
		return nil, err
	}
	origin.Path = messageSyncPath + cfg.Site + "/messages/"
	return &MessageRelay{store: store, node: cfg.Node, endpoint: origin.String(), client: client}, nil
}

func siteRelayClient(cfg MessageRelayConfig) (*url.URL, *http.Client, error) {
	const invalid = "invalid site message relay identity"
	if !idPattern.MatchString(cfg.Site) || !idPattern.MatchString(cfg.Node) || cfg.Roots == nil ||
		len(cfg.ClientCertificate.Certificate) == 0 || cfg.ClientCertificate.PrivateKey == nil ||
		len(cfg.ServerPins) < 1 || len(cfg.ServerPins) > 2 {
		return nil, nil, errors.New(invalid)
	}
	origin, err := url.Parse(cfg.Origin)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil ||
		origin.Fragment != "" || origin.RawPath != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Opaque != "" ||
		(origin.Path != "" && origin.Path != "/") || strings.HasSuffix(cfg.Origin, "#") {
		return nil, nil, errors.New("invalid site message relay destination")
	}
	pins := slices.Clone(cfg.ServerPins)
	for _, p := range pins {
		if !hashPattern.MatchString(p) {
			return nil, nil, errors.New(invalid)
		}
	}
	transport := &http.Transport{
		MaxConnsPerHost: 1, IdleConnTimeout: 30 * time.Second, ResponseHeaderTimeout: 10 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second, MaxResponseHeaderBytes: 16 << 10, DisableCompression: true,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, RootCAs: cfg.Roots.Clone(), ServerName: origin.Hostname(),
			Certificates: []tls.Certificate{cfg.ClientCertificate},
			VerifyConnection: func(v tls.ConnectionState) error {
				if len(v.VerifiedChains) == 0 || len(v.PeerCertificates) == 0 {
					return errors.New(invalid)
				}
				h := sha256.Sum256(v.PeerCertificates[0].RawSubjectPublicKeyInfo)
				fp := hex.EncodeToString(h[:])
				for _, expected := range pins {
					if subtle.ConstantTimeCompare([]byte(fp), []byte(expected)) == 1 {
						return nil
					}
				}
				return errors.New(invalid)
			},
		},
	}
	return origin, &http.Client{
		Transport: transport, Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func (r *MessageRelay) Close() { r.client.CloseIdleConnections() }

// Flush retries the exact original message until SaaS acknowledges a durable
// write. A lost or contradictory response never clears the outbox. No URLs,
// credentials or message contents are sent through errors or logs.
func (r *MessageRelay) Flush(ctx context.Context, limit int) (int, error) {
	pending, err := r.store.Pending(ctx, limit)
	if err != nil {
		return 0, errMessageRelay
	}
	done := 0
	for _, item := range pending {
		if err := r.push(ctx, item); err != nil {
			return done, err
		}
		done++
	}
	return done, nil
}

func (r *MessageRelay) push(ctx context.Context, item OutboundMessage) error {
	out := MessagePush{Node: r.node, Site: r.store.site, ID: item.ID, SHA256: item.SHA256, Payload: []byte(item.Payload)}
	raw, err := json.Marshal(out)
	if err != nil {
		return errMessageRelay
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, r.endpoint+item.ID, bytes.NewReader(raw))
	if err != nil {
		return errMessageRelay
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	reply, err := r.client.Do(req)
	if err != nil {
		return errMessageRelay
	}
	defer reply.Body.Close()
	media, _, err := mime.ParseMediaType(reply.Header.Get("Content-Type"))
	if err != nil || reply.StatusCode != http.StatusOK || media != "application/json" {
		return errMessageRelay
	}
	const limit = 2048
	body, err := io.ReadAll(io.LimitReader(reply.Body, limit+1))
	if err != nil || len(body) > limit {
		return errMessageRelay
	}
	var received MessagePushReceipt
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if dec.Decode(&received) != nil || !errors.Is(dec.Decode(new(any)), io.EOF) ||
		received != (MessagePushReceipt{Node: out.Node, Site: out.Site, ID: out.ID, SHA256: out.SHA256}) {
		return errMessageRelay
	}
	if err := r.store.Acknowledge(ctx, received.Site, received.ID, received.SHA256); err != nil {
		return errMessageRelay
	}
	return nil
}

// FlushLocalMessages is for a separate, site-scoped service. It never
// creates a replacement state store and does not contact SaaS if the local
// access policy invalidates the site or the publisher halted its runtime.
func FlushLocalMessages(ctx context.Context, directory string, cfg MessageRelayConfig, limit int) (int, error) {
	return FlushLocalMessagesWithStore(ctx, directory, cfg, limit, nil)
}

func FlushLocalMessagesWithStore(ctx context.Context, directory string, cfg MessageRelayConfig, limit int, open MessageStoreOpener) (int, error) {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return 0, errMessageRelay
	}
	before, err := os.Lstat(directory)
	if err != nil || !before.IsDir() || before.Mode().Perm()&0022 != 0 {
		return 0, errMessageRelay
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return 0, errMessageRelay
	}
	defer root.Close()
	if after, err := root.Stat("."); err != nil || !os.SameFile(before, after) {
		return 0, errMessageRelay
	}
	allowed := func() (bool, error) {
		raw, err := readLocalFile(root, "policy.json", 64<<10, true)
		var policy LocalPolicy
		if err != nil || strictLocalJSON(raw, &policy) != nil || policy.Version < 1 || policy.Policy.Site != cfg.Site {
			return false, errMessageRelay
		}
		return policy.Policy.Enabled && policy.Policy.Expires.After(time.Now()), nil
	}
	if ok, err := allowed(); err != nil || !ok {
		return 0, err
	}
	var store *MessageStore
	if open == nil {
		store, err = openMessages(ctx, filepath.Join(directory, "state"), cfg.Site, false)
	} else {
		store, err = open(ctx, cfg.Site)
	}
	if store != nil {
		defer store.Close()
	}
	if err != nil || store == nil || store.site != cfg.Site {
		return 0, errMessageRelay
	}
	relay, err := NewMessageRelay(store, cfg)
	if err != nil {
		return 0, err
	}
	defer relay.Close()
	items, err := store.Pending(ctx, limit)
	if err != nil {
		return 0, errMessageRelay
	}
	for i, item := range items {
		if ok, err := allowed(); err != nil || !ok {
			return i, err
		}
		if err := relay.push(ctx, item); err != nil {
			return i, err
		}
	}
	return len(items), nil
}
