//go:build linux

package siteservice

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"

	"opsview/internal/saasruntime"
)

// VisitorStore owns one site's durable SQLite outbox independently of the
// replaceable public projection. Only Nginx can supply the client address.
type VisitorStore struct {
	messages *saasruntime.MessageStore
	site     string
}

func OpenVisitorStore(ctx context.Context, root, site string) (*VisitorStore, error) {
	dir := filepath.Join(root, "site-state/outbox")
	if real, err := filepath.EvalSymlinks(dir); err != nil || real != dir {
		return nil, errors.New("invalid site outbox")
	}
	messages, err := saasruntime.OpenMessages(ctx, dir, site)
	if err != nil {
		return nil, err
	}
	return &VisitorStore{messages, site}, nil
}
func (v *VisitorStore) Close() error { return v.messages.Close() }
func (v *VisitorStore) Pending(ctx context.Context) ([]byte, error) {
	items, err := v.messages.Pending(ctx, 1)
	if err != nil || len(items) == 0 {
		return nil, err
	}
	return json.Marshal(items[0])
}
func (v *VisitorStore) Acknowledge(ctx context.Context, id, hash string) error {
	return v.messages.Acknowledge(ctx, v.site, id, hash)
}
func (v *VisitorStore) Form(w http.ResponseWriter, r *http.Request, revision, origin string, raw []byte) {
	var definitions []saasruntime.FormDefinition
	addr, err := netip.ParseAddr(r.Header.Get("X-Real-IP"))
	base, parseErr := url.Parse(origin)
	if err != nil || parseErr != nil || base.Scheme != "https" || json.Unmarshal(raw, &definitions) != nil {
		http.Error(w, "invalid form context", 400)
		return
	}
	fields := map[string]saasruntime.FormDefinition{}
	for _, f := range definitions {
		if f.StaticSupported() == nil {
			fields[f.Key()] = f
		}
	}
	forms, err := saasruntime.NewForms(v.messages, revision, "https", []string{base.Host}, fields)
	if err != nil {
		http.Error(w, "invalid form definition", 503)
		return
	}
	forms.Serve(w, r, addr.String())
}
