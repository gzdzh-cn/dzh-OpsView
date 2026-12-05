//go:build linux

package executor

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"opsview/internal/saasintegration"
	"opsview/internal/security"
)

func (e *Engine) handleSaaSSourceHandoffDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	var q SaaSSourceHandoffDownload
	if d.Decode(&q) != nil || !errors.Is(d.Decode(new(any)), io.EOF) || !q.Valid() {
		http.Error(w, "invalid source handoff binding", http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	control, unlock, err := e.lockSaaSHandoff(ctx, q.Resource, false)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer unlock()
	if saasCheckManagedDir(control, saasHandoffFinal, 0, 0, 0700) != nil {
		http.NotFound(w, r)
		return
	}
	root, err := control.OpenRoot(saasHandoffFinal)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer root.Close()
	var prior saasSourceHandoffReceipt
	if saasLoad(root, saasHandoffSeal, &prior) != nil {
		http.NotFound(w, r)
		return
	}
	b := prior.Binding
	hasMySQL := b.MySQL != (saasintegration.MySQLHandoffSourceBinding{})
	if hasMySQL && !b.MySQL.Valid() || hasMySQL != (q.MySQL != nil) || !b.Source.valid() || b.Source.Owner != (saasCandidateOwner{
		Node: q.Node, Principal: q.Principal, Site: q.Site, Resource: q.Resource,
	}) || b.Request != q.Request || b.Target != q.Target || b.TargetRequest != q.TargetRequest || b.DomainsSHA != q.DomainsSHA || prior.Payload != q.Payload {
		http.NotFound(w, r)
		return
	}
	// Verify the committed encrypted bytes before releasing data. This does
	// not depend on the site's current DNS after the handoff.
	if _, err := readSaaSSourceHandoff(ctx, control, b); err != nil {
		http.NotFound(w, r)
		return
	}
	vault, err := e.saasHandoffVault()
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if q.MySQL != nil {
		a := *q.MySQL
		signer, err := e.openSaaSHandoffSigner(false)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer clear(signer)
		pub := signer.Public().(ed25519.PublicKey)
		if a.HandoffClaim != prior.claim() || !b.MySQL.Matches(a.Database) || !a.Verify(pub) {
			http.NotFound(w, r)
			return
		}
		// A failure before the first byte can still return a clean error.
		// After streaming starts, abort instead of reporting a full package.
		stream := &saasMySQLSourceStream{ResponseWriter: w, length: q.Payload.Bytes + a.Database.DumpBytes,
			sqlite: q.Payload.SHA256, mysql: a.Database.DumpSHA256}
		if err := streamSaaSMySQLHandoffBundle(ctx, root, vault, a, pub, stream); err != nil {
			if stream.started {
				panic(http.ErrAbortHandler)
			}
			http.NotFound(w, r)
		}
		return
	}
	in, err := root.OpenFile(saasHandoffPayload, fileNoFollow(), 0)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer in.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(q.Payload.Bytes, 10))
	w.Header().Set("X-SaaS-State-SHA256", q.Payload.SHA256)
	w.Header().Set("Cache-Control", "no-store")
	h := sha256.New()
	counted := &saasHandoffWriter{remaining: q.Payload.Bytes, out: io.MultiWriter(w, h)}
	err = security.DecryptFileTo(vault, &contextReader{ctx: ctx, r: in}, counted)
	if err != nil || counted.remaining != 0 || hex.EncodeToString(h.Sum(nil)) != q.Payload.SHA256 {
		panic(http.ErrAbortHandler)
	}
}

type saasMySQLSourceStream struct {
	http.ResponseWriter
	length        int64
	sqlite, mysql string
	started       bool
}

func (s *saasMySQLSourceStream) Write(b []byte) (int, error) {
	if !s.started {
		s.Header().Set("Content-Type", "application/octet-stream")
		s.Header().Set("Cache-Control", "no-store")
		s.Header().Set("Content-Length", strconv.FormatInt(s.length, 10))
		s.Header().Set("X-SaaS-State-SHA256", s.sqlite)
		s.Header().Set("X-SaaS-MySQL-State-SHA256", s.mysql)
		s.started = true
	}
	return s.ResponseWriter.Write(b)
}

type saasHandoffWriter struct {
	remaining int64
	out       io.Writer
}

func (w *saasHandoffWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > w.remaining {
		return 0, errors.New("invalid source handoff size")
	}
	n, err := w.out.Write(p)
	w.remaining -= int64(n)
	return n, err
}
