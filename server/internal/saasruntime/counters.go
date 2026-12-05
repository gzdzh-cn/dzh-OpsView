package saasruntime

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// CounterIDs is the registered set for one sealed release. The optional
// baseline carries existing counts without overwriting local visitor history.
type Counters struct {
	store   *MessageStore
	initial map[int64]uint32
}

func NewCounters(store *MessageStore, baseline map[int64]uint32) (*Counters, error) {
	if store == nil || len(baseline) > 10000 {
		return nil, errors.New("invalid counter catalog")
	}
	sealed := make(map[int64]uint32, len(baseline))
	for id, value := range baseline {
		if id < 1 || id > math.MaxInt32 || value > math.MaxInt32 {
			return nil, errors.New("invalid counter identity or baseline")
		}
		sealed[id] = value
	}
	return &Counters{store: store, initial: sealed}, nil
}

func (c *Counters) values(parent context.Context, ids []int64, increment bool) (map[int64]uint32, error) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	tx, err := c.store.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	out := map[int64]uint32{}
	for _, id := range ids {
		base, found := c.initial[id]
		if !found {
			return nil, errors.New("unpublished counter")
		}
		if increment {
			if _, err := tx.ExecContext(ctx, `INSERT INTO counters(document,value) VALUES (?,min(2147483647,?+1))
 ON CONFLICT(document) DO UPDATE SET value=min(2147483647,max(value,?)+1)`, id, base, base); err != nil {
				return nil, err
			}
		}
		var value uint32
		if err := tx.QueryRowContext(ctx, "SELECT value FROM counters WHERE document=?", id).Scan(&value); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		out[id] = max(value, base)
	}
	return out, tx.Commit()
}

func counterRoute(u *url.URL) bool {
	if u.Path != "/index.php" || u.RawPath != "" {
		return false
	}
	q := u.Query()
	return q.Get("m") == "api" && q.Get("c") == "Ajax" && q.Get("a") == "arcclick"
}

func (c *Counters) requestIDs(q url.Values) ([]int64, error) {
	invalid := errors.New("invalid counter query")
	for k, v := range q {
		if len(v) != 1 {
			return nil, invalid
		}
		switch k {
		case "m", "c", "a", "aids", "aid":
		case "type":
			if v[0] != "view" && v[0] != "lists" {
				return nil, invalid
			}
		case "_ajax":
			if v[0] != "1" {
				return nil, invalid
			}
		default:
			return nil, invalid
		}
	}
	if q.Has("aids") == q.Has("aid") {
		return nil, invalid
	}
	value := q.Get("aids")
	if value == "" {
		value = q.Get("aid")
	}
	parts := strings.Split(value, ",")
	if len(parts) > 20 {
		return nil, invalid
	}
	ids := make([]int64, 0, len(parts))
	seen := map[int64]bool{}
	for _, s := range parts {
		id, err := strconv.ParseInt(s, 10, 32)
		if _, published := c.initial[id]; err != nil || !published || strconv.FormatInt(id, 10) != s {
			return nil, invalid
		}
		if !seen[id] {
			ids = append(ids, id)
			seen[id] = true
		}
	}
	return ids, nil
}

func (c *Counters) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "COUNTER_METHOD", 405)
		return
	}
	if len(r.URL.RawQuery) > 1024 {
		http.Error(w, "COUNTER_QUERY_INVALID", 400)
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		http.Error(w, "COUNTER_QUERY_INVALID", 400)
		return
	}
	ids, err := c.requestIDs(q)
	if err != nil {
		http.Error(w, "COUNTER_QUERY_INVALID", 400)
		return
	}
	count, err := c.values(r.Context(), ids, r.Method == http.MethodGet && q.Get("type") == "view")
	if err != nil {
		http.Error(w, "COUNTER_UNAVAILABLE", 503)
		return
	}
	ajax := strings.EqualFold(r.Header.Get("X-Requested-With"), "XMLHttpRequest") || q.Get("_ajax") == "1"
	var body string
	switch {
	case ajax && q.Has("aids"):
		type response struct {
			ID    int64  `json:"aid"`
			Click uint32 `json:"click"`
		}
		batch := make(map[string]response, len(ids))
		for _, id := range ids {
			batch[strconv.FormatInt(id, 10)] = response{id, count[id]}
		}
		b, _ := json.Marshal(batch)
		body = string(b)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	case ajax:
		body = strconv.FormatUint(uint64(count[ids[0]]), 10)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	default:
		body = fmt.Sprintf("document.write('%d');\r\n", count[ids[0]])
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	}
	if r.Method == http.MethodGet {
		_, _ = w.Write([]byte(body))
	}
}
