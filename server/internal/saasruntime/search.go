package saasruntime

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

type SearchDefinition struct {
	Default   *SearchCatalog            `json:"default,omitempty"`
	Languages map[string]*SearchCatalog `json:"languages,omitempty"`
	Homes     map[string]string         `json:"homes,omitempty"`
}

type Search struct {
	store *MessageStore
	def   SearchDefinition
}

func NewSearch(store *MessageStore, definition SearchDefinition) (*Search, error) {
	if store == nil {
		return nil, errors.New("missing site search store")
	}
	if err := definition.Validate(); err != nil {
		return nil, err
	}
	// Freeze the trusted definition while the runtime is serving requests.
	raw, err := json.Marshal(definition)
	var sealed SearchDefinition
	if err != nil || len(raw) > 8<<20 || json.Unmarshal(raw, &sealed) != nil {
		return nil, errors.New("invalid search catalogue budget")
	}
	return &Search{store: store, def: sealed}, nil
}

func (definition SearchDefinition) Validate() error {
	if len(definition.Languages) > 7 || len(definition.Homes) > 8 {
		return errors.New("invalid published search services")
	}
	if err := validateSearch(definition.Default); err != nil {
		return err
	}
	for mark, home := range definition.Homes {
		if !identifierLanguage.MatchString(mark) || (home != "/"+mark+"/" && home != "/") {
			return errors.New("invalid published search home")
		}
		if home == "/" && definition.Default != nil && definition.Default.Options.Language != mark {
			return errors.New("multiple default search languages")
		}
	}
	for mark, catalog := range definition.Languages {
		if definition.Homes[mark] != "/"+mark+"/" || catalog == nil || catalog.Options.Language != mark {
			return errors.New("invalid published search language")
		}
		if err := validateSearch(catalog); err != nil {
			return err
		}
	}
	return nil
}

func (s *Search) lookup(u *url.URL) (*SearchCatalog, string) {
	q := u.Query()
	marks, lang := q["lang"]
	if lang && len(marks) != 1 {
		return nil, ""
	}
	if searchRoute(u) {
		if lang {
			if c := s.def.Languages[marks[0]]; c != nil {
				return c, s.def.Homes[marks[0]] + "search.html"
			}
			if s.def.Default == nil || s.def.Default.Options.Language != marks[0] {
				return nil, ""
			}
		}
		return s.def.Default, "/search.html"
	}
	for mark, c := range s.def.Languages {
		if home := s.def.Homes[mark]; u.Path == home+"search" || u.Path == home+"search.html" {
			if !lang || marks[0] == mark {
				return c, home + "search.html"
			}
			return nil, ""
		}
	}
	return nil, ""
}

func (s *Search) landing(u *url.URL, device string) string {
	if u.Path != "/index.php" || u.RawPath != "" || len(u.RawQuery) > 200 {
		return ""
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(q["m"]) != 1 || q.Get("m") != "home" || len(q["c"]) != 1 ||
		q.Get("c") != "Search" || len(q["a"]) != 1 || q.Get("a") != "index" {
		return ""
	}
	catalog, home := s.def.Default, "/"
	if marks, found := q["lang"]; found {
		if len(q) != 4 || len(marks) != 1 {
			return ""
		}
		if c := s.def.Languages[marks[0]]; c != nil {
			catalog, home = c, s.def.Homes[marks[0]]
		} else if catalog == nil || catalog.Options.Language != marks[0] {
			return ""
		}
	} else if len(q) != 3 {
		return ""
	}
	if catalog == nil || !catalog.Devices[device].HasLanding {
		return ""
	}
	return home + "search/index.html"
}

func (s *Search) serve(w http.ResponseWriter, r *http.Request, device, ip string) bool {
	catalog, canonical := s.lookup(r.URL)
	if catalog == nil {
		// An explicit but unavailable language must not fall through to an
		// unrelated page that has the same path in the default language.
		if r.URL.Query().Has("lang") {
			if searchRoute(r.URL) {
				http.NotFound(w, r)
				return true
			}
			for _, home := range s.def.Homes {
				if r.URL.Path == home+"search.html" || r.URL.Path == home+"search" {
					http.NotFound(w, r)
					return true
				}
			}
		}
		return false
	}
	w.Header().Set("Vary", "User-Agent")
	catalog.serveHTTPAt(w, r, device, canonical, func(string, int) error {
		return s.record(r.Context(), catalog.Options, ip)
	})
	return true
}

type searchFault struct {
	status     int
	code       string
	retryAfter int
}

func (f searchFault) Error() string { return f.code }

// The visitor budget uses SQLite outside the release tree. It survives
// restart and rollback. Match text and result content do not enter this DB.
func (s *Search) record(parent context.Context, opt SearchOptions, ip string) error {
	canonical, err := netip.ParseAddr(ip)
	if err != nil || canonical.Zone() != "" {
		return searchFault{status: 400, code: "SEARCH_VISITOR_INVALID"}
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	tx, err := s.store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := s.store.now().Unix()
	key := hash([]byte(s.store.site + ":" + canonical.Unmap().String()))
	if _, err = tx.ExecContext(ctx, "DELETE FROM search_rates WHERE updated<? AND blocked_until<=?", now-999999, now); err != nil {
		return err
	}
	var data []byte
	var hits []int64
	var until int64
	err = tx.QueryRowContext(ctx, "SELECT hits,blocked_until FROM search_rates WHERE visitor=?", key).Scan(&data, &until)
	if errors.Is(err, sql.ErrNoRows) {
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM search_rates").Scan(&count); err != nil {
			return err
		}
		if count >= 4000 {
			return searchFault{status: 429, code: "SEARCH_RATE_CAPACITY"}
		}
	} else if err != nil {
		return err
	} else if len(data) > 8192 || json.Unmarshal(data, &hits) != nil || len(hits) > 512 || until < 0 || until > now+999999 {
		return searchFault{status: 503, code: "SEARCH_RATE_STATE_INVALID"}
	}
	if until > now {
		return searchFault{429, "SEARCH_RATE_LIMIT", int(until - now)}
	}
	live := hits[:0]
	for _, hit := range hits {
		if hit > now-int64(opt.Second) && hit <= now {
			live = append(live, hit)
		}
	}
	until = 0
	if len(live) >= opt.Max && opt.Locking > 0 {
		until = now + int64(opt.Locking)
	} else {
		if len(live) >= 512 {
			return searchFault{status: 429, code: "SEARCH_RATE_STATE_BUDGET"}
		}
		live = append(live, now)
	}
	data, err = json.Marshal(live)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO search_rates VALUES (?,?,?,?)
 ON CONFLICT(visitor) DO UPDATE SET hits=excluded.hits,blocked_until=excluded.blocked_until,updated=excluded.updated`, key, data, until, now); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if until > now {
		return searchFault{429, "SEARCH_RATE_LIMIT", int(until - now)}
	}
	return nil
}

func requestDevice(r *http.Request) string {
	ua := strings.ToLower(r.UserAgent())
	for _, mark := range []string{"mobile", "iphone", "android"} {
		if strings.Contains(ua, mark) {
			return "mobile"
		}
	}
	return "pc"
}
