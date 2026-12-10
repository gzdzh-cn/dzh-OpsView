package saasruntime

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strconv"
)

// Definition is the credential-free dynamic portion of one sealed release.
// Site operations and access policy are registered separately by the node.
type Definition struct {
	PlatformPublic bool                      `json:"platform_public,omitempty"`
	Schema         int                       `json:"schema"`
	Site           string                    `json:"site_id"`
	Release        string                    `json:"release_id"`
	Forms          map[string]FormDefinition `json:"forms,omitempty"`
	Counters       map[string]CounterBinding `json:"counters,omitempty"`
	Search         *SearchDefinition         `json:"search,omitempty"`
}

type CounterBinding struct {
	URL      string `json:"url"`
	Baseline uint32 `json:"baseline"`
}

// DecodeDefinition verifies normalized identities and cross-references. It
// never opens a path from the package; hasPage checks its sealed logical routes.
func DecodeDefinition(raw []byte, site, release string, hasPage func(string, string) bool) (Definition, error) {
	var d Definition
	if len(raw) == 0 || len(raw) > 8<<20 || hasPage == nil || !idPattern.MatchString(site) || !idPattern.MatchString(release) {
		return d, errors.New("invalid runtime definition envelope")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&d) != nil || dec.Decode(new(any)) != io.EOF || d.Schema != 1 || d.Site != site || d.Release != release || len(d.Forms) > 200 || len(d.Counters) > 10000 {
		return Definition{}, errors.New("invalid runtime definition")
	}
	for key, f := range d.Forms {
		if key != f.Key() || f.StaticSupported() != nil {
			return Definition{}, errors.New("unsupported published form")
		}
	}
	for key, c := range d.Counters {
		id, err := strconv.ParseInt(key, 10, 32)
		if err != nil || id < 1 || strconv.FormatInt(id, 10) != key || c.Baseline > math.MaxInt32 || !validCatalogURL(c.URL) ||
			!hasPage(c.URL, "pc") || !hasPage(c.URL, "mobile") {
			return Definition{}, errors.New("invalid published counter binding")
		}
	}
	if d.Search != nil {
		if err := d.Search.Validate(); err != nil {
			return Definition{}, err
		}
		for mark, home := range d.Search.Homes {
			if !hasPage(home, "pc") || !hasPage(home, "mobile") || !identifierLanguage.MatchString(mark) {
				return Definition{}, errors.New("published search language home missing")
			}
		}
		validateRoutes := func(home string, c *SearchCatalog) error {
			if c == nil {
				return nil
			}
			for device, view := range c.Devices {
				if view.HasLanding && !hasPage(home+"search/index.html", device) {
					return errors.New("published search form missing")
				}
				if c.Options.Contract == 1 {
					for _, doc := range view.Documents {
						if !hasPage(doc.Path, device) {
							return errors.New("published search target missing")
						}
					}
				}
			}
			return nil
		}
		if err := validateRoutes("/", d.Search.Default); err != nil {
			return Definition{}, err
		}
		for mark, c := range d.Search.Languages {
			if err := validateRoutes(d.Search.Homes[mark], c); err != nil {
				return Definition{}, err
			}
		}
	}
	return d, nil
}

func (d Definition) Runtime(store *MessageStore, policy AccessPolicy, scheme string, static http.Handler) (*Runtime, error) {
	return d.runtimeWithMessages(store, store, policy, scheme, static)
}

func (d Definition) runtimeWithMessages(store, messages *MessageStore, policy AccessPolicy, scheme string, static http.Handler) (*Runtime, error) {
	if store == nil || messages == nil || d.Site != store.site || d.Site != messages.site || d.Site != policy.Site {
		return nil, errors.New("runtime definition owner mismatch")
	}
	forms, err := NewForms(messages, d.Release, scheme, policy.Authorities, d.Forms)
	if err != nil {
		return nil, err
	}
	initial := make(map[int64]uint32, len(d.Counters))
	for key, value := range d.Counters {
		id, err := strconv.ParseInt(key, 10, 32)
		if err != nil || strconv.FormatInt(id, 10) != key {
			return nil, errors.New("invalid counter binding")
		}
		initial[id] = value.Baseline
	}
	counters, err := NewCounters(store, initial)
	if err != nil {
		return nil, err
	}
	var search *Search
	if d.Search != nil {
		search, err = NewSearch(store, *d.Search)
		if err != nil {
			return nil, err
		}
	}
	return NewRuntime(policy, forms, counters, search, static)
}
