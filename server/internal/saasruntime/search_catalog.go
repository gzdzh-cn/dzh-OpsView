package saasruntime

import (
	"errors"
	"fmt"
	stdhtml "html"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/html"
	"golang.org/x/text/unicode/norm"
)

// Catalogue validation, matching and pager rendering mirror the SaaS Webman
// release contract. There is no editor, template execution or SQL here.
// SearchCatalog is sealed inside the private, hashed release manifest. Public
// requests never query the editing database or invoke a renderer. The first
// reviewed contract is the original webman-default search page DOM.
type SearchCatalog struct {
	Options SearchOptions         `json:"options"`
	Devices map[string]SearchView `json:"devices"`
}
type SearchOptions struct {
	Contract int      `json:"contract,omitempty"`
	Language string   `json:"language,omitempty"`
	Fields   []string `json:"fields,omitempty"`
	Second   int      `json:"second,omitempty"`
	Max      int      `json:"max,omitempty"`
	Locking  int      `json:"locking,omitempty"`
	Mode     string   `json:"mode"`
	All      bool     `json:"all"`
	Tabu     []string `json:"tabu"`
}
type SearchView struct {
	Shell      string           `json:"shell"`
	Empty      string           `json:"empty"`
	Token      string           `json:"token"`
	Documents  []SearchDocument `json:"documents"`
	Layout     string           `json:"layout,omitempty"`
	PageSize   int              `json:"page_size,omitempty"`
	HasLanding bool             `json:"has_landing,omitempty"`
}
type SearchDocument struct {
	ID     int64             `json:"id,omitempty"`
	Path   string            `json:"path,omitempty"`
	Fields map[string]string `json:"fields,omitempty"`
	Title  string            `json:"title"`
	HTML   string            `json:"html"`
}

const resultSlot = "<!--saas-search-results-->"
const pagesSlot = "<!--saas-search-pagination-->"

func nodes(root *html.Node, predicate func(*html.Node) bool) []*html.Node {
	var out []*html.Node
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && predicate(n) {
			out = append(out, n)
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(root)
	return out
}
func searchAttribute(n *html.Node, key, value string) bool {
	for _, a := range n.Attr {
		if a.Key == key && a.Val == value {
			return true
		}
	}
	return false
}

var searchLayouts = []string{"news-rows", "", "list", "tiles", "table", "normal-list", "article-cards", "news-definitions", "picture-definitions", "picture-list", "dated-list", "mobile-loop", "search-thumbnails", "compact-news"}

func validateSearch(c *SearchCatalog) error {
	if c == nil {
		return nil
	}
	o := c.Options
	if o.Contract < 0 || o.Contract > 1 || o.Mode != "default" && o.Mode != "accurate" && (o.Mode != "intellect" || o.Contract != 1) {
		return errors.New("invalid search options")
	}
	if o.Contract == 1 {
		if o.Language == "" || len(o.Language) > 30 || o.Second < 0 || o.Second > 999999 || o.Max < 0 || o.Max > 999999 || o.Locking < 0 || o.Locking > 999999 || len(o.Fields) > 4 {
			return errors.New("invalid published search policy")
		}
		seen := map[string]bool{}
		for _, key := range o.Fields {
			if !searchField(key) || seen[key] {
				return errors.New("invalid published search fields")
			}
			seen[key] = true
		}
	}
	tabuSize := 0
	for _, token := range o.Tabu {
		if !utf8.ValidString(token) {
			return errors.New("invalid search taboo text")
		}
		tabuSize += len(token) + 1
	}
	if len(o.Tabu) > 4096 || tabuSize > 8193 {
		return errors.New("invalid search taboo budget")
	}
	if len(c.Devices) != 2 {
		return errors.New("search devices incomplete")
	}
	size := 0
	identities := map[int64]SearchDocument{}
	for _, device := range []string{"pc", "mobile"} {
		v, ok := c.Devices[device]
		if !ok || len(v.Token) != 48 || !strings.HasPrefix(v.Token, "SAASSEARCH") || strings.Count(v.Shell, resultSlot) != 1 || strings.Count(v.Shell, pagesSlot) != 1 || (v.Layout == "" && v.Empty == "") || !slices.Contains(searchLayouts, v.Layout) || v.PageSize < 0 || v.PageSize > 100 || len(v.Documents) > 2000 {
			return errors.New("invalid search catalog")
		}
		size += len(v.Shell) + len(v.Empty)
		seen := map[int64]bool{}
		paths := map[string]bool{}
		for _, doc := range v.Documents {
			if doc.Title == "" || len(doc.Title) > 4096 || doc.HTML == "" || strings.Contains(doc.HTML, v.Token) || strings.Contains(doc.HTML, resultSlot) || strings.Contains(doc.HTML, pagesSlot) {
				return errors.New("invalid search document")
			}
			size += len(doc.Title) + len(doc.HTML)
			if o.Contract == 1 {
				if doc.ID < 1 || doc.ID > 2147483647 || !validCatalogURL(doc.Path) || seen[doc.ID] || paths[doc.Path] {
					return errors.New("invalid search document identity")
				}
				seen[doc.ID] = true
				paths[doc.Path] = true
				if len(doc.Fields) > 3 {
					return errors.New("invalid search document field count")
				}
				for key, value := range doc.Fields {
					selected := false
					for _, field := range o.Fields {
						if key == field {
							selected = true
						}
					}
					if o.Mode != "intellect" || !selected || !searchField(key) || key == "title" || len(value) > 256<<10 || !utf8.ValidString(value) {
						return errors.New("invalid sealed search field")
					}
					size += len(key) + len(value)
				}
				if device == "pc" {
					identities[doc.ID] = doc
				} else {
					original, ok := identities[doc.ID]
					if !ok || original.Title != doc.Title || len(original.Fields) != len(doc.Fields) {
						return errors.New("search device corpus mismatch")
					}
					for k, v := range original.Fields {
						if other, ok := doc.Fields[k]; !ok || other != v {
							return errors.New("search device field mismatch")
						}
					}
				}
			}
		}
		if o.Contract == 1 && device == "mobile" && len(v.Documents) != len(identities) {
			return errors.New("search device documents mismatch")
		}
	}
	if size > 4<<20 {
		return errors.New("search catalog budget exceeded")
	}
	return nil
}

func searchRoute(u *url.URL) bool {
	if u.Path == "/search" || u.Path == "/search.html" {
		return true
	}
	q := u.Query()
	return u.Path == "/index.php" && q.Get("m") == "home" && q.Get("c") == "Search" && q.Get("a") == "lists"
}

func foldTitle(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Mn, r) {
			return -1
		}
		return unicode.ToLower(r)
	}, norm.NFD.String(s))
}

// The legacy unnamed image button sends two click coordinates. They are not
// search filters and are accepted only for the form present in this release.
func originalSearchImageCoordinates(view SearchView, route string, q url.Values) bool {
	if view.Layout != "normal-list" || route != "/search" || len(view.Shell) > 1<<20 {
		return false
	}
	for _, name := range []string{"x", "y"} {
		value := q.Get(name)
		n, err := strconv.Atoi(value)
		if len(q[name]) != 1 || err != nil || n < 0 || n > 4096 || strconv.Itoa(n) != value {
			return false
		}
	}
	doc, err := html.Parse(strings.NewReader(view.Shell))
	if err != nil {
		return false
	}
	for _, form := range nodes(doc, func(n *html.Node) bool {
		return n.Data == "form" && searchAttribute(n, "action", route) && searchAttribute(n, "method", "get")
	}) {
		var keyword, image bool
		for _, input := range nodes(form, func(n *html.Node) bool { return n.Data == "input" }) {
			keyword = keyword || searchAttribute(input, "name", "keywords")
			if searchAttribute(input, "type", "image") {
				unnamed := true
				for _, attr := range input.Attr {
					unnamed = unnamed && (attr.Key != "name" || attr.Val == "")
				}
				image = image || unnamed
			}
		}
		if keyword && image {
			return true
		}
	}
	return false
}

func (c *SearchCatalog) serveHTTPAt(w http.ResponseWriter, r *http.Request, device, canonical string, record func(string, int) error) {
	q, e := url.ParseQuery(r.URL.RawQuery)
	if e != nil || len(r.URL.RawQuery) > 2048 {
		http.Error(w, "SEARCH_QUERY_INVALID", 400)
		return
	}
	v, ok := c.Devices[device]
	if !ok {
		http.Error(w, "SEARCH_UNAVAILABLE", 503)
		return
	}
	// Some migrated themes still submit these two historical Pboot inputs.
	// Webman's TagList doesn't consult either input. Recognize the reviewed
	// shape without allowing requests to broaden the sealed document corpus.
	scode, scodeErr := strconv.ParseInt(q.Get("scode"), 10, 32)
	legacyForm := v.Layout == "list" && r.URL.Path == "/index.php" && q.Get("field") == "title" && scodeErr == nil && scode > 0 && strconv.FormatInt(scode, 10) == q.Get("scode")
	imageCoordinates := (q.Has("x") || q.Has("y")) && originalSearchImageCoordinates(v, r.URL.Path, q)
	for k, v := range q {
		if len(v) != 1 {
			http.Error(w, "SEARCH_QUERY_INVALID", 400)
			return
		}
		switch k {
		case "keywords", "page":
		case "x", "y":
			if !imageCoordinates {
				http.Error(w, "SEARCH_FILTER_UNSUPPORTED", 400)
				return
			}
		case "submit":
			if v[0] != "Search" || c.Devices[device].Layout != "normal-list" || !searchRoute(r.URL) {
				http.Error(w, "SEARCH_FILTER_UNSUPPORTED", 400)
				return
			}
		case "field", "scode":
			if !legacyForm {
				http.Error(w, "SEARCH_FILTER_UNSUPPORTED", 400)
				return
			}
		case "lang":
			if c.Options.Language == "" || v[0] != c.Options.Language {
				http.Error(w, "SEARCH_QUERY_INVALID", 400)
				return
			}
		case "m":
			if v[0] != "home" {
				http.Error(w, "SEARCH_QUERY_INVALID", 400)
				return
			}
		case "c":
			if v[0] != "Search" {
				http.Error(w, "SEARCH_QUERY_INVALID", 400)
				return
			}
		case "a":
			if v[0] != "lists" {
				http.Error(w, "SEARCH_QUERY_INVALID", 400)
				return
			}
		case "method":
			if v[0] != "1" {
				http.Error(w, "SEARCH_QUERY_INVALID", 400)
				return
			}
		default:
			http.Error(w, "SEARCH_FILTER_UNSUPPORTED", 400)
			return
		}
	}
	keyword := strings.TrimSpace(q.Get("keywords"))
	if c.Options.Contract == 1 {
		keyword = q.Get("keywords")
	}
	if !utf8.ValidString(keyword) || utf8.RuneCountInString(keyword) > 100 || c.Options.Contract == 1 && strings.ContainsRune(keyword, 0) {
		http.Error(w, "SEARCH_QUERY_INVALID", 400)
		return
	}
	page := 1
	if q.Has("page") {
		page, e = strconv.Atoi(q.Get("page"))
		if e != nil || page < 1 || page > 2000 {
			http.Error(w, "SEARCH_QUERY_INVALID", 400)
			return
		}
	}
	var matches []SearchDocument
	if c.Options.Contract == 1 {
		if !q.Has("keywords") {
			http.NotFound(w, r)
			return
		}
		if keyword == "" || keyword == "0" {
			http.Error(w, "SEARCH_KEYWORD_REQUIRED", 400)
			return
		}
		if page == 1 {
			decoded := strings.ToLower(stdhtml.UnescapeString(keyword))
			for _, tabu := range c.Options.Tabu {
				if tabu != "" && strings.Contains(decoded, strings.ToLower(tabu)) {
					http.Error(w, "SEARCH_KEYWORD_FORBIDDEN", 400)
					return
				}
			}
		}
		matches = c.MatchPublished(device, keyword)
	} else {
		cleaned := keyword
		for _, tabu := range c.Options.Tabu {
			cleaned = strings.ReplaceAll(cleaned, tabu, "")
		}
		terms := strings.Fields(foldTitle(cleaned))
		patterns := make([]*regexp.Regexp, 0, len(terms))
		for _, word := range terms {
			patterns = append(patterns, likePattern(word))
		}
		for _, doc := range v.Documents {
			title := foldTitle(doc.Title)
			match := len(terms) == 0
			if c.Options.Mode == "accurate" && len(terms) > 0 {
				match = title == foldTitle(keyword)
			} else if len(terms) > 0 {
				match = c.Options.All
				for _, pattern := range patterns {
					found := pattern.MatchString(title)
					if c.Options.All && !found {
						match = false
						break
					}
					if !c.Options.All && found {
						match = true
						break
					}
				}
			}
			if match {
				matches = append(matches, doc)
			}
		}

	}

	if c.Options.Contract == 1 && r.Method == http.MethodGet && page == 1 && q.Get("method") == "1" && record != nil {
		if e := record(keyword, len(matches)); e != nil {
			searchFaultHTTP(w, e)
			return
		}
	}

	pageSize := v.PageSize
	if pageSize == 0 {
		pageSize = 10 // historical catalogs and single-page captures
	}
	last := (len(matches) + pageSize - 1) / pageSize
	if last < 1 {
		last = 1
	}
	if page > last {
		http.NotFound(w, r)
		return
	}
	var cards strings.Builder
	start := (page - 1) * pageSize
	for i := start; i < len(matches) && i < start+pageSize; i++ {
		cards.WriteString(matches[i].HTML)
	}
	if len(matches) == 0 {
		cards.WriteString(v.Empty)
	}
	var pager strings.Builder
	picturePager := v.Layout == "picture-definitions" || v.Layout == "picture-list"
	originalListPager := v.Layout == "dated-list" || v.Layout == "mobile-loop"
	noEndLinks := v.Layout == "search-thumbnails" || v.Layout == "compact-news"
	listPager := v.Layout == "table" || v.Layout == "normal-list" || v.Layout == "article-cards" || v.Layout == "news-definitions" || v.Layout == "news-rows" || picturePager || originalListPager || noEndLinks
	previous, next, first, final := "上一页", "下一页", "首页", "末页"
	if v.Layout != "" && c.Options.Language == "en" {
		previous, next, first, final = "Previous", "Next", "First", "Last"
	}
	link := func(n int, label string) {
		if listPager {
			pager.WriteString("<li>")
		}
		values := url.Values{"keywords": {keyword}, "page": {strconv.Itoa(n)}}
		attrs := ""
		if v.Layout == "picture-list" {
			attrs = ` class="tcdNumber"`
		}
		fmt.Fprintf(&pager, `<a href="%s?%s"%s>%s</a>`, stdhtml.EscapeString(canonical), stdhtml.EscapeString(values.Encode()), attrs, stdhtml.EscapeString(label))
		if listPager {
			pager.WriteString("</li>")
		}
	}
	disabled := func(label string) {
		tag, attrs := "a", ""
		if v.Layout == "picture-list" {
			tag, attrs = "span", ` class="disabled"`
		}
		fmt.Fprintf(&pager, "<li><%s%s>%s</%s></li>", tag, attrs, label, tag)
	}
	if (picturePager || originalListPager) && page == 1 && last > 1 {
		disabled(first)
		if v.Layout == "picture-definitions" || originalListPager {
			disabled(previous)
		}
	}
	if noEndLinks && page == 1 && last > 1 {
		disabled(previous)
	}
	if page > 1 {
		if v.Layout != "" && v.Layout != "normal-list" && v.Layout != "news-definitions" && !noEndLinks {
			link(1, first)
		}
		if v.Layout != "picture-list" {
			link(page-1, previous)
		}
	}
	begin := page - 2
	if begin < 1 {
		begin = 1
	}
	end := begin + 4
	if v.Layout == "news-definitions" {
		begin, end = max(1, page-1), page+1
	}
	if picturePager {
		side := 5
		if v.Layout == "picture-list" {
			side = 2
		}
		begin = max(1, min(page-side, last-side*2))
		end = begin + side*2
	}
	if v.Layout == "search-thumbnails" {
		begin = max(1, min(page-9, last-18))
		end = begin + 18
	}
	if end > last {
		end = last
	}
	if v.Layout == "tiles" {
		fmt.Fprintf(&pager, " <span>%d</span> ", len(matches))
	}
	for n := begin; n <= end && v.Layout != "tiles" && v.Layout != "mobile-loop" && (v.Layout == "" || last > 1); n++ {
		if n == page {
			if v.Layout == "news-definitions" {
				fmt.Fprintf(&pager, `<li><a class="current" aria-current="page">%d</a></li>`, n)
			} else if v.Layout == "picture-list" {
				fmt.Fprintf(&pager, `<li><span class="current" aria-current="page">%d</span></li>`, n)
			} else if listPager {
				fmt.Fprintf(&pager, `<li class="active"><a aria-current="page">%d</a></li>`, n)
			} else {
				fmt.Fprintf(&pager, `<span aria-current="page">%d</span>`, n)
			}
		} else {
			link(n, strconv.Itoa(n))
		}
	}
	if page < last {
		if v.Layout != "picture-list" {
			link(page+1, next)
		}
		if v.Layout != "" && v.Layout != "normal-list" && v.Layout != "news-definitions" && !noEndLinks {
			link(last, final)
		}
	}
	if noEndLinks && page == last && last > 1 {
		disabled(next)
	}
	if (picturePager || originalListPager) && page == last && last > 1 {
		if v.Layout == "picture-definitions" || originalListPager {
			disabled(next)
		}
		disabled(final)
	}
	body := strings.ReplaceAll(v.Shell, v.Token, stdhtml.EscapeString(keyword))
	body = strings.Replace(body, resultSlot, cards.String(), 1)
	body = strings.Replace(body, pagesSlot, pager.String(), 1)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(body))
	}
}

// MatchPublished searches only sealed fields. Ordinary search splits ASCII
// spaces as the original PHP explode(' ') does; tabs and ideographic spaces
// stay inside a word. The original content-only/no-hit branch has no SQL
// condition, so it returns all otherwise eligible published cards.
func (c *SearchCatalog) MatchPublished(device, keyword string) []SearchDocument {
	view := c.Devices[device]
	cleaned := strings.Trim(keyword, " \t\n\r\x00\x0B")
	for _, token := range c.Options.Tabu {
		if token != "" {
			cleaned = strings.ReplaceAll(cleaned, token, "")
		}
	}
	var out []SearchDocument
	var terms []string
	if strings.Contains(cleaned, " ") {
		for _, word := range strings.Split(cleaned, " ") {
			word = strings.Trim(word, " \t\n\r\x00\x0B")
			if word != "" && word != "0" {
				terms = append(terms, word)
			}
		}
	} else if cleaned != "" && cleaned != "0" {
		terms = []string{cleaned}
	}
	patterns := []*regexp.Regexp{}
	for _, word := range terms {
		patterns = append(patterns, likePattern(foldTitle(word)))
	}
	whole := likePattern(foldTitle(cleaned))
	bodyPattern := likePattern(foldTitle(keyword))
	hasScalar, hasContentMatch := false, false
	hasContent := false
	for _, field := range c.Options.Fields {
		if field == "content" {
			hasContent = true
		} else {
			hasScalar = true
		}
	}
	if c.Options.Mode == "intellect" && len(terms) > 0 && hasContent && !hasScalar {
		for _, doc := range view.Documents {
			if body, ok := doc.Fields["content"]; ok && bodyPattern.MatchString(foldTitle(body)) {
				hasContentMatch = true
				break
			}
		}
	}

	for _, doc := range view.Documents {
		match := len(terms) == 0
		switch c.Options.Mode {
		case "accurate":
			if len(terms) > 0 {
				match = foldTitle(doc.Title) == foldTitle(strings.Trim(keyword, " \t\n\r\x00\x0B"))
			}
		case "intellect":
			if len(terms) > 0 {
				match = !hasScalar && !hasContentMatch
				for _, field := range c.Options.Fields {
					value, ok := doc.Fields[field]
					if field == "title" {
						value, ok = doc.Title, true
					}
					pattern := whole
					if field == "content" {
						pattern = bodyPattern
					}
					if ok && pattern.MatchString(foldTitle(value)) {
						match = true
						break
					}
				}
			}
		default:
			if len(patterns) > 0 {
				title := foldTitle(doc.Title)
				match = c.Options.All
				for _, pattern := range patterns {
					found := pattern.MatchString(title)
					if c.Options.All && !found {
						match = false
						break
					}
					if !c.Options.All && found {
						match = true
						break
					}
				}
			}
		}
		if match {
			out = append(out, doc)
		}
	}
	return out
}

// Bound SQL-LIKE patterns use RE2; percent and underscore retain the original
// default title search semantics without SQL or backtracking expressions.
func likePattern(word string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("(?s)^")
	escape := false
	for _, r := range "%" + word + "%" {
		if escape {
			b.WriteString(regexp.QuoteMeta(string(r)))
			escape = false
			continue
		}
		switch r {
		case '\\':
			escape = true
		case '%':
			b.WriteString(".*")
		case '_':
			b.WriteByte('.')
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	if escape {
		b.WriteString(regexp.QuoteMeta("\\"))
	}
	b.WriteByte('$')
	return regexp.MustCompile(b.String())
}

func searchField(key string) bool {
	switch key {
	case "title", "seo_keywords", "seo_description", "content":
		return true
	}
	return false
}

func validCatalogURL(s string) bool {
	if s == "" || !strings.HasPrefix(s, "/") || strings.Contains(s, "//") || strings.ContainsAny(s, "\\%?#") || (path.Clean(s) != s && path.Clean(s)+"/" != s) || strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) {
		return false
	}
	return !strings.Contains(s, "/.")
}

func searchFaultHTTP(w http.ResponseWriter, err error) {
	var f searchFault
	if errors.As(err, &f) {
		if f.retryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(f.retryAfter))
		}
		http.Error(w, f.code, f.status)
		return
	}
	http.Error(w, "SEARCH_ACCOUNTING_UNAVAILABLE", 503)
}
