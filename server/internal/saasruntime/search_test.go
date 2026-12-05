package saasruntime

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func searchFixture(lang string, titles ...string) *SearchCatalog {
	c := &SearchCatalog{Options: SearchOptions{Contract: 1, Language: lang, Mode: "default", All: true, Second: 60, Max: 2, Locking: 120}, Devices: map[string]SearchView{}}
	token := "SAASSEARCH" + strings.Repeat("1", 38)
	for _, device := range []string{"pc", "mobile"} {
		view := SearchView{Token: token, Shell: "<h1>" + device + " " + lang + "</h1><input value=\"" + token + "\">" + resultSlot + pagesSlot, Empty: "<p>No results</p>", PageSize: 1, Layout: "normal-list", HasLanding: true}
		for j, title := range titles {
			view.Documents = append(view.Documents, SearchDocument{ID: int64(j + 1), Path: "/" + lang + "/" + string(rune('a'+j)) + ".html", Title: title, HTML: "<article>" + title + "</article>"})
		}
		c.Devices[device] = view
	}
	return c
}

func TestSearchReadsOnlyLocalReleaseAndPreservesLanguagePagination(t *testing.T) {
	store, _ := messageStoreFixture(t)
	clock := time.Date(2026, 12, 2, 5, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return clock }
	cn := searchFixture("cn", "深圳物流")
	en := searchFixture("en", "Freight by air", "Freight by land")
	search, err := NewSearch(store, SearchDefinition{Default: cn, Languages: map[string]*SearchCatalog{"en": en}, Homes: map[string]string{"cn": "/", "en": "/en/"}})
	if err != nil {
		t.Fatal(err)
	}
	// The publisher no longer owns the live snapshot after installation.
	en.Devices["pc"].Documents[0].HTML = "unsealed edit"
	runtime, err := NewRuntime(AccessPolicy{Site: fixtureSite, Authorities: []string{"search.test"}, Expires: clock.Add(time.Hour), Enabled: true, ContentEnabled: true}, nil, nil, search, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/en/search/index.html" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte("static English search form"))
	}))
	if err != nil {
		t.Fatal(err)
	}
	runtime.now = func() time.Time { return clock }
	request := func(method, path, ua string, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://search.test"+path, nil)
		r.Header.Set("User-Agent", ua)
		out := httptest.NewRecorder()
		runtime.Serve(out, r, "192.0.2.20")
		if out.Code != status {
			t.Fatalf("%s: expected %d, got %d %s", path, status, out.Code, out.Body.String())
		}
		return out
	}
	html := request("GET", "/index.php?m=home&c=Search&a=lists&lang=en&keywords=freight", "desktop", 200).Body.String()
	if !strings.Contains(html, "<h1>pc en</h1>") || !strings.Contains(html, "Freight by air") ||
		strings.Contains(html, "Freight by land") || !strings.Contains(html, "/en/search.html?keywords=freight&amp;page=2") || strings.Contains(html, "unsealed edit") {
		t.Fatalf("unexpected first search page: %s", html)
	}
	html = request("GET", "/en/search.html?keywords=freight&page=2", "Android", 200).Body.String()
	if !strings.Contains(html, "<h1>mobile en</h1>") || !strings.Contains(html, "Freight by land") || strings.Contains(html, "Freight by air") {
		t.Fatalf("unexpected second search page: %s", html)
	}
	request("GET", "/en/search.html?keywords=freight&lang=cn", "", 404)
	request("GET", "/en/search.html?keywords=freight&page=3", "", 404)
	request("GET", "/en/search.html?keywords=freight&keywords=duplicate", "", 400)
	if got := request("GET", "/index.php?m=home&c=Search&a=index&lang=en", "", 200).Body.String(); got != "static English search form" {
		t.Fatalf("legacy search form used wrong static path: %s", got)
	}
	if got := request("GET", "/search.html?keywords=%22%3E%3Cscript%3E", "", 200).Body.String(); strings.Contains(got, "<script>") || !strings.Contains(got, "&lt;script&gt;") {
		t.Fatalf("search text escaped incorrectly: %s", got)
	}
	raw := "/search.html?keywords=%E6%B7%B1%E5%9C%B3&method=1"
	if out := request("HEAD", raw, "", 200); out.Body.Len() != 0 {
		t.Fatal("HEAD returned HTML")
	}
	for range 2 {
		request("GET", raw, "", 200)
	}
	if after := request("GET", raw, "", 429).Header().Get("Retry-After"); after != "120" {
		t.Fatalf("wrong local rate lock: %q", after)
	}
	clock = clock.Add(2 * time.Minute)
	request("GET", raw, "", 200)
}
