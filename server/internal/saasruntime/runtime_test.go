package saasruntime

import (
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRuntimeAccessAndCounterVersions(t *testing.T) {
	store, dir := messageStoreFixture(t)
	now := time.Date(2026, 12, 2, 5, 0, 0, 0, time.UTC)
	cfg := AccessPolicy{Site: fixtureSite, Name: "本地站点", Authorities: []string{"public.test"}, Expires: now.Add(time.Hour), Enabled: true, ContentEnabled: true}
	create := func(p AccessPolicy, db *MessageStore, baseline map[int64]uint32) *Runtime {
		t.Helper()
		counters, err := NewCounters(db, baseline)
		if err != nil {
			t.Fatal(err)
		}
		runtime, err := NewRuntime(p, nil, counters, nil, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("site content")) }))
		if err != nil {
			t.Fatal(err)
		}
		runtime.now = func() time.Time { return now }
		return runtime
	}
	site := create(cfg, store, map[int64]uint32{17: 10, 19: math.MaxInt32})
	send := func(site *Runtime, method, authority, path string, status int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "https://"+authority+path, nil)
		out := httptest.NewRecorder()
		site.ServeHTTP(out, req)
		if out.Code != status || out.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("expected %d for %s %s, got %d %s", status, method, path, out.Code, out.Body.String())
		}
		return out
	}
	counter := "/index.php?m=api&c=Ajax&a=arcclick"
	send(site, "GET", "other.test", "/", 421)
	if out := send(site, "GET", "public.test", "/", 200); out.Body.String() != "site content" {
		t.Fatal("static handler not reached on active site")
	}
	site.livePage = func(http.ResponseWriter, *http.Request, string) bool {
		t.Fatal("private path reached the live renderer")
		return false
	}
	for _, path := range []string{"/.engine/", "/.engine/site.json", "/.opsview-site.json", "/cms", "/cms/", "/runtime", "/runtime/templates/page.php"} {
		send(site, "GET", "public.test", path, 404)
	}
	site.livePage = nil
	send(site, "GET", "public.test", "/index.php?m=api&c=Ajax&a=unsupported", 404)
	send(site, "GET", "public.test", counter+"&aid=24", 400)
	send(site, "GET", "public.test", counter+"&aid=17&aid=19", 400)
	send(site, "GET", "public.test", counter+"&aid=17&aids=17", 400)
	send(site, "POST", "public.test", counter+"&type=view&aid=17", 405)
	send(site, "HEAD", "public.test", counter+"&type=view&aid=17", 200)
	if out := send(site, "GET", "public.test", counter+"&type=lists&aid=17&_ajax=1", 200); out.Body.String() != "10" {
		t.Fatalf("query or HEAD changed count: %s", out.Body.String())
	}
	if out := send(site, "GET", "public.test", counter+"&type=view&aid=17", 200); out.Body.String() != "document.write('11');\r\n" {
		t.Fatalf("legacy JS response: %s", out.Body.String())
	}
	out := send(site, "GET", "public.test", counter+"&type=view&aids=17,17,19&_ajax=1", 200)
	var results map[string]struct{ Click int }
	if err := json.Unmarshal(out.Body.Bytes(), &results); err != nil || results["17"].Click != 12 || results["19"].Click != math.MaxInt32 {
		t.Fatalf("batch count mismatch: %s (%v)", out.Body.String(), err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenMessages(t.Context(), dir, fixtureSite)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	current := create(cfg, reopened, map[int64]uint32{21: 0})
	send(current, "GET", "public.test", counter+"&aid=17", 400)
	rollback := create(cfg, reopened, map[int64]uint32{17: 4})
	if got := send(rollback, "GET", "public.test", counter+"&type=lists&aid=17&_ajax=1", 200).Body.String(); got != "12" {
		t.Fatalf("rollback reset count: %s", got)
	}
	now = cfg.Expires
	if location := send(rollback, "GET", "public.test", "/", 301).Header().Get("Location"); location != "/__site/expired" {
		t.Fatalf("wrong expiry redirect: %q", location)
	}
	send(rollback, "GET", "public.test", "/__site/expired", 200)
	send(rollback, "GET", "public.test", counter+"&type=view&aid=17", 403)
	send(rollback, "POST", "public.test", "/__site/forms/0/17/submit", 403)
	now = now.Add(-time.Minute)
	disabled := cfg
	disabled.Enabled = false
	send(create(disabled, reopened, nil), "GET", "public.test", "/", 403)
	closed := cfg
	closed.Closed, closed.ClosedText = true, "<script>closed</script>"
	maintenance := create(closed, reopened, map[int64]uint32{17: 4})
	if got := send(maintenance, "GET", "public.test", "/", 200).Body.String(); strings.Contains(got, "<script>") || !strings.Contains(got, "&lt;script&gt;") {
		t.Fatalf("unexpected closure content: %s", got)
	}
	send(maintenance, "GET", "public.test", counter+"&type=view&aid=17", 423)
	if got := send(rollback, "GET", "public.test", counter+"&type=lists&aid=17&_ajax=1", 200).Body.String(); got != "12" {
		t.Fatalf("closed or expired requests mutated count: %s", got)
	}
}
