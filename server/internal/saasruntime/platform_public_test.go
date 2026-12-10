package saasruntime

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPlatformPublicUnavailableKeepsStaticAndDoesNotWriteLocally(t *testing.T) {
	store, _ := messageStoreFixture(t)
	forms, err := NewForms(store, fixtureRevision, "https", []string{"public.test"}, map[string]FormDefinition{fixtureForm.Key(): fixtureForm})
	if err != nil {
		t.Fatal(err)
	}
	policy := AccessPolicy{Site: fixtureSite, Name: "测试站", Authorities: []string{"public.test"}, Expires: time.Now().Add(time.Hour), Enabled: true, ContentEnabled: true, FormsEnabled: true}
	runtime, err := NewRuntime(policy, forms, nil, nil, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("static")) }))
	if err != nil {
		t.Fatal(err)
	}
	cert, clientRoots := testRelayClient(t)
	route := "/__site/forms/0/17/submit"
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == messageSyncPath+fixtureSite+"/ready" && r.Method == http.MethodGet && len(r.TLS.VerifiedChains) == 1 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		body, err := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || r.URL.Path != messageSyncPath+fixtureSite+"/public/"+fixtureRevision+route ||
			r.Header.Get("X-OpsView-Site-Host") != "public.test" || r.Header.Get("X-OpsView-Visitor-IP") != "203.0.113.15" ||
			r.Header.Get("Authorization") != "" || len(r.Cookies()) != 1 || err != nil || string(body) != `{"token":"original"}` {
			t.Error("unexpected platform request")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"result":"committed"}`))
	}))
	upstream.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientRoots, MinVersion: tls.VersionTLS13}
	upstream.StartTLS()
	defer upstream.Close()
	roots := x509.NewCertPool()
	roots.AddCert(upstream.Certificate())
	pin := sha256.Sum256(upstream.Certificate().RawSubjectPublicKeyInfo)
	cfg := MessageRelayConfig{Node: strings.Repeat("a", 32), Site: fixtureSite, Origin: upstream.URL, Roots: roots, ClientCertificate: cert, ServerPins: []string{hex.EncodeToString(pin[:])}}
	if err := CheckPlatformPublic(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	runtime.platform, err = newPlatformPublic(cfg, fixtureSite, fixtureRevision)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.platform.client.CloseIdleConnections()
	send := func(method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "https://public.test"+path, strings.NewReader(`{"token":"original"}`))
		req.Header.Set("Origin", "https://public.test")
		req.Header.Set("Authorization", "not-for-upstream")
		req.AddCookie(&http.Cookie{Name: "unrelated", Value: "secret"})
		req.AddCookie(&http.Cookie{Name: "saas_form_visitor", Value: "visitor"})
		out := httptest.NewRecorder()
		runtime.Serve(out, req, "203.0.113.15")
		return out
	}
	if out := send(http.MethodPost, route); out.Code != http.StatusOK || out.Body.String() != `{"result":"committed"}` {
		t.Fatalf("platform response: %d %s", out.Code, out.Body.String())
	}
	upstream.Close()
	if out := send(http.MethodPost, route); out.Code != http.StatusServiceUnavailable || !strings.Contains(out.Body.String(), "SITE_RELAY_UNAVAILABLE") {
		t.Fatalf("outage response: %d %s", out.Code, out.Body.String())
	}
	if out := send(http.MethodGet, "/"); out.Code != http.StatusOK || out.Body.String() != "static" {
		t.Fatalf("static response during outage: %d %s", out.Code, out.Body.String())
	}
	if pending, err := store.Pending(t.Context(), 1); err != nil || len(pending) != 0 {
		t.Fatalf("platform forms wrote to node outbox: %d %v", len(pending), err)
	}
}
