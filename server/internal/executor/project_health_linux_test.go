package executor

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHealthPreservesResponseAcrossTimeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(503)
		_, _ = w.Write([]byte("private diagnostic"))
	}))
	defer server.Close()
	ctx, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	err := projectHealth(ctx, server.Client(), server.URL, projectRecord{}, false)
	var failed *projectFailure
	if !errors.As(err, &failed) || failed.code != "SITE_HOMEPAGE_TIMEOUT" || !strings.Contains(err.Error(), "HTTP 503") || strings.Contains(err.Error(), "private diagnostic") {
		t.Fatalf("unexpected health diagnostic %v", err)
	}
}

func TestInstallIdentityMatchesEveryField(t *testing.T) {
	p := projectRecord{Root: "/www/wwwroot/tenant/site", Domain: "example.test", Request: strings.Repeat("e", 32), Digest: strings.Repeat("a", 64), Tenant: strings.Repeat("b", 32)}
	op := projectOperation{Tenant: p.Tenant, TenantCode: "tenant", Domain: p.Domain, Installation: p.Request, Digest: p.Digest}
	web := projectWeb{}
	if !web.installMatches(p, op) {
		t.Fatal("original binding rejected")
	}
	for _, field := range []*string{&op.Tenant, &op.TenantCode, &op.Domain, &op.Installation, &op.Digest} {
		saved := *field
		*field = "different"
		if web.installMatches(p, op) {
			t.Fatal("unrelated installation accepted")
		}
		*field = saved
	}
}
