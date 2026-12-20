package executor

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/security"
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

func TestProjectStageTimingsSurviveReloadAndResetOnRetry(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "state"), 0700); err != nil {
		t.Fatal(err)
	}
	vault, err := security.OpenVault(filepath.Join(root, "key"))
	if err != nil {
		t.Fatal(err)
	}
	engine := &Engine{Root: root, Vault: vault}
	p := projectRecord{Request: strings.Repeat("b", 32), Site: "site", Root: "/www/wwwroot/tenant/code", Principal: "client", Node: "node"}
	started := time.Now().Add(-time.Second)
	if err = engine.writeProjectStage(p, "reserved", started.UnixMilli(), model.Resource{}); err != nil {
		t.Fatal(err)
	}
	for _, stage := range []string{"directory", "program", "files", "service", "runtime_ready"} {
		if err = engine.projectStage(p, stage); err != nil {
			t.Fatal(err)
		}
	}
	call := saasintegration.ProjectCall{Node: p.Node, Site: p.Site, Principal: p.Principal, Code: "code", Request: p.Request}
	engine.recordInstallFailure(call, &projectFailure{"SITE_TEMPLATE_COMPILE_FAILED", errors.New("private")}, started)
	journal := func() model.Config {
		t.Helper()
		item, err := engine.load("project-task-" + p.Request)
		if err != nil {
			t.Fatal(err)
		}
		return item.Config
	}
	cfg := journal()
	elapsed := cfg["stage_ms"].(map[string]any)
	if len(elapsed) != 7 || elapsed["reserved"].(float64) < 1000 || elapsed["homepage_ready"] == nil || cfg.String("last_success") != "runtime_ready" || cfg.String("failed_stage") != "homepage_ready" {
		t.Fatal(cfg)
	}
	if err = engine.writeProjectStage(p, "reserved", time.Now().UnixMilli(), model.Resource{}); err != nil {
		t.Fatal(err)
	}
	cfg = journal()
	if len(cfg["stage_ms"].(map[string]any)) != 1 || cfg.String("failed_stage") != "" || cfg.String("error_code") != "" {
		t.Fatal(cfg)
	}
}
