package controller

import (
	"net/http"
	"opsview/internal/saasintegration"
	"testing"
)

type recordingSaaSSettings struct {
	SaaSSettings
	actions []string
}

func (s *recordingSaaSSettings) BoundAction(action, id, _, _ string, _ saasintegration.BoundConnectionInput, _ saasintegration.EnvironmentAuthorization) (string, error) {
	s.actions = append(s.actions, action+":"+id)
	return "", nil
}

func TestSaaSConnectionDeleteRequiresConfirmationAndSession(t *testing.T) {
	c, h := testController(t)
	settings := &recordingSaaSSettings{}
	c.SaaSSettings = settings
	cookie, csrf := setupAndLogin(t, h)
	const route = "/api/v1/settings/saas/connections"
	body := map[string]string{"action": "delete", "id": "connection"}
	for _, phrase := range []string{"", "确认", "确认删除 "} {
		body["confirmation"] = phrase
		if w := request(h, "POST", route, body, cookie, csrf, ""); w.Code != http.StatusBadRequest {
			t.Fatalf("incorrect confirmation accepted: %d %s", w.Code, w.Body.String())
		}
	}
	body["confirmation"] = "确认删除"
	if w := request(h, "POST", route, body, nil, "", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("missing session accepted: %d %s", w.Code, w.Body.String())
	}
	if w := request(h, "POST", route, body, cookie, "", ""); w.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF accepted: %d %s", w.Code, w.Body.String())
	}
	for _, action := range []string{"generate", "regenerate", "confirm", "revoke"} {
		body["action"] = action
		if w := request(h, "POST", route, body, cookie, csrf, ""); w.Code != http.StatusForbidden {
			t.Fatalf("%s accepted without identity verification: %d %s", action, w.Code, w.Body.String())
		}
	}
	body["action"] = "delete"
	if w := request(h, "POST", route, body, cookie, csrf, ""); w.Code != http.StatusOK {
		t.Fatalf("confirmation without password rejected: %d %s", w.Code, w.Body.String())
	}
	if len(settings.actions) != 1 || settings.actions[0] != "delete:connection" {
		t.Fatalf("unexpected actions: %v", settings.actions)
	}
	var count int
	if err := c.App.Store.DB.QueryRow("SELECT count(*) FROM audit WHERE action=? AND resource_id=?", "saas.connection.delete", "connection").Scan(&count); err != nil || count != 1 {
		t.Fatalf("expected one deletion audit, got %d: %v", count, err)
	}
}
