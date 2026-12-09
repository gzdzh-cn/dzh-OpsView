package controller

import (
	"encoding/json"
	"strings"
	"testing"

	"opsview/internal/model"
)

func TestInstanceInstallValidationAndAtomicRetry(t *testing.T) {
	c, h := testController(t)
	cookie, csrf := setupAndLogin(t, h)
	path := "/api/v1/instances/install"
	config := model.Config{"catalogId": "mysql-8.4.13", "port": 3306, "installMethod": "binary"}
	body := model.Config{"config": config}
	for _, password := range []string{"短短短", strings.Repeat("长", 43), "invalid-password\x00x", "invalid-password\nx", "invalid-password\rx"} {
		config["password"] = password
		if w := request(h, "POST", path, body, cookie, csrf, ""); w.Code != 422 {
			t.Fatalf("invalid password was accepted (status %d)", w.Code)
		}
	}
	if rows, err := c.App.Store.Resources("instance"); err != nil || len(rows) != 0 {
		t.Fatal("invalid password created an instance", err)
	}
	if tasks, err := c.App.Store.Tasks(); err != nil || len(tasks) != 0 {
		t.Fatal("invalid password queued a task", err)
	}
	config["password"] = strings.Repeat("长", 4)
	type result struct {
		Resource model.Resource
		Task     model.Task
	}
	submit := func(want int) result {
		t.Helper()
		w := request(h, "POST", path, body, cookie, csrf, "")
		if w.Code != want {
			t.Fatalf("install returned %d, want %d: %s", w.Code, want, w.Body.String())
		}
		var out result
		if want == 202 {
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(w.Body.String(), config.String("password")) {
				t.Fatal("password exposed in install response")
			}
		}
		return out
	}
	first := submit(202)
	submit(409)
	body["resourceId"] = first.Resource.ID
	body["revision"] = first.Resource.Revision
	config["port"] = 3308
	submit(409)
	current, err := c.App.Store.Resource(first.Resource.ID)
	if err != nil || current.Revision != first.Resource.Revision || current.Config.Int("port") != 3306 {
		t.Fatal("duplicate retry changed the instance", err)
	}
	if w := request(h, "GET", "/api/v1/databases/"+current.ID+"/inventory", nil, cookie, csrf, ""); w.Code != 409 {
		t.Fatalf("database inventory accepted uninstalled instance (status %d)", w.Code)
	}
	if err = c.App.Store.Finish(first.Task.ID, "failed", "isolated failure"); err != nil {
		t.Fatal(err)
	}
	retried := submit(202)
	if retried.Task.ID == first.Task.ID || retried.Resource.ID != first.Resource.ID || retried.Resource.Revision != first.Resource.Revision+1 {
		t.Fatal("retry did not preserve instance identity or issue a new task")
	}
	submit(409)
}
