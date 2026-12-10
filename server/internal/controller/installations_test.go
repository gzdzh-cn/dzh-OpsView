package controller

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"

	"opsview/internal/catalog"
	"opsview/internal/dao"
	"opsview/internal/model"
)

func TestActiveInstallationsAndAtomicPluginQueue(t *testing.T) {
	c, h := testController(t)
	cookie, csrf := setupAndLogin(t, h)
	plugin := catalog.Plugins()[0]
	installPath := "/api/v1/plugins/install"
	body := model.Config{"pluginId": plugin.ID, "builtin": true, "values": model.Config{"password": "test-secret"}}
	w := request(h, "POST", installPath, body, cookie, csrf, "")
	var original struct {
		Resource model.Resource
		Task     model.Task
	}
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &original) != nil || original.Task.ID == "" {
		t.Fatal(w.Code, w.Body.String())
	}
	body["revision"] = original.Resource.Revision
	body["values"] = model.Config{"password": "different-secret"}
	if w = request(h, "POST", installPath, body, cookie, csrf, ""); w.Code != 409 {
		t.Fatal("second installation should conflict", w.Code, w.Body.String())
	}
	record, err := c.App.Store.Resource(original.Resource.ID)
	if err != nil || record.Revision != original.Resource.Revision || !strings.Contains(
		fmt.Sprint(record.Config["values"]), "test-secret",
	) {
		t.Fatal("failed enqueue must roll back the plugin configuration", err)
	}

	if _, err = c.App.Store.DB.Exec(`UPDATE tasks SET created_at='2000-01-01T00:00:00Z' WHERE id=?`, original.Task.ID); err != nil {
		t.Fatal(err)
	}
	// Newer task history must never displace an active installation.
	for i := 0; i < 205; i++ {
		task, err := c.App.Store.Enqueue(model.Operation{
			Name: "system.test", Resource: model.Resource{ID: fmt.Sprintf("other-%d", i)},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err = c.App.Store.Finish(task.ID, "succeeded", ""); err != nil {
			t.Fatal(err)
		}
	}
	history, err := c.App.Store.VisibleTasks()
	if err != nil {
		t.Fatal(err)
	}
	for _, task := range history {
		if task.ID == original.Task.ID {
			t.Fatal("test did not move the installation beyond the history limit")
		}
	}
	var wg sync.WaitGroup
	codes := make(chan int, 2)
	for _, action := range []string{"install-docker", "install-docker"} {
		wg.Add(1)
		go func(action string) {
			defer wg.Done()
			codes <- request(h, "POST", "/api/v1/system/actions/"+action, model.Config{}, cookie, csrf, "").Code
		}(action)
	}
	wg.Wait()
	a, b := <-codes, <-codes
	if !((a == 202 && b == 409) || (a == 409 && b == 202)) {
		t.Fatalf("Docker submissions returned %d and %d", a, b)
	}

	w = request(h, "GET", "/api/v1/installations/active", nil, cookie, "", "")
	var live []dao.ActiveInstallation
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &live) != nil || len(live) != 2 ||
		live[0].ID != original.Task.ID || live[0].PluginID != plugin.ID ||
		live[1].ResourceID != "system-docker" || strings.Contains(w.Body.String(), "test-secret") {
		t.Fatal(w.Code, w.Body.String())
	}
	if err = c.App.Store.Finish(original.Task.ID, "failed", "isolated failure"); err != nil {
		t.Fatal(err)
	}
	if w = request(h, "POST", installPath, body, cookie, csrf, ""); w.Code != 202 {
		t.Fatal("retry failed", w.Code, w.Body.String())
	}
}

func TestSaaSCertificateAuthorizationUsesExistingSetting(t *testing.T) {
	_, h := testController(t)
	cookie, csrf := setupAndLogin(t, h)
	old := "/api/v1/ssl/saas-terms"
	current := "/api/v1/settings/saas/certificate-authorization"
	for _, step := range []struct {
		method, path string
		body         model.Config
		want         bool
	}{
		{"PUT", old, model.Config{"accepted": true}, true},
		{"GET", current, nil, true},
		{"PUT", current, model.Config{"accepted": false}, false},
		{"GET", old, nil, false},
	} {
		w := request(h, step.method, step.path, step.body, cookie, csrf, "")
		var out struct{ Accepted bool }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Accepted != step.want {
			t.Fatal(w.Code, w.Body.String())
		}
	}
}
