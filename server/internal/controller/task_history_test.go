package controller

import (
	"encoding/json"
	"opsview/internal/model"
	"testing"
)

func TestTaskHistoryDeletionLeavesAuditAndReceipts(t *testing.T) {
	c, h := testController(t)
	cookie, csrf := setupAndLogin(t, h)
	for _, state := range []string{"succeeded", "failed", "interrupted", "cancelled", "queued", "running"} {
		t.Run(state, func(t *testing.T) {
			task, err := c.App.Store.Enqueue(model.Operation{Name: "history-test", Resource: model.Resource{ID: "resource-" + state}})
			if err != nil {
				t.Fatal(err)
			}
			if err := c.App.Store.Finish(task.ID, state, "test receipt"); err != nil {
				t.Fatal(err)
			}
			c.App.Store.Event(task.ID, "original event")
			status := 200
			if state == "queued" || state == "running" {
				status = 409
			}
			path := "/api/v1/tasks/" + task.ID
			for range 2 {
				if w := request(h, "DELETE", path, nil, cookie, csrf, ""); w.Code != status {
					t.Fatalf("delete task: got %d, want %d", w.Code, status)
				}
			}
			w := request(h, "GET", "/api/v1/tasks", nil, cookie, "", "")
			var rows []model.Task
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &rows) != nil {
				t.Fatal("unable to read visible tasks")
			}
			var visible bool
			for _, row := range rows {
				visible = visible || row.ID == task.ID
			}
			if visible != (status == 409) {
				t.Fatal("incorrect task visibility")
			}
			if w := request(h, "GET", path, nil, cookie, "", ""); w.Code != 200 {
				t.Fatal("task receipt unavailable")
			}
			w = request(h, "GET", path+"/events", nil, cookie, "", "")
			var events []model.Event
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &events) != nil || len(events) != 1 {
				t.Fatal("original task event unavailable")
			}
			var audits int
			if err := c.App.Store.DB.QueryRow(`SELECT COUNT(*) FROM audit WHERE action=? AND resource_id=?`, "task.history.delete", task.ID).Scan(&audits); err != nil {
				t.Fatal(err)
			}
			if (status == 200 && audits != 1) || (status == 409 && audits != 0) {
				t.Fatalf("incorrect audit count %d", audits)
			}
		})
	}
}
