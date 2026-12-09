package controller

import (
	"errors"
	"net/http"
	"opsview/internal/catalog"
	"opsview/internal/model"
)

func (c *Controller) installInstance(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Config     model.Config `json:"config"`
		ResourceID string       `json:"resourceId"`
		Revision   int          `json:"revision"`
	}
	if !decode(w, r, &body) {
		return
	}
	resource := model.Resource{Kind: "instance", Config: model.Config{}}
	for _, key := range []string{"catalogId", "mode", "port", "installMethod", "password"} {
		if value, ok := body.Config[key]; ok {
			resource.Config[key] = value
		}
	}
	if err := c.validate(&resource); err != nil {
		fail(w, 422, err.Error())
		return
	}
	entry, _ := catalog.Find(resource.Config.String("catalogId"))
	if reason := catalog.InstallationReason(entry, "native", resource.Config.String("installMethod"), catalogSystem()); reason != "" && !c.App.Development {
		fail(w, 422, reason)
		return
	}
	task, err := c.App.Store.QueueInstanceInstall(&resource, body.ResourceID, body.Revision)
	if err != nil {
		var occupied *model.WebServerOccupied
		if errors.As(err, &occupied) {
			send(w, 409, model.Config{"error": occupied.Error(), "resourceId": occupied.ResourceID, "code": "web_server_occupied"})
			return
		}
		fail(w, 409, err.Error())
		return
	}
	c.App.Store.Audit("action.install", resource.ID, clientIP(r))
	resource.Config = publicResourceConfig(resource)
	send(w, 202, map[string]any{"resource": resource, "task": task})
}
