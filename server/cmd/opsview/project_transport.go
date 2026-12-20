package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"opsview/internal/dao"
	"opsview/internal/logic"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"strings"
	"time"
)

func projectHandler(store *dao.Store) func(http.ResponseWriter, *http.Request, saasintegration.ProjectCall) {
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second * 3}).DialContext(ctx, "unix", "/run/opsview/executor.sock")
	}}
	return func(w http.ResponseWriter, r *http.Request, call saasintegration.ProjectCall) {
		raw, err := json.Marshal(call)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		req, err := http.NewRequestWithContext(r.Context(), "POST", "http://executor/saas-project", r.Body)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		switch call.Action {
		case "preflight", "install", "repair-install", "restore", "upgrade", "backup", "remove", "cancel-install", "restart", "start", "stop", "inspect", "certificate", "files", "directories":
			instance, err := projectNginxID(store)
			if err != nil {
				w.WriteHeader(http.StatusConflict)
				return
			}
			req.Header.Set("OpsView-Web-Instance", instance)
		}
		switch call.Action {
		case "preflight", "install", "repair-install", "restore", "certificate":
			var panel model.Config
			var accepted bool
			if store.Setting(logic.SaaSACMETermsSetting, &accepted) == nil && accepted && store.Setting("panel", &panel) == nil && saasintegration.ValidACMEContact(panel.String("certificateEmail")) {
				req.Header.Set("OpsView-ACME-Contact", panel.String("certificateEmail"))
			}
		}
		req.Header.Set("SaaS-Project", string(raw))
		req.Header.Set("Content-Type", r.Header.Get("Content-Type"))
		resp, err := transport.RoundTrip(req)
		if err != nil {
			w.WriteHeader(503)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			store.Audit("project."+call.Action+".failed", call.Site, call.Principal)
			w.WriteHeader(resp.StatusCode)
			return
		}
		switch call.Action {
		case "install", "repair-install", "restore":
			err = registerSiteProject(store, call.Code, []byte(resp.Header.Get("OpsView-Registration")))
		case "remove", "cancel-install":
			resources, e := store.Resources("site")
			err = e
			if err == nil {
				for _, item := range resources {
					if item.Config.String("saasReplica") == call.Site && item.Config.String("projectRequest") == resp.Header.Get("OpsView-Installation") && item.Config.String("projectOwner") == call.Principal && item.Config.String("projectNode") == call.Node {
						err = store.Delete(item.ID)
						break
					}
				}
			}
		}
		if err != nil {
			w.WriteHeader(409)
			return
		}
		if !strings.HasPrefix(call.Action, "metrics-") && call.Action != "status" && call.Action != "preflight" {
			store.Audit("saas.project."+call.Action, call.Site, call.Principal+"@"+r.RemoteAddr)
		}
		if call.Action == "download" {
			w.Header().Set("OpsView-SHA256", resp.Header.Get("OpsView-SHA256"))
		}
		if call.Action == "backup" {
			w.Header().Set("SaaS-Archive-SHA256", resp.Header.Get("SaaS-Archive-SHA256"))
		}
		w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
		_, _ = io.Copy(w, resp.Body)
	}
}
