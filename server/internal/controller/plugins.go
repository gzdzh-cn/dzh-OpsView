package controller

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"opsview/internal/catalog"
	"opsview/internal/logic"
	"opsview/internal/model"
	"opsview/internal/security"
)

func (c *Controller) plugins(w http.ResponseWriter, r *http.Request) {
	items := []any{}
	for _, p := range catalog.Plugins() {
		items = append(items, p)
	}
	var imported []map[string]any
	if c.App.Store.Setting("market-imports", &imported) == nil {
		for _, p := range imported {
			items = append(items, p)
		}
	}
	send(w, 200, items)
}
func (c *Controller) refreshRepository(w http.ResponseWriter, r *http.Request) {
	repository, e := c.App.Store.Resource(r.PathValue("id"))
	if e != nil || repository.Kind != "repository" {
		fail(w, 404, "仓库不存在")
		return
	}
	data, e := c.App.Executor.Execute(r.Context(), model.Operation{Name: "plugin.repository", Resource: repository}, func(string) {})
	if e != nil {
		fail(w, 400, e.Error())
		return
	}
	b, _ := json.Marshal(data["plugins"])
	var fetched []map[string]any
	if json.Unmarshal(b, &fetched) != nil {
		fail(w, 502, "仓库结果格式无效")
		return
	}
	var old []map[string]any
	_ = c.App.Store.Setting("market-imports", &old)
	items := []map[string]any{}
	for _, p := range old {
		if p["repositoryId"] != repository.ID {
			items = append(items, p)
		}
	}
	for _, p := range fetched {
		p["repositoryId"] = repository.ID
		items = append(items, p)
	}
	if e = c.App.Store.Set("market-imports", items); e != nil {
		fail(w, 500, "仓库同步保存失败")
		return
	}
	c.App.Store.Audit("repository.refresh", repository.ID, clientIP(r))
	send(w, 200, map[string]any{"count": len(fetched)})
}
func (c *Controller) importPlugin(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Name     string           `json:"name"`
		Envelope catalog.Envelope `json:"envelope"`
	}
	if !decode(w, r, &b) {
		return
	}
	id := signedPluginID(b.Envelope)
	if id == "" {
		fail(w, 400, "插件清单缺少有效 ID")
		return
	}
	res := model.Resource{ID: security.ID(), Kind: "plugin", Name: id, Config: model.Config{"envelope": b.Envelope, "builtin": false}}
	if e := c.App.Store.Create(&res); e != nil {
		fail(w, 409, "插件记录创建失败")
		return
	}
	c.App.Store.Audit("plugin.import", res.ID, clientIP(r))
	res.Config = security.Redact(res.Config)
	send(w, 201, res)
}
func signedPluginID(envelope catalog.Envelope) string {
	payload, err := base64.StdEncoding.DecodeString(envelope.Payload)
	var manifest catalog.Plugin
	if err != nil || json.Unmarshal(payload, &manifest) != nil || !logic.Name.MatchString(manifest.ID) ||
		len(manifest.ID) >= 64 {
		return ""
	}
	return manifest.ID
}

func (c *Controller) activeInstallations(w http.ResponseWriter, r *http.Request) {
	items, err := c.App.Store.ActiveInstallations(r.Context())
	if err != nil {
		fail(w, 500, "无法读取安装任务")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	send(w, 200, items)
}

func (c *Controller) installPlugin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PluginID string           `json:"pluginId"`
		Builtin  bool             `json:"builtin"`
		Envelope catalog.Envelope `json:"envelope"`
		Values   map[string]any   `json:"values"`
		Revision int              `json:"revision"`
	}
	if !decode(w, r, &body) {
		return
	}
	id := body.PluginID
	if body.Builtin {
		found := false
		for _, plugin := range catalog.Plugins() {
			if plugin.ID == id {
				found = true
				break
			}
		}
		if !found {
			fail(w, 422, "内置插件不存在")
			return
		}
	} else {
		id = signedPluginID(body.Envelope)
		if id == "" || (body.PluginID != "" && body.PluginID != id) {
			fail(w, 422, "插件清单缺少有效 ID 或与所选插件不匹配")
			return
		}
	}
	res := model.Resource{Kind: "plugin", Name: id, Config: model.Config{
		"pluginId": id, "builtin": body.Builtin, "values": body.Values,
	}}
	if !body.Builtin {
		res.Config["envelope"] = body.Envelope
	}
	if err := c.validate(&res); err != nil {
		fail(w, 422, err.Error())
		return
	}
	task, err := c.App.Store.QueuePluginInstall(&res, body.Revision)
	if err != nil {
		fail(w, 409, err.Error())
		return
	}
	c.App.Store.Audit("action.install", res.ID, clientIP(r))
	res.Config = publicResourceConfig(res)
	send(w, 202, model.Config{"resource": res, "task": task})
}

func (c *Controller) importCatalog(w http.ResponseWriter, r *http.Request) {
	var env catalog.Envelope
	if !decode(w, r, &env) {
		return
	}
	data, e := c.App.Executor.Execute(r.Context(), model.Operation{Name: "catalog.import", Params: model.Config{"envelope": env}}, func(string) {})
	if e != nil {
		fail(w, 400, e.Error())
		return
	}
	b, _ := json.Marshal(data["entry"])
	var entry catalog.Entry
	if e = json.Unmarshal(b, &entry); e != nil {
		fail(w, 500, "执行器返回了无效目录")
		return
	}
	if e = catalog.Register(entry); e != nil {
		fail(w, 400, e.Error())
		return
	}
	var imports []catalog.Entry
	_ = c.App.Store.Setting("catalog-imports", &imports)
	imports = append(imports, entry)
	if e = c.App.Store.Set("catalog-imports", imports); e != nil {
		fail(w, 500, "目录已导入执行器，但面板记录失败，请重启后重新同步")
		return
	}
	c.App.Store.Audit("catalog.import", entry.ID, clientIP(r))
	send(w, 201, entry)
}
