package controller

import (
	"encoding/json"
	"net/http"
	"opsview/internal/logic"
	"opsview/internal/model"
	"opsview/internal/security"
	"strconv"
	"strings"
)

func (c *Controller) prepareSiteRuntime(w http.ResponseWriter, req *http.Request, site *model.Resource, old model.Config) bool {
	for _, k := range []string{"projectPID", "projectUptime", "projectStarted", "projectMemory", "projectCPU", "runtimeStatus"} {
		delete(site.Config, k)
	}
	if old.String("type") == "managed" && site.ID != "" {
		stored, err := c.App.Store.Resource(site.ID)
		if err != nil || stored.Name != site.Name {
			fail(w, 400, "项目名称创建后不可修改")
			return false
		}
	}
	for _, k := range logic.SitePrivateFields() {
		delete(site.Config, k)
		if old[k] != nil {
			site.Config[k] = old[k]
		}
	}
	if site.Config.String("type") != "managed" {
		return true
	}
	if command, exists := site.Config["commandText"]; exists {
		text, ok := command.(string)
		args, valid := projectArguments(text)
		if !ok || !valid || len(args) == 0 || args[0] == "" {
			fail(w, 400, "请填写执行文件和有效的启动参数")
			return false
		}
		site.Config["executable"] = args[0]
		encoded, _ := json.Marshal(args[1:])
		site.Config["arguments"] = string(encoded)
		delete(site.Config, "commandText")
		delete(site.Config, "argumentText")
	} else if text, exists := site.Config["argumentText"]; exists {
		value, ok := text.(string)
		args, valid := projectArguments(value)
		if !ok || !valid {
			fail(w, 400, "启动参数无效，请使用双引号包裹带空格的参数")
			return false
		}
		encoded, _ := json.Marshal(args)
		site.Config["arguments"] = string(encoded)
		delete(site.Config, "argumentText")
	}
	if site.Config.String("socketPath") != "" {
		delete(site.Config, "port")
		site.Config["releasePort"] = false
		site.Config["healthURL"] = ""
	}
	if site.ID == "" {
		site.ID = security.ID()
	}
	if old == nil {
		site.Config["runtimeIsolation"] = true
	} else if old.Bool("runtimeIsolation") && !site.Config.Bool("runtimeIsolation") {
		fail(w, 400, "已启用的运行限制不能通过普通保存关闭")
		return false
	}
	if site.Config.String("user") == "root" {
		digest := logic.SiteRootDigest(*site)
		if old.String("siteRootApproval") != digest {
			if !c.verifyIdentity(req, req.Header.Get("X-OpsView-Password"), req.Header.Get("X-OpsView-TOTP")) {
				fail(w, 403, "root 项目需重新验证管理员密码及已启用的双因素验证码")
				return false
			}
		}
		site.Config["siteRootApproval"] = digest
	} else {
		delete(site.Config, "siteRootApproval")
	}
	return true
}

func (c *Controller) siteRuntimeUsers(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	c.exec(w, r, model.Operation{Name: "system.site-runtime-users"})
}

// This endpoint reads only. The fingerprint binds an adoption/remediation to
// the file identities actually inspected, not a browser supplied file list.
func (c *Controller) siteRuntimePreview(w http.ResponseWriter, r *http.Request) {
	var p struct {
		ID       string       `json:"id"`
		Revision int          `json:"revision"`
		Config   model.Config `json:"config"`
	}
	if !decode(w, r, &p) {
		return
	}
	if p.Config == nil {
		fail(w, 400, "配置不能为空")
		return
	}
	site := model.Resource{Kind: "site", Config: p.Config}
	if p.ID != "" {
		stored, err := c.App.Store.Resource(p.ID)
		if err != nil || stored.Kind != "site" {
			fail(w, 404, "站点不存在")
			return
		}
		if p.Revision != stored.Revision {
			fail(w, 409, "站点已变化，请重新载入")
			return
		}
		site.ID = stored.ID
		security.PreserveMasked(site.Config, stored.Config)
		for _, k := range []string{"documentRoot", "rootDirectory", "siteBaseDirectory"} {
			site.Config[k] = stored.Config[k]
		}
	} else {
		site.Config["siteBaseDirectory"] = c.panelPreferences().String("siteDirectory")
	}
	if err := logic.ValidateSiteCreate(site.Config); err != nil {
		fail(w, 400, err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	c.exec(w, r, model.Operation{Name: "system.site-runtime-preview", Resource: site})
}

// Accept quoted literal arguments. Never interpret shell substitutions.
func projectArguments(text string) ([]string, bool) {
	args := []string{}
	if len(text) > 16384 {
		return nil, false
	}
	for text = strings.TrimSpace(text); text != ""; text = strings.TrimSpace(text) {
		var word string
		if text[0] == '"' {
			quoted, err := strconv.QuotedPrefix(text)
			if err != nil {
				return nil, false
			}
			word, err = strconv.Unquote(quoted)
			if err != nil {
				return nil, false
			}
			text = text[len(quoted):]
			if text != "" && text[0] != ' ' && text[0] != '\t' {
				return nil, false
			}
		} else {
			end := strings.IndexAny(text, " \t")
			if end < 0 {
				end = len(text)
			}
			word, text = text[:end], text[end:]
			if strings.ContainsAny(word, "\"'\\") {
				return nil, false
			}
		}
		args = append(args, word)
	}
	return args, true
}
