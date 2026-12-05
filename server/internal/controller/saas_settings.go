package controller

import (
	"net/http"
	"opsview/internal/saasintegration"
)

type SaaSSettings interface {
	View() (saasintegration.EnrollmentView, error)
	Update(saasintegration.EnrollmentSettings) (saasintegration.EnrollmentView, error)
	Generate(string, string) (string, error)
	Revoke(string) error
	Retire(uint64) (saasintegration.EnrollmentView, error)
}

func (c *Controller) saasSettings(w http.ResponseWriter, r *http.Request) {
	if c.SaaSSettings == nil {
		fail(w, 503, "此实例未开放 SaaS 配置")
		return
	}
	if r.Method == http.MethodGet {
		out, err := c.SaaSSettings.View()
		if err != nil {
			fail(w, 503, "无法读取 SaaS 配置")
			return
		}
		send(w, 200, out)
		return
	}
	var in struct {
		saasintegration.EnrollmentSettings
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if !decode(w, r, &in) {
		return
	}
	if !c.verifyIdentity(r, in.Password, in.Code) {
		fail(w, 403, "身份验证失败")
		return
	}
	out, err := c.SaaSSettings.Update(in.EnrollmentSettings)
	if err != nil {
		fail(w, 409, err.Error())
		return
	}
	c.App.Store.Audit("saas.settings.update", out.Node, clientIP(r))
	send(w, 200, out)
}
func (c *Controller) saasCredential(w http.ResponseWriter, r *http.Request) {
	if c.SaaSSettings == nil {
		fail(w, 503, "此实例未开放 SaaS 配置")
		return
	}
	var in struct {
		Action    string `json:"action"`
		Mode      string `json:"mode"`
		Principal string `json:"principal"`
		Version   uint64 `json:"version"`
		Password  string `json:"password"`
		Code      string `json:"code"`
	}
	if !decode(w, r, &in) {
		return
	}
	if !c.verifyIdentity(r, in.Password, in.Code) {
		fail(w, 403, "身份验证失败")
		return
	}
	switch in.Action {
	case "generate":
		result, err := c.SaaSSettings.Generate(in.Mode, in.Principal)
		if err != nil {
			fail(w, 409, err.Error())
			return
		}
		c.App.Store.Audit("saas.pairing.issue", in.Principal, clientIP(r))
		send(w, 201, map[string]string{"credential": result})
	case "retire":
		out, err := c.SaaSSettings.Retire(in.Version)
		if err != nil {
			fail(w, 409, err.Error())
			return
		}
		c.App.Store.Audit("saas.endpoint.retire", out.Node, clientIP(r))
		send(w, 200, out)
	case "revoke":
		if err := c.SaaSSettings.Revoke(in.Principal); err != nil {
			fail(w, 409, err.Error())
			return
		}
		c.App.Store.Audit("saas.identity.revoke", in.Principal, clientIP(r))
		send(w, 200, map[string]bool{"ok": true})
	default:
		fail(w, 400, "不支持的凭证操作")
	}
}
