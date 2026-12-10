package controller

import (
	"errors"
	"net/http"
	"regexp"
	"slices"

	"opsview/internal/dao"
	"opsview/internal/logic"
	"opsview/internal/model"
	"opsview/internal/security"
)

var libraryID = regexp.MustCompile(`^[a-f0-9]{32}$`)

func (c *Controller) certificates(w http.ResponseWriter, r *http.Request) {
	switch r.Pattern {
	case "GET /api/v1/ssl/saas-terms", "GET /api/v1/settings/saas/certificate-authorization":
		var accepted bool
		_ = c.App.Store.Setting(logic.SaaSACMETermsSetting, &accepted)
		send(w, 200, model.Config{"accepted": accepted})
	case "PUT /api/v1/ssl/saas-terms", "PUT /api/v1/settings/saas/certificate-authorization":
		var body struct {
			Accepted bool `json:"accepted"`
		}
		if !decode(w, r, &body) {
			return
		}
		if err := c.App.Store.Set(logic.SaaSACMETermsSetting, body.Accepted); err != nil {
			fail(w, 500, "无法保存订户协议选择")
			return
		}
		c.App.Store.Audit("ssl.saas.terms", "", clientIP(r))
		send(w, 200, model.Config{"accepted": body.Accepted})
	case "GET /api/v1/ssl":
		data, err := c.App.Executor.Execute(r.Context(), model.Operation{Name: "ssl.list"}, func(string) {})
		if err != nil {
			fail(w, 502, "无法读取证书库")
			return
		}
		sites, err := c.App.Store.Resources("site")
		if err != nil {
			fail(w, 500, "无法读取证书部署记录")
			return
		}
		targets := map[string][]model.Config{}
		for _, site := range sites {
			if id := site.Config.String("certificateId"); id != "" {
				targets[id] = append(targets[id], model.Config{
					"id": site.ID, "name": site.Name, "fingerprint": site.Config.String("certificateFingerprint"),
				})
			}
		}
		data["deployments"] = targets
		send(w, 200, data)
	case "GET /api/v1/ssl/dns":
		c.exec(w, r, model.Operation{Name: "ssl.dns-list"})
	case "POST /api/v1/ssl/dns":
		var body struct {
			Name, Zones, Provider, AccessKey, SecretKey string
		}
		if !decode(w, r, &body) {
			return
		}
		op := model.Operation{Name: "ssl.dns-create", Params: model.Config{
			"name": body.Name, "zones": body.Zones, "provider": body.Provider,
			"accessKey": body.AccessKey, "secretKey": body.SecretKey,
		}}
		data, err := c.App.Executor.Execute(r.Context(), op, func(string) {})
		if err != nil {
			fail(w, 400, security.MaskLog(err.Error(), op))
			return
		}
		c.App.Store.Audit(op.Name, data.String("id"), clientIP(r))
		send(w, 201, data)
	case "POST /api/v1/ssl/{id}/deploy":
		var body struct {
			SiteID   string
			Revision int
		}
		if !decode(w, r, &body) {
			return
		}
		id := r.PathValue("id")
		if !libraryID.MatchString(id) || body.SiteID == "" || body.Revision <= 0 {
			fail(w, 400, "请选择证书与当前站点")
			return
		}
		task, err := c.App.QueueLibraryDeployment(r.Context(), id, body.SiteID, body.Revision)
		if err != nil {
			if errors.Is(err, dao.ErrRevision) {
				fail(w, 409, "站点已变更，请刷新后重试")
			} else {
				fail(w, 409, err.Error())
			}
			return
		}
		c.App.Store.Audit("ssl.deploy", body.SiteID, clientIP(r))
		send(w, 202, task)
	default:
		c.queueCertificate(w, r)
	}
}

func (c *Controller) queueCertificate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id != "" && !libraryID.MatchString(id) {
		fail(w, 400, "证书编号无效")
		return
	}
	var op string
	var p = model.Config{}
	switch r.Pattern {
	case "POST /api/v1/ssl/issue", "POST /api/v1/ssl/{id}/renew", "POST /api/v1/ssl/{id}/renewal":
		var body struct {
			Domains, Method, ProfileID string
			AcceptTerms                bool
		}
		if !decode(w, r, &body) {
			return
		}
		op = "ssl.issue"
		if r.Pattern == "POST /api/v1/ssl/{id}/renewal" {
			op = "ssl.renewal-configure"
		} else if id != "" {
			op = "ssl.renew"
		} else if !slices.Contains([]string{"http", "dns-manual", "dns-auto"}, body.Method) || len(body.Domains) > 13000 {
			fail(w, 400, "请选择验证方式并填写有效的证书域名")
			return
		}
		if body.Method == "dns-auto" && !libraryID.MatchString(body.ProfileID) {
			fail(w, 400, "请选择 DNS 密钥配置")
			return
		}
		p = model.Config{"domains": body.Domains, "method": body.Method, "profileId": body.ProfileID, "acceptTerms": body.AcceptTerms}
	case "POST /api/v1/ssl/import":
		var body struct{ Certificate, PrivateKey string }
		if !decode(w, r, &body) {
			return
		}
		op = "ssl.import"
		p = model.Config{"certificate": body.Certificate, "privateKey": body.PrivateKey}
	case "POST /api/v1/ssl/{id}/dns-order":
		op = "ssl.dns-continue"
		p["acceptTerms"] = true
	case "DELETE /api/v1/ssl/{id}/dns-order":
		op = "ssl.dns-discard"
	case "POST /api/v1/ssl/scan":
		op = "ssl.scan"
	case "DELETE /api/v1/ssl/{id}":
		op = "ssl.delete"
	default:
		fail(w, 405, "不支持此操作")
		return
	}
	task, err := c.App.QueueLibraryCertificate(op, id, p)
	if err != nil {
		fail(w, 409, err.Error())
		return
	}
	c.App.Store.Audit(op, id, clientIP(r))
	send(w, 202, task)
}
