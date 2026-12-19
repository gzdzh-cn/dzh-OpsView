package controller

import (
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"opsview/internal/dao"
	"opsview/internal/logic"
	"opsview/internal/model"
	"opsview/internal/security"
)

var libraryID = regexp.MustCompile(`^[a-f0-9]{32}$`)
var libraryRevision = regexp.MustCompile(`^[a-f0-9]{64}$`)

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
	case "GET /api/v1/ssl/{id}/delete-preview":
		id := r.PathValue("id")
		if !libraryID.MatchString(id) {
			fail(w, 400, "证书编号无效")
			return
		}
		result, err := c.App.Executor.Execute(r.Context(), model.Operation{
			Name: "ssl.delete-preview", Resource: model.Resource{ID: id, Kind: "certificate"},
		}, func(string) {})
		if err != nil {
			fail(w, 409, err.Error())
			return
		}
		if result.Bool("panel") && c.panelPreferences().Bool("clientCertificateEnabled") {
			result["blocker"] = "请先关闭面板客户端证书认证并确认，再关闭 HTTPS"
		}
		delete(result, "fingerprint")
		send(w, 200, result)
	case "POST /api/v1/ssl/{id}/panel-delete":
		c.accessMu.Lock()
		defer c.accessMu.Unlock()
		id := r.PathValue("id")
		var body struct{ Revision, Password, Code string }
		if !libraryID.MatchString(id) {
			fail(w, 400, "证书编号无效")
			return
		}
		if !decode(w, r, &body) {
			return
		}
		if !c.verifyIdentity(r, body.Password, body.Code) {
			fail(w, 403, "删除面板证书需验证管理员身份")
			return
		}
		if c.panelPreferences().Bool("clientCertificateEnabled") {
			fail(w, 409, "请先关闭面板客户端证书认证并确认，再关闭 HTTPS")
			return
		}
		var pending model.Config
		_ = c.App.Store.Setting("preference-pending", &pending)
		if pending.Int("deadline") > 0 {
			fail(w, 409, "请先确认安全设置或等待回退")
			return
		}
		result, err := c.App.Executor.Execute(r.Context(), model.Operation{
			Name: "system.panel-delete-certificate", Resource: model.Resource{ID: id, Kind: "certificate"},
			Params: model.Config{"revision": body.Revision, "confirmedImpact": true},
		}, func(string) {})
		if err != nil {
			fail(w, 409, err.Error())
			return
		}
		c.App.Store.Audit("ssl.delete.panel.staged", id, clientIP(r))
		send(w, 202, result)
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
		if site, err := c.App.Store.Resource(body.SiteID); err == nil && c.denyProjectWrite(w, r, site) {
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
			SiteID                     string
			SiteRevision               int
			Fingerprint                string
		}
		if !decode(w, r, &body) {
			return
		}
		if body.SiteID != "" {
			if site, err := c.App.Store.Resource(body.SiteID); err == nil && c.denyProjectWrite(w, r, site) {
				return
			}
		}
		if r.Pattern == "POST /api/v1/ssl/{id}/renew" && body.SiteID != "" {
			if !body.AcceptTerms || body.SiteRevision <= 0 || !libraryRevision.MatchString(body.Fingerprint) {
				fail(w, 400, "请选择当前 SaaS 站点证书并确认服务条款")
				return
			}
			task, err := c.App.QueueLibrarySaaSRenewal(r.Context(), id, body.SiteID, body.SiteRevision, body.Fingerprint)
			if err != nil {
				fail(w, 409, err.Error())
				return
			}
			c.App.Store.Audit("ssl.saas.renew", body.SiteID, clientIP(r))
			send(w, 202, task)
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
		if body.SiteID != "" || body.SiteRevision != 0 {
			if op != "ssl.issue" || body.SiteID == "" || body.SiteRevision <= 0 {
				fail(w, 400, "请选择当前站点及域名")
				return
			}
			site, err := c.App.CertificateIssueSite(r.Context(), body.SiteID, body.SiteRevision, body.Domains)
			if err != nil {
				fail(w, 409, err.Error())
				return
			}
			p["siteId"], p["siteRevision"], p["siteConfigHash"] = site.ID, site.Revision, site.Config.String("configHash")
		}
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
	case "PATCH /api/v1/ssl/{id}":
		var body struct{ Name, Certificate, PrivateKey, Fingerprint string }
		if !decode(w, r, &body) {
			return
		}
		name := strings.TrimSpace(body.Name)
		if utf8.RuneCountInString(name) > 80 || strings.ContainsAny(name, "\r\n\x00") {
			fail(w, 400, "显示名称最多 80 个字符，且不能包含换行")
			return
		}
		op, p["name"] = "ssl.edit", name
		if body.Certificate != "" || body.PrivateKey != "" {
			if strings.TrimSpace(body.Certificate) == "" || strings.TrimSpace(body.PrivateKey) == "" || !libraryRevision.MatchString(body.Fingerprint) {
				fail(w, 400, "更换证书需要当前证书指纹、PEM 证书链和私钥")
				return
			}
			p["certificate"], p["privateKey"], p["fingerprint"] = body.Certificate, body.PrivateKey, body.Fingerprint
		}
	case "DELETE /api/v1/ssl/{id}":
		revision := r.URL.Query().Get("revision")
		if !libraryRevision.MatchString(revision) {
			fail(w, 400, "请先预检并确认本次证书删除的影响")
			return
		}
		op = "ssl.delete"
		p["revision"] = revision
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
