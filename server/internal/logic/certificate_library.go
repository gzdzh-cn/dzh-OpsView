package logic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"opsview/internal/dao"
	"opsview/internal/model"
	"opsview/internal/preferences"
	"opsview/internal/security"
)

func (a *App) QueueLibraryCertificate(operation, id string, params model.Config) (model.Task, error) {
	if operation == "ssl.issue" || operation == "ssl.renew" || operation == "ssl.dns-continue" ||
		operation == "ssl.renewal-configure" && params.String("method") != "none" {
		panel := model.Config{}
		_ = a.Store.Setting("panel", &panel)
		if !preferences.ValidCertificateEmail(panel.String("certificateEmail")) {
			return model.Task{}, errors.New("请先在面板设置 → 常用设置填写证书申请邮箱")
		}
		if !params.Bool("acceptTerms") {
			return model.Task{}, errors.New("请确认 Let’s Encrypt 服务条款")
		}
		params["email"] = panel.String("certificateEmail")
	}
	if operation == "ssl.scan" {
		id = "ssl-library-scan"
	} else if id == "" {
		id = security.ID()
	}
	return a.Store.Enqueue(model.Operation{Name: operation, Resource: model.Resource{ID: id, Kind: "certificate"}, Params: params})
}

func (a *App) CertificateIssueSite(ctx context.Context, id string, revision int, domains string) (model.Resource, error) {
	site, err := a.Store.Resource(id)
	if err != nil || site.Kind != "site" || site.Revision != revision || site.Config.String("configHash") == "" {
		return model.Resource{}, errors.New("站点已变更或入口尚未应用，请刷新后重试")
	}
	if err := a.checkLibrarySite(ctx, site); err != nil {
		return model.Resource{}, err
	}
	bound := SiteDomainNames(site.Config)
	for _, name := range strings.Fields(strings.ToLower(domains)) {
		if !slices.Contains(bound, name) {
			return model.Resource{}, fmt.Errorf("%s 未绑定到该站点", name)
		}
	}
	return site, nil
}

func (a *App) SyncCertificateDeletion(ctx context.Context, result model.Config) error {
	if result["sites"] == nil {
		return nil
	}
	var sites []model.Config
	raw, err := json.Marshal(result["sites"])
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, &sites); err != nil {
		return err
	}
	if err := a.Store.ApplyCertificateDeletion(ctx, result, sites); err != nil {
		return fmt.Errorf("HTTPS 已停用，站点记录同步待核对：%w", err)
	}
	if result.String("operationRevision") != "" {
		_, _ = a.Executor.Execute(ctx, model.Operation{
			Name: "ssl.delete-receipt-confirm", Resource: model.Resource{ID: result.String("certificateId")},
			Params: model.Config{"revision": result.String("operationRevision"), "taskId": result.String("taskId")},
		}, func(string) {})
	}
	return nil
}

func (a *App) syncCertificateDeletionReceipts(ctx context.Context, data model.Config) {
	raw, err := json.Marshal(data["deletedCertificates"])
	if err != nil {
		return
	}
	var results []model.Config
	if json.Unmarshal(raw, &results) != nil {
		return
	}
	for _, result := range results {
		_ = a.SyncCertificateDeletion(ctx, result)
	}
}

func (a *App) QueueLibraryDeployment(ctx context.Context, certificateID, siteID string, revision int) (model.Task, error) {
	site, err := a.Store.Resource(siteID)
	if err != nil || site.Kind != "site" {
		return model.Task{}, errors.New("目标站点不存在")
	}
	if site.Revision != revision {
		return model.Task{}, dao.ErrRevision
	}
	if err := a.checkLibrarySite(ctx, site); err != nil {
		return model.Task{}, err
	}
	return a.Queue(site, "certificate", model.Config{"certificateId": certificateID})
}

func (a *App) checkLibrarySite(ctx context.Context, site model.Resource) error {
	prepared, err := a.Store.SaaSPreparedTLS(ctx, site)
	if err != nil {
		return err
	}
	if prepared || site.Config.String("saasReplica") != "" || site.Status == "recycled" || site.Config.String("saasManagedRevision") != "" || site.Config.String("saasPrepareProof") != "" || site.Config.String("saasPrepareDomainGroup") != "" {
		return errors.New("目标站点需要通过原 SaaS 运维流程管理证书")
	}
	return nil
}

func (a *App) redeployLibraryCertificate(ctx context.Context, id string, emit func(string)) model.Config {
	var deployed []model.Config
	var failures []model.Config
	sites, err := a.Store.Resources("site")
	if err != nil {
		emit("已签发新证书，无法读取关联站点")
		return model.Config{"certificateId": id, "deploymentError": "无法读取关联站点"}
	}
	for _, site := range sites {
		if site.Config.String("certificateId") != id {
			continue
		}
		err := a.checkLibrarySite(ctx, site)
		if err == nil {
			var result model.Config
			result, err = a.Executor.Execute(ctx, model.Operation{
				Name: "site.certificate", Resource: site, Params: model.Config{"certificateId": id},
			}, emit)
			if err == nil {
				for key, value := range result {
					site.Config[key] = value
				}
				err = a.Store.Update(&site)
			}
		}
		if err != nil {
			emit(fmt.Sprintf("%s 部署未确认，请核对任务后重试：%s", site.Name, err))
			failures = append(failures, model.Config{"id": site.ID, "name": site.Name, "error": err.Error()})
		} else {
			deployed = append(deployed, model.Config{"id": site.ID, "name": site.Name})
			emit(fmt.Sprintf("%s 已更新证书", site.Name))
		}
	}
	return model.Config{"certificateId": id, "deployments": deployed, "deploymentFailures": failures}
}

// Old installations may have several unrelated ACME registrations. Only
// persist a contact when the legacy records identify the same address.
func (a *App) initializeCertificateLibrary(ctx context.Context) {
	if a.PanelConfigPath == "" {
		return
	}
	panel := model.Config{}
	revision, err := a.Store.SettingRevision("panel", &panel)
	if err != nil {
		return
	}
	result, err := a.Executor.Execute(ctx, model.Operation{Name: "ssl.scan"}, func(string) {})
	if err != nil {
		return
	}
	a.syncLibraryBindings(ctx, result)
	a.syncCertificateDeletionReceipts(ctx, result)
	if panel["certificateEmail"] != nil || !result.Bool("panelCertificateEmailKnown") {
		return
	}
	candidates := map[string]string{}
	add := func(value string) {
		if preferences.ValidCertificateEmail(value) {
			candidates[strings.ToLower(value)] = value
		}
	}
	add(result.String("panelCertificateEmail"))
	sites, err := a.Store.Resources("site")
	if err != nil {
		return
	}
	for _, site := range sites {
		if site.Config.String("certificateProvider") == "acme" {
			add(site.Config.String("email"))
		}
	}
	if len(candidates) != 1 {
		return
	}
	for _, email := range candidates {
		_, _, _ = a.Store.PatchSetting("panel", revision, model.Config{"certificateEmail": email}, "settings.certificateEmail.migrate", "local")
	}
}

func (a *App) syncLibraryBindings(ctx context.Context, data model.Config) {
	var bindings []model.Config
	raw, err := json.Marshal(data["bindings"])
	if err != nil || json.Unmarshal(raw, &bindings) != nil {
		return
	}
	for _, binding := range bindings {
		site, err := a.Store.Resource(binding.String("siteId"))
		if err != nil || site.Kind != "site" || site.Config.String("certificateId") != "" ||
			site.Config.String("configHash") != binding.String("configHash") || !site.Config.Bool("tls") {
			continue
		}
		if err := a.checkLibrarySite(ctx, site); err != nil {
			continue
		}
		site.Config["certificateId"] = binding.String("certificateId")
		site.Config["certificateFingerprint"] = binding.String("fingerprint")
		_ = a.Store.Update(&site)
	}
}

func (a *App) queueCaddyRenewalDeployments(ctx context.Context) {
	result, err := a.Executor.Execute(ctx, model.Operation{Name: "ssl.list"}, func(string) {})
	if err != nil {
		return
	}
	var rows []struct {
		ID, Fingerprint, Source, RenewalSource string
	}
	raw, err := json.Marshal(result["rows"])
	if err != nil || json.Unmarshal(raw, &rows) != nil {
		return
	}
	active := map[string]string{}
	for _, row := range rows {
		if row.Source == "caddy" && row.RenewalSource == "caddy" {
			active[row.ID] = row.Fingerprint
		}
	}
	sites, err := a.Store.Resources("site")
	if err != nil {
		return
	}
	for _, site := range sites {
		id := site.Config.String("certificateId")
		if fingerprint := active[id]; fingerprint != "" && fingerprint != site.Config.String("certificateFingerprint") {
			_, _ = a.QueueLibraryDeployment(ctx, id, site.ID, site.Revision)
		}
	}
}

func (a *App) queueLibraryRenewals() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, err := a.Executor.Execute(ctx, model.Operation{Name: "ssl.list"}, func(string) {})
	if err != nil {
		return
	}
	var rows []struct {
		ID, Method, RenewalSource, Owner string
		Expires, NotBefore               time.Time
	}
	raw, err := json.Marshal(result["rows"])
	if err != nil || json.Unmarshal(raw, &rows) != nil {
		return
	}
	now := time.Now()
	for _, row := range rows {
		if row.Owner != "" || row.RenewalSource != "panel" || row.Method != "http" && row.Method != "dns-auto" ||
			row.Expires.IsZero() || !certificateRenewalDue(model.Resource{Config: model.Config{
			"certificateExpires": row.Expires.Format(time.RFC3339), "certificateNotBefore": row.NotBefore.Format(time.RFC3339),
		}}, now) {
			continue
		}
		_, _ = a.QueueLibraryCertificate("ssl.renew", row.ID, model.Config{"acceptTerms": true})
	}
}

// QueueCaddyCertificateContactUpdate retries through the normal site task so
// the configuration, live probe, and panel revision are committed together.
func (a *App) QueueCaddyCertificateContactUpdate() {
	var settings model.Config
	if err := a.Store.Setting("panel", &settings); err != nil {
		return
	}
	email := settings.String("certificateEmail")
	if !preferences.ValidCertificateEmail(email) {
		return
	}
	sites, err := a.Store.Resources("site")
	if err != nil {
		return
	}
	for _, site := range sites {
		if site.Config.String("tlsMode") != "caddy-auto" || site.Config.String("email") == email ||
			site.Status != "ready" && site.Status != "stopped" && site.Status != "expired" {
			continue
		}
		site.Config["email"] = email
		_, _ = a.Store.Enqueue(model.Operation{Name: "site.apply", Resource: site, Params: model.Config{"syncCertificateEmail": true}})
	}
}
