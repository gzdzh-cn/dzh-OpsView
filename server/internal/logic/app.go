package logic

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/robfig/cron/v3"
	"log"
	"opsview/internal/dao"
	"opsview/internal/model"
	"opsview/internal/preferences"
	"opsview/internal/saasintegration"
	"opsview/internal/scheduling"
	"opsview/internal/security"
	"opsview/internal/service"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type App struct {
	Store                              *dao.Store
	Executor                           service.Executor
	PanelDir                           string
	PanelConfigPath                    string
	Root                               string
	Development                        bool
	cancel                             context.CancelFunc
	wg                                 sync.WaitGroup
	taskMu                             sync.Mutex
	saasEnvironment                    atomic.Pointer[SaaSEnvironment]
	saasProvisionPolicy                atomic.Pointer[saasProvisionPolicy]
	saasActivationPolicy               atomic.Pointer[saasActivationPolicy]
	saasReleaseReclaim                 atomic.Pointer[saasActivationPolicy]
	saasDomainSwitchPolicy             atomic.Pointer[saasCertificatePolicy]
	saasSiteAliasPolicy                atomic.Pointer[saasCertificatePolicy]
	saasSitePolicy                     atomic.Pointer[saasActivationPolicy]
	saasSiteLifecycle                  atomic.Pointer[saasActivationPolicy]
	saasSiteSourceHandoff              atomic.Pointer[saasActivationPolicy]
	saasCertificatePolicy              atomic.Pointer[saasCertificatePolicy]
	saasRenewCertificatePolicy         atomic.Pointer[saasCertificatePolicy]
	saasDatabaseGrantPolicy            atomic.Pointer[string]
	saasDatabaseRotationPolicy         atomic.Pointer[string]
	saasDatabaseBackupPolicy           atomic.Pointer[string]
	saasDatabaseRecyclePolicy          atomic.Pointer[saasActivationPolicy]
	saasDatabaseRestorePolicy          atomic.Pointer[saasActivationPolicy]
	saasDatabasePurgePolicy            atomic.Pointer[saasActivationPolicy]
	saasDatabaseMigrationPolicy        atomic.Pointer[saasActivationPolicy]
	saasDatabaseMigrationCleanupPolicy atomic.Pointer[saasActivationPolicy]
	saasImportCertificatePolicy        atomic.Pointer[saasCertificatePolicy]
	taskCancels                        map[string]context.CancelFunc
	schedule                           *cron.Cron
	scheduleMu                         sync.Mutex
}

func (a *App) Start() {
	_, _ = a.Store.DB.Exec(`UPDATE tasks SET state='interrupted',error='服务重启，请检查实际状态后重试',updated_at=? WHERE state IN ('queued','running')`, dao.Now())
	ctx, cancel := context.WithCancel(context.Background())
	a.cancel = cancel
	if !a.Development {
		migration, cancel := context.WithTimeout(ctx, 15*time.Second)
		a.initializeCertificateLibrary(migration)
		cancel()
	}
	// Reconcile a completed or recovered in-place version swap after a panel/executor interruption.
	instancesForRecovery, _ := a.Store.Resources("instance")
	for _, i := range instancesForRecovery {
		if model.IsWebServer(i.Config.String("software")) && i.Config.String("mode") == "native" {
			recovery, cancelRecovery := context.WithTimeout(ctx, 15*time.Second)
			v, er := a.Executor.Execute(recovery, model.Operation{Name: "instance.version-identity", Resource: i, Params: model.Config{}}, func(string) {})
			cancelRecovery()
			if er == nil && v.String("version") != "" && v.String("catalogId") != "" && i.Config.String("version") != v.String("version") {
				for k, value := range v {
					i.Config[k] = value
				}
				i.Name = i.Config.String("software") + "-" + v.String("version")
				if er = a.Store.Update(&i); er != nil {
					log.Printf("Web 服务版本元数据核对失败：%v", er)
				}
			}
		}
	}
	for worker := 0; worker < 4; worker++ {
		a.wg.Add(1)
		go func() {
			defer a.wg.Done()
			tick := time.NewTicker(500 * time.Millisecond)
			defer tick.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
					a.runNext(ctx)
				}
			}
		}()
	}
	a.schedule = cron.New()
	a.schedule.Start()
	a.ReloadSchedules()
	a.startMaintenance(ctx)
	instances, _ := a.Store.Resources("instance")
	for _, i := range instances {
		if i.Config.String("software") == "mysql" || i.Config.String("software") == "postgresql" {
			_, _ = a.Store.Enqueue(model.Operation{Name: "dbadmin.reconcile", Resource: i, Params: model.Config{}})
		}
	}
}
func (a *App) Stop() {
	if a.schedule != nil {
		<-a.schedule.Stop().Done()
	}
	if a.cancel != nil {
		a.cancel()
	}
	a.wg.Wait()
}
func (a *App) ReloadSchedules() {
	a.scheduleMu.Lock()
	defer a.scheduleMu.Unlock()
	if a.schedule == nil {
		return
	}
	for _, e := range a.schedule.Entries() {
		a.schedule.Remove(e.ID)
	}
	rs, e := a.Store.Resources("schedule")
	if e != nil {
		return
	}
	for _, r := range rs {
		r := r
		if !r.Config.Bool("enabled") {
			continue
		}
		expr := r.Config.String("cron")
		if r.Config.String("timezone") != "" {
			expr = "CRON_TZ=" + r.Config.String("timezone") + " " + expr
		}
		_, e = a.schedule.AddFunc(expr, func() {
			_, e := a.QueueSchedule(r.ID, true)
			if e != nil {
				a.Store.Audit("schedule.skipped", r.ID, "local")
				_ = a.Store.RecordSkippedSchedule(r.ID, "计划冲突或不可执行，请检查关联资源与任务授权")
			}
		})
		if e != nil {
			log.Printf("schedule %s: %v", r.ID, e)
		}
	}
	_, _ = a.schedule.AddFunc("41 * * * *", a.queueFirewallCountryUpdate)

	_, _ = a.schedule.AddFunc("23 * * * *", func() {
		databases, err := a.Store.Resources("database")
		if err != nil {
			return
		}
		for _, db := range databases {
			expires, err := time.Parse(time.RFC3339, db.Config.String("expiresAt"))
			if db.Status == "recycled" && db.Config.String("saasRecycleRequest") == "" && err == nil && time.Now().After(expires) {
				_, _ = a.Store.Enqueue(model.Operation{Name: "dbadmin.purge", Resource: db, Params: model.Config{"confirmed": true}})
			}
		}
	})
	_, _ = a.schedule.AddFunc("51 3 * * *", a.queueLibraryRenewals)
	_, _ = a.schedule.AddFunc("* * * * *", a.QueueCaddyCertificateContactUpdate)
	_, _ = a.schedule.AddFunc("37 * * * *", func() {
		_, _ = a.QueueLibraryCertificate("ssl.scan", "", model.Config{})
	})
	_, _ = a.schedule.AddFunc("17 * * * *", func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		sites, err := a.Store.Resources("site")
		if err != nil {
			return
		}
		for _, site := range sites {
			if ctx.Err() != nil {
				return
			}
			if site.Config.String("certificateProvider") != "acme" {
				continue
			}
			now := time.Now()
			if site.Config.String("saasManagedRevision") != "" {
				_, _ = a.QueueSaaSScheduledRenewal(ctx, site, now)
				continue
			}
			if site.Config.String("certificateId") == "" && certificateRenewalDue(site, now) {
				_, _ = a.Queue(site, "renew", model.Config{})
			}

		}
	})
}
func (a *App) Queue(r model.Resource, action string, p model.Config) (model.Task, error) {
	if r.Kind == "site" && action == "delete" {
		return a.QueueSiteDeletion(context.Background(), []model.SiteDeleteItem{{ID: r.ID, Revision: r.Revision}}, "")
	}

	if r.Kind == "app" {
		return model.Task{}, errors.New("应用进程功能已下线，已有服务与数据保留")
	}
	if r.Kind == "instance" {
		if action == "install" {
			if r.Installed() || r.Status == "error" || r.Status == "uninstalled" || r.Config.Bool("retainedData") {
				return model.Task{}, errors.New("已有安装或保留数据，请在软件市场管理")
			}
			if err := ValidateInstancePassword(r.Config); err != nil {
				return model.Task{}, err
			}
		} else if action != "uninstall" && !r.Installed() {
			return model.Task{}, errors.New("软件尚未完成安装")
		}
	}
	if r.Kind == "instance" && model.IsWebServer(r.Config.String("software")) && action == "switch-version" {
		all, err := a.Store.Resources("instance")
		if err != nil {
			return model.Task{}, err
		}
		count := 0
		for _, i := range all {
			if model.IsWebServer(i.Config.String("software")) {
				count++
			}
		}
		if count != 1 {
			return model.Task{}, errors.New("请先清理历史 Web 服务多实例")
		}
	}
	if p == nil {
		p = model.Config{}
	}
	if r.Kind == "site" && action == "renew" && r.Config.String("saasPrepareProof") == "" && r.Config.String("saasManagedRevision") == "" {
		acceptTerms := p.Bool("acceptTerms") || r.Config.Bool("acceptACMETerms")
		if id := r.Config.String("certificateId"); id != "" && r.Config.String("certificateProvider") == "acme" {
			return a.QueueLibraryCertificate("ssl.renew", id, model.Config{"acceptTerms": acceptTerms})
		}
		settings := model.Config{}
		_ = a.Store.Setting("panel", &settings)
		email := settings.String("certificateEmail")
		if !preferences.ValidCertificateEmail(email) {
			return model.Task{}, errors.New("请先在面板设置 → 常用设置填写证书申请邮箱")
		}
		r.Config["email"] = email
		r.Config["acceptACMETerms"] = acceptTerms
	}
	if r.Kind == "database" {
		if r.Status == "recycled" {
			return model.Task{}, errors.New("数据库已回收")
		}
		if action == "delete" {
			return a.Store.Enqueue(model.Operation{Name: "dbadmin.recycle", Resource: r, Params: p})
		}
		if action == "access" {
			return model.Task{}, errors.New("请使用数据库专用权限或密码操作")
		}
	}
	allowed := map[string]map[string]bool{
		"site": {"apply": true, "delete": true, "renew": true, "certificate": true, "configuration": true, "logs": true, "stop": true, "resume": true}, "instance": {"install": true, "start": true, "stop": true, "restart": true, "uninstall": true, "reload": true, "configure": true, "guardian": true, "extension": true, "port": true, "snapshot": true, "purge-binlogs": true, "rotate-log": true, "delete-log-archive": true, "move-storage": true, "switch-version": true, "session": true}, "database": {"create": true, "access": true, "delete": true, "import": true, "migrate": true}, "app": {"apply": true, "start": true, "stop": true, "restart": true, "delete": true, "logs": true}, "compose": {"apply": true, "start": true, "stop": true, "delete": true, "logs": true}, "firewall": {"apply": true, "confirm": true, "delete": true}, "backup": {"backup": true, "restore": true, "delete": true}, "plugin": {"install": true, "check": true, "uninstall": true}}
	if !allowed[r.Kind][action] {
		return model.Task{}, errors.New("该资源不支持此操作")
	}
	if action == "uninstall" || action == "delete" {
		all, e := a.Store.Resources("")
		if e != nil {
			return model.Task{}, e
		}
		var dependents []string
		for _, x := range all {
			if x.ID == r.ID {
				continue
			}
			ids := scheduling.TargetIDs(x.Config)
			for _, key := range []string{"instanceId", "targetId", "phpInstanceId", "appId", "sessionRedisInstanceId", "storageId"} {
				ids = append(ids, x.Config.String(key))
			}
			if slices.Contains(ids, r.ID) {
				dependents = append(dependents, x.Name)
			}
		}
		if len(dependents) > 0 {
			return model.Task{}, fmt.Errorf("资源仍被以下配置使用：%s", strings.Join(dependents, "、"))
		}
	}
	if r.Kind == "site" || r.Kind == "database" {
		i, e := a.Store.Resource(r.Config.String("instanceId"))
		if e != nil {
			return model.Task{}, errors.New("关联实例不存在")
		}
		if !i.Installed() {
			return model.Task{}, errors.New("关联实例尚未完成安装")
		}
		if r.Kind == "site" && !model.IsWebServer(i.Config.String("software")) {
			return model.Task{}, errors.New("网站必须关联受管 Web 服务")
		}
		if r.Kind == "database" && i.Config.String("software") != "mysql" && i.Config.String("software") != "postgresql" {
			return model.Task{}, errors.New("请选择数据库实例")
		}
		p["instance"] = i
	}
	if r.Kind == "backup" {
		if r.Config.Bool("recycleOnly") {
			return model.Task{}, errors.New("回收备份只能从回收站管理")
		}
		target, e := a.Store.Resource(r.Config.String("targetId"))
		if e != nil {
			if action != "restore" || a.Store.Setting("deleted-site:"+r.Config.String("targetId"), &target) != nil || target.Kind != "site" {
				return model.Task{}, errors.New("备份目标不存在")
			}
		}
		if target.Status == "recycled" {
			return model.Task{}, errors.New("备份目标已回收，请使用回收站恢复")
		}
		if target.Kind != "site" && target.Kind != "app" && target.Kind != "database" && !(target.Kind == "instance" && target.Config.String("software") == "redis" && target.Config.String("mode") == "native" && target.Installed()) {
			return model.Task{}, errors.New("仅支持网站、应用、数据库和原生 Redis 备份")
		}
		p["target"] = target
		if target.Kind == "database" {
			inst, e := a.Store.Resource(target.Config.String("instanceId"))
			if e != nil {
				return model.Task{}, e
			}
			p["instance"] = inst
		}
	}
	return a.Store.Enqueue(model.Operation{Name: r.Kind + "." + action, Resource: r, Params: p})
}
func (a *App) runNext(ctx context.Context) {
	a.taskMu.Lock()
	t, op, e := a.Store.Claim()
	taskCtx, cancel := context.WithCancel(ctx)
	if e == nil {
		if a.taskCancels == nil {
			a.taskCancels = map[string]context.CancelFunc{}
		}
		a.taskCancels[t.ID] = cancel
	}
	a.taskMu.Unlock()
	defer func() { cancel(); a.taskMu.Lock(); delete(a.taskCancels, t.ID); a.taskMu.Unlock() }()
	ctx = taskCtx
	if errors.Is(e, sql.ErrNoRows) {
		return
	}
	if e != nil {
		log.Printf("claim task: %v", e)
		return
	}
	if key := op.Params.String("saasEnvironmentJob"); key != "" {
		env := a.saasEnvironment.Load()
		if env == nil || !env.childAuthorized(key, t.ID) {
			_ = a.Store.Finish(t.ID, "cancelled", "SaaS 环境配置授权已失效")
			return
		}
	}
	if op.Name == "ssl.delete" {
		if op.Params == nil {
			op.Params = model.Config{}
		}
		op.Params["taskId"] = t.ID
	}
	a.Store.Event(t.ID, "任务开始："+op.Name)
	logBytes := 0
	truncated := false
	emit := func(line string) {
		if truncated {
			return
		}
		if strings.HasPrefix(line, "[OpsView 日志已截断]") {
			_ = a.Store.Set("task-log-truncated:"+t.ID, true)
		}
		line = security.MaskLog(line, op)
		logBytes += len(line)
		if logBytes > 4<<20 {
			truncated = true
			a.Store.Event(t.ID, "日志达到 4 MiB 上限，后续输出已截断")
			return
		}
		a.Store.Event(t.ID, line)
	}
	defer func() {
		if truncated {
			_ = a.Store.Set("task-log-truncated:"+t.ID, true)
		}
	}()
	if op.Name == "site.saas-prepare" {
		a.runSaaSPreparation(ctx, t, op, emit)
		return
	}
	if op.Name == saasintegration.TargetHandoffDomainRuntimeInstall {
		a.runSaaSTargetDomainRuntime(ctx, t, op, emit)
		return
	}
	if op.Name == saasintegration.TargetHandoffDomainIngressOperation {
		a.runSaaSTargetDomainIngress(ctx, t, op, emit)
		return
	}
	if op.Name == saasintegration.TargetHandoffDomainCertificateOperation {
		a.runSaaSTargetDomainCertificate(ctx, t, op, emit)
		return
	}
	if op.Name == "site.saas-alias-change" {
		a.runSaaSSiteAlias(ctx, t, op, emit)
		return
	}
	if op.Name == "dbadmin.saas-grant-job" || op.Name == "dbadmin.saas-rotate-job" || op.Name == "dbadmin.saas-backup-job" || op.Name == "dbadmin.saas-recycle-job" || op.Name == "dbadmin.saas-restore-job" || op.Name == "dbadmin.saas-purge-job" || op.Name == "dbadmin.saas-migrate-job" || op.Name == "dbadmin.saas-migrate-cleanup-job" {
		a.runSaaSDatabaseMutation(ctx, t, op, emit)
		return
	}
	if op.Name == "site.saas-managed-activate" {
		if op.Params.Bool("saasDomainSwitch") {
			a.runSaaSDomainSwitch(ctx, t, op, emit)
		} else {
			a.runSaaSActivation(ctx, t, op, emit)
		}
		return
	}
	if op.Name == "site.saas-release-reclaim" {
		a.runSaaSReleaseReclaim(ctx, t, op, emit)
		return
	}
	if op.Name == "site.saas-recycle" || op.Name == "site.saas-recover" || op.Name == "site.saas-source-handoff" {
		a.runSaaSSiteLifecycle(ctx, t, op, emit)
		return
	}
	if op.Name == "site.saas-policy-apply" {
		a.runSaaSSitePolicy(ctx, t, op, emit)
		return
	}
	if op.Name == "site.saas-prepared-certificate" || op.Name == "site.saas-certificate-renewal" {
		a.runSaaSCertificate(ctx, t, op, emit)
		return
	}
	if op.Name == "site.certificate" || op.Name == "site.renew" {
		if op.Params.String("certificateId") != "" {
			current, err := a.Store.Resource(op.Resource.ID)
			if err == nil && current.Revision != op.Resource.Revision {
				err = dao.ErrRevision
			}
			if err == nil {
				err = a.checkLibrarySite(ctx, current)
			}
			if err != nil {
				_ = a.Store.Finish(t.ID, "failed", err.Error())
				emit(err.Error())
				return
			}
		}
		managed, err := a.Store.SaaSPreparedTLS(ctx, op.Resource)
		if err != nil || managed {
			if err == nil {
				var result model.Config
				result, err = a.Executor.Execute(ctx, op, emit)
				if err == nil {
					err = a.Store.CompleteSaaSPreparedTLS(ctx, op.Resource, t.ID, result)
				}
			}
			if err != nil {
				const message = "证书操作未确认完成，请核对原任务和停用入口"
				_ = a.Store.Finish(t.ID, "interrupted", message)
				emit(message)
			} else {
				emit("证书已安装，站点保持停用并等待首次发布")
			}
			return
		}
	}

	var data model.Config
	if op.Name == "ssl.issue" && op.Params.String("siteId") != "" {
		_, e = a.CertificateIssueSite(ctx, op.Params.String("siteId"), op.Params.Int("siteRevision"), op.Params.String("domains"))
	}
	if e == nil {
		switch op.Name {
		case "sites.delete":
			op.Params["resultKey"] = t.ID
			data, e = a.deleteSites(ctx, op, emit)
		case "site.provision":
			data, e = a.provisionSite(ctx, op, emit)
		case "schedule.execute":
			data, e = a.executeSchedule(ctx, op, emit)
			if data != nil {
				_ = a.Store.SaveTaskResult(t.ID, data)
			}
		case "panel.backup":
			data, e = a.BackupPanel(ctx)
		default:
			if strings.HasPrefix(op.Name, "panel.archive-") {
				data, e = a.PanelArchive(ctx, op.Params, strings.TrimPrefix(op.Name, "panel.archive-"))
			} else {
				data, e = a.Executor.Execute(ctx, op, emit)
			}
		}
	}
	if e == nil && op.Name == "ssl.scan" {
		a.syncLibraryBindings(ctx, data)
		a.syncCertificateDeletionReceipts(ctx, data)
		delete(data, "deletedCertificates")
		delete(data, "panelCertificateEmail")
		delete(data, "panelCertificateEmailKnown")
		delete(data, "bindings")
	}
	if e == nil && op.Name == "ssl.delete" {
		if data.String("taskId") != t.ID || data["sites"] == nil {
			e = errors.New("证书删除仍待核对，缺少原任务回执")
		} else if e = a.SyncCertificateDeletion(ctx, data); e == nil {
			a.Store.Event(t.ID, "任务完成")
			return
		}
		data = nil
	}
	if data != nil {
		if saveErr := a.Store.SaveTaskResult(t.ID, data); saveErr != nil && op.Name == "sites.delete" {
			e = fmt.Errorf("删除结果保存失败，请核对现场：%w", saveErr)
		}
	}
	if e != nil {
		msg := security.MaskLog(e.Error(), op)
		state := "failed"
		if errors.Is(ctx.Err(), context.Canceled) {
			state = "cancelled"
		}
		_ = a.Store.Finish(t.ID, state, msg)
		if strings.HasPrefix(op.Name, "files.") {
			a.auditFileTask(op, state)
		}
		a.Store.Event(t.ID, "失败："+msg)
		if r, err := a.Store.Resource(op.Resource.ID); err == nil && (strings.HasSuffix(op.Name, ".install") || strings.HasSuffix(op.Name, ".apply") || strings.HasSuffix(op.Name, ".start") || op.Name == "site.provision") {
			if !(r.Kind == "site" && op.Name == "site.apply" && r.Status != "pending" && r.Status != "error") {
				r.Status = "error"
				_ = a.Store.Update(&r)
			}
		}
		return
	}
	replacedCertificate := op.Name == "ssl.edit" && data.Bool("replaced")
	if (replacedCertificate || op.Name == "ssl.renew" || op.Name == "ssl.dns-continue" && data.Bool("renewed")) && data.String("certificateId") != "" {
		result := a.redeployLibraryCertificate(ctx, data.String("certificateId"), emit)
		_ = a.Store.SaveTaskResult(t.ID, result)
		if replacedCertificate {
			failures, _ := result["deploymentFailures"].([]model.Config)
			if len(failures) != 0 || result.String("deploymentError") != "" {
				message := "新证书已保存，部分站点换证未确认。请在证书列表重试部署。"
				_ = a.Store.Finish(t.ID, "failed", message)
				emit(message)
				return
			}
			_ = a.Store.Finish(t.ID, "succeeded", "")
			emit("证书更换完成")
			return
		}
		_ = a.Store.Finish(t.ID, "succeeded", "")
		emit("证书续期完成，请查看各站点部署结果")
		return
	}
	if op.Name == "sites.delete" {
		_ = a.Store.Finish(t.ID, "succeeded", "")
		a.Store.Event(t.ID, "网站删除任务完成")
		return
	}
	if strings.HasPrefix(op.Name, "archive.") || strings.HasPrefix(op.Name, "panel.archive-") || op.Name == "system.panel-region-update" {
		_ = a.Store.SaveTaskResult(t.ID, data)
		_ = a.Store.Finish(t.ID, "succeeded", "")
		a.Store.Event(t.ID, "归档恢复完成")
		return
	}
	if op.Name == "schedule.execute" {
		_ = a.Store.Finish(t.ID, "succeeded", "")
		a.Store.Event(t.ID, "任务完成")
		return
	}
	if strings.HasPrefix(op.Name, "dbadmin.") {
		var resources []model.Resource
		raw, _ := json.Marshal(data["resources"])
		_ = json.Unmarshal(raw, &resources)
		if e = a.Store.ApplyDatabaseResources(resources); e == nil {
			var ids []string
			raw, _ = json.Marshal(data["deletedIds"])
			_ = json.Unmarshal(raw, &ids)
			for _, id := range ids {
				if e = a.Store.Delete(id); e != nil {
					break
				}
			}
		}
		if e != nil {
			_ = a.Store.Finish(t.ID, "failed", "实际操作已完成，元数据写入失败，请同步检查")
			return
		}
		_ = a.Store.Finish(t.ID, "succeeded", "")
		a.Store.Event(t.ID, "任务完成")
		return
	}
	if strings.HasPrefix(op.Name, "files.") {
		if e = a.Store.Set("task-result:"+t.ID, data); e != nil {
			_ = a.Store.Finish(t.ID, "failed", "文件操作完成，但结果保存失败")
			return
		}
		_ = a.Store.Finish(t.ID, "succeeded", "")
		a.auditFileTask(op, "succeeded")
		a.Store.Event(t.ID, "任务完成")
		return
	}
	if linked, ok := data["linkedResources"]; ok {
		raw, _ := json.Marshal(linked)
		var resources []model.Resource
		if json.Unmarshal(raw, &resources) != nil {
			_ = a.Store.Finish(t.ID, "failed", "关联资源记录无效")
			return
		}
		for _, resource := range resources {
			if resource.Kind != "site" && resource.Kind != "instance" {
				continue
			}
			current, er := a.Store.Resource(resource.ID)
			if er != nil {
				_ = a.Store.Finish(t.ID, "failed", "关联记录不存在，请核对实际入口")
				return
			}
			resource.Revision = current.Revision
			if er = a.Store.Update(&resource); er != nil {
				_ = a.Store.Finish(t.ID, "failed", "入口已切换，关联记录更新失败，请核对实际状态")
				return
			}
		}
		delete(data, "linkedResources")
	}
	for _, linkKey := range []string{"linkedFirewall", "linkedDatabase"} {
		if linked, ok := data[linkKey]; ok {
			b, _ := json.Marshal(linked)
			var linkedResource model.Resource
			if json.Unmarshal(b, &linkedResource) == nil && (linkedResource.Kind == "firewall" || linkedResource.Kind == "database") {

				if existing, err := a.Store.Resource(linkedResource.ID); err == nil {
					linkedResource.Revision = existing.Revision
					if err = a.Store.Update(&linkedResource); err != nil {
						_ = a.Store.Finish(t.ID, "failed", "关联资源已创建，面板记录更新失败")
						return
					}
				} else if errors.Is(err, sql.ErrNoRows) {
					if err = a.Store.Create(&linkedResource); err != nil {
						_ = a.Store.Finish(t.ID, "failed", "关联资源已创建，但面板记录失败，请检查实际状态")
						return
					}
				}
			}
		}
	}
	if op.Name == "instance.uninstall" || op.Name == "plugin.uninstall" {
		if err := a.Store.CompleteUninstall(t.ID, op.Resource); err != nil {
			msg := "服务卸载已执行，记录未能清理：" + security.MaskLog(err.Error(), op)
			_ = a.Store.Finish(t.ID, "failed", msg)
			emit(msg)
		}
		return
	}
	r, er := a.Store.Resource(op.Resource.ID)
	// Session changes persist only their explicitly linked instance/site. Cleanup
	// and site-scoped changes must not mark the whole PHP version running or
	// replace its configuration revision with a site's revision.
	if er == nil && op.Name != "instance.rotate-log" && op.Name != "instance.delete-log-archive" && op.Name != "instance.session" {
		if strings.HasSuffix(op.Name, ".delete") || strings.HasSuffix(op.Name, ".uninstall") {
			er = a.Store.Delete(r.ID)
		} else {
			if r.Config == nil {
				r.Config = model.Config{}
			}
			if op.Name == "site.apply" {
				r.Name = op.Resource.Name
				r.Config = op.Resource.Config
			}
			if op.Name == "instance.install" || op.Name == "plugin.install" {
				delete(r.Config, "installationIncomplete")
				r.Config["installedAt"] = dao.Now()
			}
			for k, v := range data {
				r.Config[k] = v
			}
			if op.Name == "instance.switch-version" {
				r.Name = r.Config.String("software") + "-" + r.Config.String("version")
			}
			r.Status = "ready"
			if status, ok := data["runtimeStatus"].(string); ok && (status == "stopped" || status == "expired") {
				r.Status = status
			}
			if strings.HasSuffix(op.Name, ".stop") && op.Params.String("siteId") == "" {
				r.Status = "stopped"
			}
			er = a.Store.Update(&r)
		}
	}
	if er == nil && op.Name == "site.apply" && !op.Params.Bool("syncCertificateEmail") {
		_ = a.Store.Set("site-draft:"+r.ID, nil)
	}
	if er != nil && !errors.Is(er, sql.ErrNoRows) {
		_ = a.Store.Finish(t.ID, "failed", "操作已执行，但记录更新失败："+er.Error())
		return
	}
	_ = a.Store.Finish(t.ID, "succeeded", "")
	a.Store.Event(t.ID, "任务完成")
	if op.Name == "ssl.scan" {
		a.queueCaddyRenewalDeployments(ctx)
	}
}

func (a *App) auditFileTask(op model.Operation, result string) {
	paths := []string{}
	if path := op.Params.String("path"); path != "" {
		paths = append(paths, path)
	}
	if batch, ok := op.Params["paths"].([]any); ok {
		for _, v := range batch {
			if path, ok := v.(string); ok {
				paths = append(paths, path)
			}
		}
	}
	if len(paths) == 0 {
		paths = []string{""}
	}
	for _, path := range paths {
		a.Store.Audit(op.Name+":"+result+":"+path, "files-host", "task")
	}
}

func (a *App) queueFirewallCountryUpdate() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	status, err := a.Executor.Execute(ctx, model.Operation{Name: "system.firewall-admin-country-status"}, func(string) {})
	if err != nil || !status.Bool("due") {
		return
	}
	_, _ = a.Store.Enqueue(model.Operation{Name: "system.firewall-admin-region-update", Resource: model.Resource{ID: "system-security", Kind: "system", Name: "地区数据自动更新"}, Params: model.Config{}})
}

// Resolve fresh settings when the timer fires; paused or deleted schedules cannot
// dispatch stale work. The target's existing queue lock prevents overlapping runs.
func (a *App) QueueSchedule(id string, automatic bool) (model.Task, error) {
	r, err := a.Store.Resource(id)
	if err != nil || r.Kind != "schedule" {
		return model.Task{}, errors.New("计划任务不存在")
	}
	if automatic && !r.Config.Bool("enabled") {
		return model.Task{}, errors.New("计划任务已暂停")
	}
	if err = Validate(r); err != nil {
		return model.Task{}, err
	}
	if (r.Config.String("operation") == "shell" || r.Config.String("operation") == "python") && r.Config.String("user") == "root" && r.Config.String("rootApproval") != scheduling.Digest(r.Config) {
		return model.Task{}, errors.New("root 任务需要重新确认管理员身份")
	}
	if (r.Config.String("operation") != "backup" && r.Config.String("operation") != "renew") || len(scheduling.TargetIDs(r.Config)) > 1 || (r.Config.String("operation") == "renew" && r.Config.String("targetId") == "panel") {
		return a.Store.Enqueue(model.Operation{Name: "schedule.execute", Resource: r, Params: model.Config{"scheduleId": r.ID}})
	}
	target, err := a.Store.Resource(r.Config.String("targetId"))
	if err != nil {
		return model.Task{}, errors.New("计划目标不存在")
	}
	if (r.Config.String("operation") == "backup" && target.Kind != "backup") || (r.Config.String("operation") == "renew" && target.Kind != "site") {
		return model.Task{}, errors.New("计划类型与目标不匹配")
	}
	return a.Queue(target, r.Config.String("operation"), model.Config{"scheduleId": r.ID})
}
