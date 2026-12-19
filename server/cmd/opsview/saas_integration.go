package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"opsview/internal/logic"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
	"opsview/internal/version"
	"path/filepath"
	"runtime"
	"time"
)

func startSaaSIntegration(app *logic.App, cfg saasintegration.Config, panelData string) (*saasintegration.Listener, func(), error) {
	cfg.InboxParent = panelData
	cfg.Project = projectHandler(app.Store)
	cfg.IsSiteDetached = app.Store.IsSaaSSiteDetached
	cfg.AuditRelease = func(action, site, request, principal, ip string) {
		app.Store.Audit("saas.release."+action, site, ip)
		log.Printf("SaaS 发布包 action=%s site=%s request=%s principal=%s", action, site, request, principal)
	}
	cfg.Describe = func(ctx context.Context, mysqlIDs []string) (saasintegration.Node, error) {
		report := saasintegration.Node{OpsViewVersion: version.Current}
		allowed := make(map[string]bool, len(mysqlIDs))
		for _, id := range mysqlIDs {
			allowed[id] = true
		}
		rows, err := app.Store.DB.QueryContext(ctx, "SELECT id FROM resources WHERE kind='instance' ORDER BY id LIMIT 513")
		if err != nil {
			return report, err
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return report, err
			}
			ids = append(ids, id)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return report, err
		}
		if len(ids) > 512 {
			return report, errors.New("instance inventory exceeds discovery budget")
		}
		webCount := 0
		for _, id := range ids {
			if err := ctx.Err(); err != nil {
				return report, err
			}
			instance, err := app.Store.Resource(id)
			if err != nil || instance.Kind != "instance" {
				return report, errors.New("instance inventory changed during discovery")
			}
			summary := saasintegration.Instance{ID: instance.ID, Status: instance.Status, Revision: instance.Revision}
			engine := instance.Config.String("software")
			switch engine {
			case "nginx", "caddy":
				webCount++
				if instance.Config.String("mode") == "native" {
					report.WebServer, report.WebServerID = engine, summary.ID
					report.WebServerRevision, report.WebServerStatus = summary.Revision, summary.Status
					if engine == "nginx" {
						report.Nginx = &summary
					}
				}
			case "mysql":
				if allowed[instance.ID] {
					report.MySQL = append(report.MySQL, summary)
				}
			}
		}
		if webCount != 1 {
			report.Nginx = nil
			report.WebServer, report.WebServerID, report.WebServerStatus = "", "", ""
			report.WebServerRevision = 0
		}
		report.DiskAvailable = saasintegration.AvailableDisk(app.Root)
		return report, nil
	}
	cfg.CheckWebServerRuntime = func(ctx context.Context, engine string, web saasintegration.Instance) string {
		inst, err := app.Store.ResourceContext(ctx, web.ID)
		if err != nil || inst.Revision != web.Revision || inst.Kind != "instance" ||
			inst.Config.String("software") != engine || inst.Config.String("mode") != "native" {
			return "unavailable"
		}
		result, err := app.Executor.Execute(ctx, model.Operation{Name: "instance.saas-web-server-runtime", Resource: inst}, func(string) {})
		if err != nil {
			return "unavailable"
		}
		return result.String("state")
	}
	cfg.ReadManagedSite = func(ctx context.Context, id string) (*saasintegration.ManagedSite, error) {
		return logic.ReadSaaSManagedSite(ctx, app.Store, id, cfg.EnableSiteEdit)
	}
	cfg.CheckManagedSite = func(ctx context.Context, id string) (*saasintegration.ManagedSiteHealth, error) {
		return logic.CheckSaaSManagedHealth(ctx, app.Store, app.Executor, id)
	}
	if cfg.EnableSiteDiagnostics {
		cfg.ReadSiteOperations = app.Store.SaaSSiteOperations
	}
	cfg.CheckPreflight = func(ctx context.Context, in saasintegration.PreflightInput) (out saasintegration.SitePreflight, err error) {
		if runtime.GOOS != "linux" {
			out.Blocker = "LINUX_REQUIRED"
			return
		}
		inventory, err := cfg.Describe(ctx, nil)
		if err != nil {
			return out, err
		}
		out.WebServer, out.WebServerID, out.WebServerRevision = inventory.WebServer, inventory.WebServerID, inventory.WebServerRevision
		notReady := "NGINX_NOT_READY"
		if inventory.WebServer == "caddy" {
			notReady = "WEB_SERVER_NOT_READY"
		}
		if inventory.WebServerID == "" {
			out.Blocker = notReady
			return
		}
		inst, err := app.Store.ResourceContext(ctx, inventory.WebServerID)
		if err != nil {
			return out, err
		}
		if inst.Revision != inventory.WebServerRevision || inst.Config.String("software") != inventory.WebServer ||
			inst.Config.Bool("installationIncomplete") || in.RequireNativeHTTPS && inst.Config.Int("port") != 80 ||
			(inst.Status != "ready" && inst.Status != "running") {
			out.Blocker = notReady
			return
		}
		if inventory.Nginx != nil {
			out.Nginx, out.NginxRevision = inst.ID, inst.Revision
		}
		stagingDisk := saasintegration.AvailableDisk(cfg.InboxParent)
		if stagingDisk == nil || *stagingDisk < uint64(128<<20)+2*uint64(in.Bytes) ||
			inventory.DiskAvailable == nil || *inventory.DiskAvailable < uint64(128<<20)+2*uint64(in.Bytes) {
			out.Blocker = "DISK_INSUFFICIENT"
			return
		}
		sites, err := app.Store.Resources("site")
		if err != nil {
			return out, err
		}
		for _, site := range sites {
			hit, valid := logic.SaaSAuthorityTaken(site.Config, inst.Config.Int("port"), in.Domain)
			if !valid {
				out.Blocker = "SITE_INVENTORY_UNCERTAIN"
				return
			}
			if hit {
				out.Blocker = "DOMAIN_CONFLICT"
				return
			}
		}
		result, err := app.Executor.Execute(ctx, model.Operation{
			Name: "instance.saas-preflight", Resource: inst,
			Params: model.Config{"domain": in.Domain, "requireNativeHTTPS": in.RequireNativeHTTPS},
		}, func(string) {})
		if err != nil {
			out.Blocker = "EXECUTOR_UNAVAILABLE"
			return out, nil
		}
		out.Blocker = result.String("blocker")
		return
	}

	if cfg.TestIngress != nil {
		canonical, err := filepath.Abs(panelData)
		if err != nil {
			return nil, nil, err
		}
		cfg.ChangeLocalRelease = func(ctx context.Context, in saasintegration.LocalChange) (saasintegration.LocalActivation, error) {
			inst, err := app.Store.Resource(cfg.TestIngress.Nginx)
			if err != nil || inst.Kind != "instance" || inst.Config.String("software") != "nginx" || inst.Config.String("mode") != "native" {
				return saasintegration.LocalActivation{State: "blocked"}, nil
			}
			result, err := app.Executor.Execute(ctx, model.Operation{Name: "instance.saas-local-release", Resource: inst, Params: model.Config{
				"action": in.Action, "node": in.Node, "principal": in.Principal, "site": in.Site, "request": in.Request,
				"expected": in.Expected, "upload": in.Upload, "manifest": in.Manifest, "rollback": in.Rollback,
				"panel_dir": canonical, "port": cfg.TestIngress.Port,
			}}, func(string) {})
			return saasintegration.LocalActivation{State: result.String("state"), Revision: result.String("revision"), Manifest: result.String("manifest_sha256"), Active: result.String("active_revision")}, err
		}
	}

	provision := &logic.SaaSProvision{Store: app.Store, Executor: app.Executor, CheckLocal: cfg.CheckPreflight, DomainAddresses: cfg.IngressAddresses}
	cfg.Provision = provision
	if cfg.EnableHandoffDomainPreflight {
		cfg.CheckHandoffDomains = provision.CheckHandoffDomains
	}
	if cfg.EnableHandoffDomainReservation {
		cfg.HandoffDomainReservation = provision
	}
	if cfg.EnableHandoffDomainPreparation {
		cfg.HandoffDomainPreparation = provision
	}
	if cfg.EnableHandoffDomainCertificate {
		cfg.HandoffDomainCertificate = provision
	}
	if cfg.EnableCandidate && runtime.GOOS == "linux" {
		canonical, err := filepath.Abs(panelData)
		if err != nil {
			return nil, nil, err
		}
		cfg.CheckCandidate = func(ctx context.Context, in saasintegration.CandidateInput) (saasintegration.CandidateReceipt, error) {
			return logic.CheckSaaSCandidate(ctx, app.Store, app.Executor, canonical, in)
		}
	}
	if cfg.EnableActivation {
		if runtime.GOOS != "linux" || app.Executor == nil {
			return nil, nil, errors.New("SaaS managed activation requires the Linux executor")
		}
		activation := &logic.SaaSActivation{App: app}
		cfg.Activation = activation
		if _, err := saasruntime.ReadSiteEngineKey(); err == nil {
			cfg.SiteEngineArchitecture = runtime.GOARCH
			cfg.SiteBuild, _ = app.Executor.(saasintegration.SiteBuildTransport)
		}
		if cfg.EnableSiteTargetHandoff {
			if _, ok := app.Executor.(logic.SaaSTargetHandoffTransport); !ok {
				return nil, nil, errors.New("SaaS target handoff requires the Linux Unix executor")
			}
			cfg.SiteTargetHandoff = &logic.SaaSTargetHandoff{App: app}
		}
		if cfg.EnableReleaseRetire {
			cfg.ReleaseRetire = activation
		}
		if cfg.EnableReleaseReclaim {
			cfg.ReleaseReclaim = activation
		}
		if cfg.EnableDomainPreflight {
			cfg.CheckDomainChange = activation.CheckDomainChange
		}
		if cfg.EnableDomainSwitch {
			cfg.DomainSwitch = activation
		}
		if cfg.EnableSiteAlias {
			cfg.SiteAlias = activation
		}
	}
	if cfg.EnablePreparedCertificates {
		if runtime.GOOS != "linux" || app.Executor == nil {
			return nil, nil, errors.New("SaaS prepared certificate issuance requires the Linux executor")
		}
		cfg.PreparedCertificates = &logic.SaaSPreparedCertificates{App: app}
	}

	if cfg.EnableSitePolicy {
		sitePolicy := &logic.SaaSSitePolicy{App: app}
		cfg.SitePolicy = sitePolicy
		if cfg.EnableSiteRecyclePreflight {
			cfg.CheckSiteRecycle = sitePolicy.CheckRecycle
		}
	}

	if cfg.EnableSiteLifecycle {
		lifecycle := &logic.SaaSSiteLifecycle{App: app}
		cfg.SiteLifecycle = lifecycle
		if cfg.EnableSiteSourceHandoff {
			if _, ok := app.Executor.(logic.SaaSSourceHandoffTransport); runtime.GOOS != "linux" || !ok {
				return nil, nil, errors.New("SaaS source handoff requires the Linux Unix executor")
			}
			cfg.SiteSourceHandoff = lifecycle
			if cfg.EnableSiteSourceRetirement {
				cfg.SiteSourceRetirement = lifecycle
			}
		}
	}
	if cfg.EnableSiteDetach {
		cfg.SiteDetach = &logic.SaaSSiteDetach{App: app}
	}

	if cfg.EnableCertificateRenewal {
		if runtime.GOOS != "linux" || app.Executor == nil {
			return nil, nil, errors.New("SaaS certificate renewal requires the Linux executor")
		}
		cfg.RenewCertificates = &logic.SaaSPreparedCertificates{App: app, Renew: true}
	}

	if cfg.EnableCertificateImport {
		if runtime.GOOS != "linux" || app.Executor == nil {
			return nil, nil, errors.New("SaaS certificate import requires the Linux executor")
		}
		cfg.ImportCertificates = &logic.SaaSPreparedCertificates{App: app, Import: true}
	}

	if cfg.EnableDatabaseRead {
		if runtime.GOOS != "linux" || app.Executor == nil {
			return nil, nil, errors.New("SaaS database read requires the Linux executor")
		}
		cfg.ReadDedicatedDatabase = app.ReadSaaSDedicatedDatabase
	}

	if cfg.EnableDatabaseGrants {
		cfg.DatabaseGrant = app.Store.SaaSDedicatedDatabaseGrant
	}

	if cfg.EnableDatabaseRotation {
		cfg.DatabaseRotation = app.Store.SaaSDedicatedDatabaseRotation
	}

	if cfg.EnableDatabaseBackup {
		cfg.DatabaseBackup = app.Store.SaaSDedicatedDatabaseBackup
	}
	if cfg.EnableDatabaseRecycle {
		cfg.DatabaseRecyclePreflight = app.PreflightSaaSDatabaseRecycle
		cfg.DatabaseRecycle = app.Store.SaaSDedicatedDatabaseRecycle
	}
	if cfg.EnableDatabaseMigrationCleanup {
		cfg.DatabaseMigrationCleanup, cfg.DatabaseMigrationCleanupPreflight = app.Store.SaaSDedicatedDatabaseMigrationCleanup, app.PreflightSaaSDatabaseMigrationCleanup
	}
	if cfg.EnableDatabaseMigration {
		cfg.DatabaseMigration, cfg.DatabaseMigrationPreflight = app.Store.SaaSDedicatedDatabaseMigration, app.PreflightSaaSDatabaseMigration
	}
	if cfg.EnableDatabasePurge {
		cfg.DatabasePurge, cfg.DatabasePurgePreflight = app.Store.SaaSDedicatedDatabasePurge, app.PreflightSaaSDatabasePurge
	}
	if cfg.EnableDatabaseRestore {
		cfg.DatabaseRestore = app.Store.SaaSDedicatedDatabaseRestore
	}
	if cfg.EnableDatabaseNotes {
		cfg.DatabaseNote = app.Store.SaaSDedicatedDatabaseNote
	}

	listener, err := saasintegration.Open(cfg)
	if err != nil {
		return nil, nil, err
	}
	if cfg.EnableProvision {
		contact := ""
		if cfg.EnableHandoffDomainCertificate {
			contact = cfg.ACMEContact
		}
		app.SetSaaSProvisionDomainCertificateOptions(cfg.Allowlist, cfg.EnableMySQLMessages, cfg.EnableSiteMySQLTargetHandoff, cfg.EnableHandoffDomainPreparation, contact, cfg.IngressAddresses...)
	}
	if cfg.EnableActivation {
		app.SetSaaSActivationPolicy(cfg.Allowlist, cfg.IngressAddresses, cfg.EnableSiteTargetHandoff, cfg.EnableSiteMySQLTargetHandoff)
	}
	if cfg.EnableReleaseReclaim {
		app.SetSaaSReleaseReclaim(cfg.Allowlist, cfg.IngressAddresses)
	}
	if cfg.EnableDomainSwitch {
		app.SetSaaSDomainSwitchPolicy(cfg.Allowlist, cfg.ACMEContact, cfg.IngressAddresses)
	}
	if cfg.EnableSiteAlias {
		app.SetSaaSSiteAliasPolicy(cfg.Allowlist, cfg.ACMEContact, cfg.IngressAddresses)
	}
	if cfg.EnablePreparedCertificates {
		app.SetSaaSCertificatePolicy(cfg.Allowlist, cfg.ACMEContact, cfg.IngressAddresses)
	}
	if cfg.EnableSitePolicy {
		app.SetSaaSSitePolicy(cfg.Allowlist, cfg.IngressAddresses, cfg.EnableSiteEdit)
	}
	if cfg.EnableSiteLifecycle {
		app.SetSaaSSiteLifecycle(cfg.Allowlist, cfg.IngressAddresses)
		if cfg.EnableSiteSourceHandoff {
			app.SetSaaSSiteSourceHandoff(cfg.Allowlist, cfg.IngressAddresses, cfg.EnableSiteMySQLSourceHandoff, cfg.EnableSiteSourceDomainSeal)
		}
	}

	if cfg.EnableCertificateRenewal {
		app.SetSaaSRenewCertificatePolicy(cfg.Allowlist, cfg.ACMEContact, cfg.IngressAddresses, cfg.EnableAutomaticRenewal)
	}
	if cfg.EnableCertificateImport {
		app.SetSaaSImportCertificatePolicy(cfg.Allowlist, cfg.IngressAddresses)
	}
	if cfg.EnableDatabaseGrants {
		app.SetSaaSDatabaseGrantPolicy(cfg.Allowlist)
	}
	if cfg.EnableDatabaseRotation {
		app.SetSaaSDatabaseRotationPolicy(cfg.Allowlist)
	}
	if cfg.EnableDatabaseBackup {
		app.SetSaaSDatabaseBackupPolicy(cfg.Allowlist)
	}
	if cfg.EnableDatabaseRecycle {
		app.SetSaaSDatabaseRecyclePolicy(cfg.Allowlist, cfg.IngressAddresses)
	}
	if cfg.EnableDatabaseMigrationCleanup {
		app.SetSaaSDatabaseMigrationCleanupPolicy(cfg.Allowlist, cfg.IngressAddresses)
	}
	if cfg.EnableDatabaseMigration {
		app.SetSaaSDatabaseMigrationPolicy(cfg.Allowlist, cfg.IngressAddresses)
	}
	if cfg.EnableDatabasePurge {
		app.SetSaaSDatabasePurgePolicy(cfg.Allowlist, cfg.IngressAddresses)
	}
	if cfg.EnableDatabaseRestore {
		app.SetSaaSDatabaseRestorePolicy(cfg.Allowlist, cfg.IngressAddresses)
	}
	go func() {
		if err := listener.Run(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("SaaS integration listener stopped: %v", err)
		}
	}()
	return listener, func() {
		if cfg.EnableProvision {
			app.SetSaaSProvisionPolicy("")
		}
		if cfg.EnablePreparedCertificates {
			app.SetSaaSCertificatePolicy("", "", nil)
		}
		if cfg.EnableActivation {
			app.SetSaaSActivationPolicy("", nil)
		}
		if cfg.EnableReleaseReclaim {
			app.SetSaaSReleaseReclaim("", nil)
		}
		if cfg.EnableDomainSwitch {
			app.SetSaaSDomainSwitchPolicy("", "", nil)
		}
		if cfg.EnableSiteAlias {
			app.SetSaaSSiteAliasPolicy("", "", nil)
		}
		if cfg.EnableSitePolicy {
			app.SetSaaSSitePolicy("", nil, false)
		}
		if cfg.EnableSiteLifecycle {
			app.SetSaaSSiteSourceHandoff("", nil, false, false)
			app.SetSaaSSiteLifecycle("", nil)
		}

		if cfg.EnableCertificateRenewal {
			app.SetSaaSRenewCertificatePolicy("", "", nil, false)
		}
		if cfg.EnableCertificateImport {
			app.SetSaaSImportCertificatePolicy("", nil)
		}
		if cfg.EnableDatabaseGrants {
			app.SetSaaSDatabaseGrantPolicy("")
		}
		if cfg.EnableDatabaseRotation {
			app.SetSaaSDatabaseRotationPolicy("")
		}
		if cfg.EnableDatabaseBackup {
			app.SetSaaSDatabaseBackupPolicy("")
		}
		if cfg.EnableDatabaseRecycle {
			app.SetSaaSDatabaseRecyclePolicy("", nil)
		}
		if cfg.EnableDatabaseMigrationCleanup {
			app.SetSaaSDatabaseMigrationCleanupPolicy("", nil)
		}
		if cfg.EnableDatabaseMigration {
			app.SetSaaSDatabaseMigrationPolicy("", nil)
		}
		if cfg.EnableDatabasePurge {
			app.SetSaaSDatabasePurgePolicy("", nil)
		}
		if cfg.EnableDatabaseRestore {
			app.SetSaaSDatabaseRestorePolicy("", nil)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		_ = listener.Shutdown(ctx)
	}, nil
}
