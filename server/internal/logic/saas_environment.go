package logic

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/netip"
	"opsview/internal/catalog"
	"opsview/internal/dao"
	"opsview/internal/model"
	"opsview/internal/preferences"
	"opsview/internal/saasintegration"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

type SaaSEnvironment struct {
	App        *App
	Enrollment *saasintegration.Enrollment
	Data       string
	mu         sync.Mutex
}

type environmentJob struct {
	saasintegration.EnvironmentReceipt
	Identity       saasintegration.EnvironmentIdentity
	Input          saasintegration.EnvironmentInput
	Digest         string
	Child          string
	ProbeAttempts  int
	ProbeBusySince *time.Time
}

const environmentProbeBusy = "ENVIRONMENT_PROBE_BUSY"

type environmentInventory struct {
	web model.Resource
}

func environmentKey(identity saasintegration.EnvironmentIdentity) string {
	return "saas-environment:" + identity.Binding + ":" + identity.Principal
}

func (j environmentJob) key() string    { return environmentKey(j.Identity) + ":" + j.Request }
func (j environmentJob) latest() string { return environmentKey(j.Identity) + ":latest" }

func (e *SaaSEnvironment) inspect(ctx context.Context, id saasintegration.EnvironmentIdentity) (saasintegration.EnvironmentStatus, environmentInventory, error) {
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	out := saasintegration.EnvironmentStatus{Checks: []saasintegration.EnvironmentCheck{}}
	found := environmentInventory{}
	allowed, ingress, node, err := e.Enrollment.EnvironmentAccess(id)
	if err != nil {
		return out, found, err
	}
	out.Allowed = allowed
	check := func(item, state, code, detail string) {
		out.Checks = append(out.Checks, saasintegration.EnvironmentCheck{Item: item, State: state, Code: code, Detail: detail})
	}

	rows, err := e.App.Store.Resources("instance")
	if err != nil {
		return out, found, err
	}
	var webCount int
	for _, r := range rows {
		switch r.Config.String("software") {
		case "nginx", "caddy":
			webCount++
			found.web = r
		}
	}

	var probe model.Config
	var probeErr error
	if runtime.GOOS == "linux" {
		probe, probeErr = e.App.Executor.Execute(ctx, model.Operation{Name: "system.saas-environment", Resource: found.web}, func(string) {})
		if probeErr == nil && webCount <= 1 && id.Principal != "" && probe.Bool("projectAPI") {
			out.WebServer = "nginx"
			out.Ready = allowed
			out.ManagedProject = true
			for _, item := range []struct{ key, name, detail string }{{"nginx", "web", "Nginx"}, {"systemd", "deployment", "systemd"}, {"runtime", "deployment", "Project API"}, {"https", "ssl", "HTTPS"}} {
				if probe.Bool(item.key) {
					check(item.name, "ready", "", item.detail)
				} else {
					out.Ready = false
					check(item.name, "blocked", "SITE_RUNTIME_NOT_READY", item.detail)
				}
			}
			return out, found, nil
		}
	}
	if webCount > 1 {
		check("web", "blocked", "WEB_SERVER_MULTIPLE", "")
	} else if found.web.ID != "" {
		r := found.web
		out.WebServer = r.Config.String("software")
		detail := r.Name
		switch {
		case r.Status == "uninstalled" || r.Config.Bool("retainedData"):
			check("web", "blocked", "WEB_SERVER_RETAINED", detail)
		case r.Config.String("mode") != "native" || r.Config.Int("port") != 80:
			check("web", "blocked", "WEB_SERVER_INCOMPATIBLE", detail)
		case !r.Installed():
			entry, ok := catalog.Find(r.Config.String("catalogId"))
			if !ok || environmentMethod(entry) == "" {
				check("web", "blocked", "WEB_SERVER_RECIPE_MISSING", detail)
			} else {
				check("web", "pending", "WEB_SERVER_INSTALL_REQUIRED", detail)
			}
		default:
			result, probeErr := e.App.Executor.Execute(ctx, model.Operation{Name: "instance.saas-web-server-runtime", Resource: r}, func(string) {})
			switch {
			case probeErr != nil:
				check("web", "error", "WEB_SERVER_PROBE_FAILED", detail)
			case result.String("state") == "busy":
				check("web", "pending", environmentProbeBusy, detail)
			case result.String("state") == "ready":
				check("web", "ready", "", detail)
			case result.String("state") == "module_missing":
				check("web", "blocked", "NGINX_AUTH_REQUEST_REQUIRED", detail)
			case result.String("state") == "configuration_invalid":
				check("web", "blocked", "WEB_SERVER_CONFIG_INVALID", detail)
			case r.Status == "stopped" && result.String("state") == "unavailable":
				check("web", "pending", "WEB_SERVER_STOPPED", detail)
			default:
				check("web", "blocked", "WEB_SERVER_NOT_READY", detail)
			}
		}
	} else {
		for _, name := range []string{"nginx", "caddy"} {
			if entry, ok := environmentEntry(name); ok {
				out.WebOptions = append(out.WebOptions, saasintegration.EnvironmentOption{ID: name, Name: name, Version: entry.Version, Method: environmentMethod(entry)})
			}
		}
		if len(out.WebOptions) == 0 {
			check("web", "blocked", "WEB_SERVER_RECIPE_MISSING", "")
		} else {
			check("web", "pending", "WEB_SERVER_INSTALL_REQUIRED", "")
		}
	}

	var panel model.Config
	err = e.App.Store.Setting("panel", &panel)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return out, found, err
	}
	out.HasEmail = validEnvironmentEmail(panel.String("certificateEmail"))
	err = e.App.Store.Setting(SaaSACMETermsSetting, &out.TermsAccepted)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return out, found, err
	}
	if out.HasEmail && out.TermsAccepted {
		check("ssl", "ready", "", "")
	} else {
		check("ssl", "pending", "ACME_CONFIGURATION_REQUIRED", "")
	}
	if len(ingress) == 0 {
		check("ingress", "blocked", "INGRESS_ADDRESS_REQUIRED", "")
	} else {
		valid := true
		for _, raw := range ingress {
			ip, parseErr := netip.ParseAddr(raw)
			valid = valid && parseErr == nil && saasintegration.ValidIngressAddress(ip)
		}
		if valid {
			check("ingress", "ready", "", strings.Join(ingress, "、"))
		} else {
			check("ingress", "blocked", "INGRESS_ADDRESS_REQUIRED", "")
		}
	}

	if runtime.GOOS != "linux" {
		check("deployment", "blocked", "LINUX_REQUIRED", "")
	} else {
		available := saasintegration.AvailableDisk(e.App.Root)
		staging := saasintegration.AvailableDisk(e.Data)
		installDiskLow := available != nil && *available < model.NativeInstallMinFreeBytes
		webNeedsInstall := slices.ContainsFunc(out.Checks, func(c saasintegration.EnvironmentCheck) bool {
			return c.Item == "web" && c.Code == "WEB_SERVER_INSTALL_REQUIRED"
		})
		switch {
		case probeErr != nil:
			check("deployment", "error", "EXECUTOR_UNAVAILABLE", "")
		case probe.Bool("busy"):
			check("deployment", "pending", environmentProbeBusy, "")
		case !probe.Bool("runtime"):
			check("deployment", "blocked", "SITE_RUNTIME_NOT_READY", "")
		case available == nil || *available < 128<<20 || staging == nil || *staging < 128<<20:
			check("deployment", "blocked", "DISK_INSUFFICIENT", "")
		case probe.String("80") == "occupied":
			check("deployment", "blocked", "HTTP_PORT_OCCUPIED", "")
		case probe.String("443") == "occupied":
			check("deployment", "blocked", "HTTPS_PORT_OCCUPIED", "")
		case installDiskLow && webNeedsInstall:
			check("deployment", "blocked", "NATIVE_INSTALL_DISK_INSUFFICIENT", "")
		case hasEnvironmentCheck(out, "web") && probe.String("80") != "managed":
			check("deployment", "error", "HTTP_LISTENER_UNVERIFIED", "")
		default:
			check("deployment", "ready", "", "")
		}
	}

	if runtime.GOOS == "linux" {
		result, probeErr := e.App.Executor.Execute(ctx, model.Operation{
			Name:   "system.saas-public-relay",
			Params: model.Config{"saasNode": node, "saasPrincipal": id.Principal, "saasSite": id.Principal},
		}, func(string) {})
		if probeErr != nil || result.String("blocker") != "" {
			check("relay", "pending", "PLATFORM_RELAY_NOT_READY", "")
		} else {
			check("relay", "ready", "", "")
		}
	}
	out.Ready = !slices.ContainsFunc(out.Checks, func(c saasintegration.EnvironmentCheck) bool { return c.State != "ready" })
	var latest string
	if e.App.Store.Setting(environmentKey(id)+":latest", &latest) == nil {
		var job environmentJob
		if err := e.App.Store.Setting(latest, &job); err == nil && job.Identity == id {
			out.Receipt = &job.EnvironmentReceipt
			if job.State == "queued" || job.State == "running" {
				out.Ready = false
			}
		}
	}
	return out, found, nil
}

func (e *SaaSEnvironment) EnvironmentStatus(ctx context.Context, id saasintegration.EnvironmentIdentity) (saasintegration.EnvironmentStatus, error) {
	status, _, err := e.inspect(ctx, id)
	return status, err
}

func (e *SaaSEnvironment) EnvironmentRequest(ctx context.Context, id saasintegration.EnvironmentIdentity, request string, in *saasintegration.EnvironmentInput) (saasintegration.EnvironmentReceipt, error) {
	var receipt saasintegration.EnvironmentReceipt
	allowed, _, _, err := e.Enrollment.EnvironmentAccess(id)
	if err != nil {
		return receipt, err
	}
	// Receipt polling reads the stored snapshot while the worker probes instances.
	if in != nil {
		e.mu.Lock()
		defer e.mu.Unlock()
	}
	job := environmentJob{EnvironmentReceipt: saasintegration.EnvironmentReceipt{Request: request, State: "queued", Phase: "web"}, Identity: id}
	var existing environmentJob
	err = e.App.Store.Setting(job.key(), &existing)
	if err == nil {
		if existing.Identity != id || in != nil && existing.Digest != environmentDigest(*in) {
			return receipt, saasintegration.ErrEnvironmentConflict
		}
		return existing.EnvironmentReceipt, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return receipt, err
	}
	if in == nil {
		return receipt, saasintegration.ErrEnvironmentMissing
	}
	if !allowed {
		return receipt, saasintegration.ErrEnvironmentDenied
	}
	var active string
	err = e.App.Store.Setting(dao.SaaSEnvironmentActive, &active)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return receipt, err
	}
	if active != "" {
		// Record the outcome against this request without replacing the active job.
		// A retry after the active job has finished must return the same refusal.
		job.State, job.Code, job.Digest = "failed", "ENVIRONMENT_ALREADY_RUNNING", environmentDigest(*in)
		if err := e.Enrollment.WithEnvironmentAuthorization(id, func() error { return e.App.Store.Set(job.key(), job) }); err != nil {
			return receipt, err
		}
		return job.EnvironmentReceipt, nil
	}
	status, _, err := e.inspect(ctx, id)
	if err != nil {
		return receipt, err
	}
	if !validEnvironmentInput(status, *in) {
		return receipt, saasintegration.ErrEnvironmentBlocked
	}
	if status.Ready {
		job.Phase = "verify"
	}
	job.Input, job.Digest = *in, environmentDigest(*in)
	if err := e.Enrollment.WithEnvironmentAuthorization(id, func() error {
		return e.App.Store.SaveSaaSEnvironmentJob(job.key(), job, job.latest(), job.key(), "saas.environment.queue", id.Binding)
	}); err != nil {
		return receipt, err
	}
	return job.EnvironmentReceipt, nil
}

func environmentDigest(in saasintegration.EnvironmentInput) string {
	raw, _ := json.Marshal(in)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func validEnvironmentEmail(email string) bool {
	return preferences.ValidCertificateEmail(email) && saasintegration.ValidACMEContact(email)
}

func validEnvironmentInput(status saasintegration.EnvironmentStatus, in saasintegration.EnvironmentInput) bool {
	if !status.Allowed || slices.ContainsFunc(status.Checks, func(c saasintegration.EnvironmentCheck) bool {
		return c.State == "blocked" || c.State == "error" || c.Code == environmentProbeBusy
	}) {
		return false
	}
	if status.Ready {
		return status.Receipt != nil && status.Receipt.State == "failed" &&
			in.Email == "" && (in.WebServer == "" || in.WebServer == status.WebServer) &&
			!in.AcceptTerms && in.LegacyMySQL == ""
	}
	if status.HasEmail && in.Email != "" || !status.HasEmail && !validEnvironmentEmail(in.Email) || !status.TermsAccepted && !in.AcceptTerms {
		return false
	}
	if in.WebServer != "" && in.WebServer != status.WebServer && !slices.ContainsFunc(status.WebOptions, func(o saasintegration.EnvironmentOption) bool { return o.ID == in.WebServer }) ||
		status.WebServer == "" && in.WebServer == "" {
		return false
	}
	return in.LegacyMySQL == ""
}

func (e *SaaSEnvironment) Run(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if err := e.advance(ctx); err != nil && !errors.Is(err, sql.ErrNoRows) && ctx.Err() == nil {
				log.Print("无法更新 SaaS 环境配置任务")
			}
		}
	}
}

func (e *SaaSEnvironment) advance(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	var active string
	if err := e.App.Store.Setting(dao.SaaSEnvironmentActive, &active); err != nil || active == "" {
		return err
	}
	var job environmentJob
	if err := e.App.Store.Setting(active, &job); err != nil {
		return err
	}
	save := func(code string) error {
		next, action := active, ""
		if code != "" {
			job.State, job.Code, job.Input.Email = "failed", code, ""
			next, action = "", "saas.environment.failed"
		} else if job.State == "succeeded" {
			job.Input.Email = ""
			next, action = "", "saas.environment.succeeded"
		}
		return e.App.Store.SaveSaaSEnvironmentJob(active, job, job.latest(), next, action, job.Identity.Binding)
	}
	if job.Child != "" {
		task, err := e.App.Store.Task(job.Child)
		if err != nil {
			return err
		}
		if task.State == "queued" || task.State == "running" {
			return nil
		}
		job.Child = ""
		if task.State != "succeeded" {
			return save("ENVIRONMENT_TASK_" + strings.ToUpper(task.State))
		}
	}
	allowed, _, _, err := e.Enrollment.EnvironmentAccess(job.Identity)
	if err != nil || !allowed {
		return save("ENVIRONMENT_NOT_AUTHORIZED")
	}
	status, inventory, err := e.inspect(ctx, job.Identity)
	if err != nil {
		return err
	}
	job.State = "running"
	for _, check := range status.Checks {
		if check.State == "blocked" {
			return save(check.Code)
		}
	}
	for _, check := range status.Checks {
		if check.State == "error" {
			job.ProbeAttempts++
			if job.ProbeAttempts < 4 {
				return save("")
			}
			return save(check.Code)
		}
	}
	job.ProbeAttempts = 0
	if waiting, failure := job.waitForIdleProbes(status, time.Now()); waiting {
		return save(failure)
	}
	switch job.Phase {
	case "web":
		if status.WebServer != "" && job.Input.WebServer != "" && status.WebServer != job.Input.WebServer {
			return save("WEB_SERVER_CHANGED")
		}
		if hasEnvironmentCheck(status, "web") {
			job.Phase = "ssl"
			return save("")
		}
		err = e.queueComponent(&job, inventory.web, job.Input.WebServer)
	case "mysql":
		// Older jobs may resume here after their last recorded component.
		job.Phase = "ssl"
		return save("")
	case "ssl":
		if !status.HasEmail && !validEnvironmentEmail(job.Input.Email) || !status.TermsAccepted && !job.Input.AcceptTerms {
			return save("ACME_CONFIGURATION_REQUIRED")
		}
		err = e.Enrollment.WithEnvironmentAuthorization(job.Identity, func() error {
			return e.App.Store.SaveSaaSEnvironmentCertificate(job.Input.Email, SaaSACMETermsSetting, job.Input.AcceptTerms, job.Identity.Binding)
		})
		if err != nil {
			return save("ACME_SETTINGS_CHANGED")
		}
		job.Phase = "verify"
		return save("")
	case "verify":
		if !slices.ContainsFunc(status.Checks, func(c saasintegration.EnvironmentCheck) bool { return c.State != "ready" }) {
			job.State = "succeeded"
			return save("")
		}
		for _, check := range status.Checks {
			if check.State != "ready" && check.Code != "" {
				return save(check.Code)
			}
		}
		return save("ENVIRONMENT_VERIFICATION_FAILED")
	}
	if err != nil {
		return save("ENVIRONMENT_QUEUE_FAILED")
	}
	return nil
}

func (j *environmentJob) waitForIdleProbes(status saasintegration.EnvironmentStatus, now time.Time) (waiting bool, failure string) {
	if !slices.ContainsFunc(status.Checks, func(c saasintegration.EnvironmentCheck) bool { return c.Code == environmentProbeBusy }) {
		j.ProbeBusySince = nil
		return false, ""
	}
	if j.ProbeBusySince == nil {
		j.ProbeBusySince = &now
	}
	if now.Sub(*j.ProbeBusySince) >= 90*time.Second {
		return true, "ENVIRONMENT_PROBE_BUSY_TIMEOUT"
	}
	return true, ""
}

func hasEnvironmentCheck(status saasintegration.EnvironmentStatus, item string) bool {
	return slices.ContainsFunc(status.Checks, func(c saasintegration.EnvironmentCheck) bool { return c.Item == item && c.State == "ready" })
}

func (e *SaaSEnvironment) queueComponent(job *environmentJob, r model.Resource, software string) error {
	attach := func(task model.Task) any {
		job.Child = task.ID
		return job
	}

	if r.Installed() {
		if r.Status != "stopped" {
			return saasintegration.ErrEnvironmentBlocked
		}
		return e.Enrollment.WithEnvironmentAuthorization(job.Identity, func() error {
			_, err := e.App.Store.QueueSaaSEnvironmentStart(r, job.key(), attach)
			return err
		})
	}
	retry, revision := r.ID, r.Revision
	var entry catalog.Entry
	var ok bool
	if retry == "" {
		entry, ok = environmentEntry(software)
	} else {
		entry, ok = catalog.Find(r.Config.String("catalogId"))
	}
	if !ok || environmentMethod(entry) == "" {
		return saasintegration.ErrEnvironmentBlocked
	}
	r.Name = entry.Software + "-" + entry.Version
	if r.Config == nil {
		r.Config = model.Config{}
	}
	for _, key := range []string{"installedAt", "installationIncomplete", "retainedData"} {
		delete(r.Config, key)
	}
	r.Config["catalogId"], r.Config["software"], r.Config["version"] = entry.ID, entry.Software, entry.Version
	r.Config["mode"], r.Config["port"], r.Config["installMethod"] = "native", 80, environmentMethod(entry)
	r.Kind = "instance"
	if err := Validate(r); err != nil {
		return err
	}
	return e.Enrollment.WithEnvironmentAuthorization(job.Identity, func() error {
		_, err := e.App.Store.QueueSaaSEnvironmentInstall(&r, retry, revision, job.key(), attach)
		return err
	})
}

func environmentEntry(software string) (catalog.Entry, bool) {
	var best catalog.Entry
	for _, e := range catalog.Entries() {
		if e.Software != software || environmentMethod(e) == "" {
			continue
		}
		if best.ID == "" || !best.Recommended && e.Recommended {
			best = e
		}
	}
	return best, best.ID != ""
}

func environmentMethod(e catalog.Entry) string {
	if runtime.GOOS != "linux" || !slices.Contains(e.Platforms, "linux/"+runtime.GOARCH) {
		return ""
	}
	raw, _ := os.ReadFile("/etc/os-release")
	values := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if key, value, ok := strings.Cut(line, "="); ok {
			values[key] = strings.Trim(value, "\"'")
		}
	}
	return environmentMethodForSystem(e, values["ID"]+":"+values["VERSION_ID"])
}

func environmentMethodForSystem(e catalog.Entry, system string) string {
	methods := []string{"binary", "source"}
	if e.Software == "nginx" {
		// The published fast packages predate the auth_request build flag.
		methods = []string{"source"}
	}
	for _, method := range methods {
		if catalog.InstallationReason(e, "native", method, system) == "" {
			return method
		}
	}
	return ""
}

func (a *App) SetSaaSEnvironment(env *SaaSEnvironment) { a.saasEnvironment.Store(env) }

func (e *SaaSEnvironment) childAuthorized(key, task string) bool {
	var job environmentJob
	if err := e.App.Store.Setting(key, &job); err != nil || key != job.key() || job.Child != task || job.State != "running" || job.Phase == "mysql" {
		return false
	}
	allowed, _, _, err := e.Enrollment.EnvironmentAccess(job.Identity)
	return err == nil && allowed
}
