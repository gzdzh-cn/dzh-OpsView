package executor

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

// The API accepts data, never unit files, nginx fragments or a shell command.
// Program and socket names are relative to the executor-owned project layout.
type applicationDefinition struct {
	Profile   string          `json:"profile,omitempty"`
	Program   string          `json:"program"`
	Arguments []string        `json:"arguments"`
	Probe     []string        `json:"probe"`
	Visitor   string          `json:"visitor"`
	Control   string          `json:"control"`
	Private   []string        `json:"private"`
	Writable  []string        `json:"writable"`
	Index     string          `json:"index"`
	Payload   string          `json:"payload"`
	Config    json.RawMessage `json:"config"`
	Healthy   string          `json:"healthy"`
	Suspended string          `json:"suspended"`
}

var appName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]*(?:\.[a-zA-Z0-9_-]+)*$`)
var appArgument = regexp.MustCompile(`^[a-zA-Z0-9_./:=,+-]{1,256}$`)

func (a applicationDefinition) validate() error {
	if a.Profile != "" && a.Profile != "service" {
		return errSaaSConflict
	}
	names := []string{a.Program, a.Visitor, a.Index, a.Payload}
	if a.Profile == "service" {
		if a.Control != "" || a.Healthy == "" {
			return errSaaSConflict
		}
	} else {
		names = append(names, a.Control)
	}
	for _, name := range names {
		if len(name) > 48 || !appName.MatchString(name) {
			return errSaaSConflict
		}
	}
	if len(a.Arguments) > 32 || len(a.Probe) > 8 || a.Index == a.Payload || len(a.Private) > 24 || len(a.Writable) > 16 || len(a.Healthy) > 128 || len(a.Suspended) > 128 {
		return errSaaSConflict
	}
	for _, arg := range append(append([]string{}, a.Arguments...), a.Probe...) {
		if !appArgument.MatchString(arg) {
			return errSaaSConflict
		}
	}
	for _, dir := range a.Private {
		if !appName.MatchString(dir) || strings.Contains(dir, ".") {
			return errSaaSConflict
		}
	}
	for _, dir := range a.Writable {
		if !appName.MatchString(dir) || dir == "data" || dir == "jobs" || dir == "outbox" || dir == "receipts" || dir == "releases" || dir == "site-state" || dir == "runtime" || dir == "template" || dir == "public" {
			return errSaaSConflict
		}
	}
	if !json.Valid(a.Config) || len(a.Config) > 4096 {
		return errSaaSConflict
	}
	return nil
}
func (p projectRecord) application() applicationDefinition {
	if p.Definition != "" {
		var app applicationDefinition
		_ = json.Unmarshal([]byte(p.Definition), &app)
		return app
	}
	// Compatibility adapter for installations registered by v0.1.41.
	return applicationDefinition{Program: "cms-site", Arguments: []string{"serve"}, Probe: []string{"serve-site", "--check"}, Visitor: "site.sock", Control: "site.sock", Index: "replica.json", Payload: "content.sqlite", Private: []string{"site-state", "runtime", "template"}, Writable: []string{"uploads"}, Healthy: "</html>", Suspended: "网站暂不可用"}
}

// Original cms-site projects used a built-in definition. A later client
// may present the equivalent explicit definition when resuming them.
func (p projectRecord) legacyApplication() bool {
	app := p.application()
	legacy := projectRecord{}.application()
	legacy.Config = json.RawMessage(`{"root":"${root}","socket_directory":"${root}/site-state/socket","socket_group":"${socket_gid}","replica":{"site_id":"${resource}","tenant_id":"${owner}","host":"${host}","origin":"${origin}","cache_key":"${nonce}"}}`)
	got, err := json.Marshal(app)
	want, _ := json.Marshal(legacy)
	return err == nil && bytes.Equal(got, want)
}

func (p projectRecord) standalone() bool { return p.application().Profile == "service" }

func (p projectRecord) executable() string {
	return p.Root + "/site-state/bin/current/" + p.application().Program
}
func (p projectRecord) command() string {
	return strings.TrimSpace(p.executable() + " " + strings.Join(p.application().Arguments, " "))
}
func (p projectRecord) socket() string {
	return p.Root + "/site-state/socket/" + p.application().Visitor
}
func (p projectRecord) dataPath() string { return p.Root + "/site-state/data/" + p.application().Index }
func (p projectRecord) blockedPaths() string {
	dirs := []string{"site-state", "runtime"}
	// Only the CMS visitor can validate a theme asset. Never serve the
	// template tree directly from nginx or expose it for other applications.
	if p.standalone() || p.application().Program != "cms-site" || p.Theme == "" {
		dirs = append(dirs, "template")
	} else {
		dirs = append(dirs, `template(?!/`+regexp.QuoteMeta(p.Theme)+`/[^?]+\.(?:css|m?js|png|jpe?g|gif|webp|ico|svg|avif|bmp|tiff?|cur|woff2?|ttf|otf|eot|mp[34]|webm|ogg|wav)$)`)
	}
	for _, dir := range p.application().Private {
		if dir != "site-state" && dir != "runtime" && dir != "template" {
			dirs = append(dirs, dir)
		}
	}
	return strings.Join(dirs, "|")
}
func (p projectRecord) applicationConfig(origin, key string, group int) ([]byte, error) {
	app := p.application()
	if p.Definition == "" {
		return json.Marshal(map[string]any{"root": p.Root, "socket_directory": p.Root + "/site-state/socket", "socket_group": group, "replica": map[string]any{"site_id": p.Site, "tenant_id": p.Tenant, "host": p.Domain, "origin": origin, "cache_key": key}})
	}
	// Every replacement is either an integer or a value from a validated identifier.
	config := strings.NewReplacer("${root}", p.Root, "${origin}", origin, "${host}", p.Domain, "${resource}", p.Site, "${owner}", p.Tenant, "${nonce}", key, `"${socket_gid}"`, strconv.Itoa(group)).Replace(string(app.Config))
	if !json.Valid([]byte(config)) {
		return nil, errSaaSConflict
	}
	return []byte(config), nil
}

// An installation ID is single-use, even after its resource name becomes available again.
func (e *Engine) checkInstallation(call saasintegration.ProjectCall) error {
	row, err := e.load("project-task-" + call.Request)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if row.Kind != "project-task" || row.Status == "removing" || row.Status == "removed" || row.Config.String("node") != call.Node || row.Config.String("resource") != call.Site || row.Config.String("owner") != call.Principal || row.Config.String("code") != call.Code {
		return errSaaSConflict
	}
	return nil
}

// The immutable application description is reserved before sending executable
// bytes. Replays for an existing installation must have the same owner and spec.
func (e *Engine) reserveDefinition(w http.ResponseWriter, r *http.Request, call saasintegration.ProjectCall) error {
	var input struct {
		Domain      string                `json:"domain"`
		Application applicationDefinition `json:"application"`
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 16385))
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err != nil || len(raw) > 16384 || dec.Decode(&input) != nil || dec.Decode(new(any)) != io.EOF || !projectHost.MatchString(input.Domain) || !call.AllowsDomain(projectPolicy, input.Domain) || input.Application.validate() != nil {
		return errSaaSConflict
	}
	projectLock.Lock()
	defer projectLock.Unlock()
	if err := e.checkInstallation(call); err != nil {
		return err
	}
	definition, _ := json.Marshal(input.Application)
	id := "definition-" + call.Request
	expected := model.Config{"owner": call.Principal, "node": call.Node, "resource": call.Site, "code": call.Code, "definition": string(definition)}
	if p, err := e.readProject("project-" + call.Code); err == nil {
		if p.Principal != call.Principal || p.Site != call.Site || p.Request != call.Request || p.Node != call.Node || p.Domain != input.Domain || p.Definition != "" && p.Definition != string(definition) {
			return errSaaSConflict
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if existing, err := e.load(id); err == nil {
		if existing.Kind != "definition" || existing.Name != input.Domain {
			return errSaaSConflict
		}
		for key, value := range expected {
			if existing.Config.String(key) != value {
				return errSaaSConflict
			}
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if !call.Authorized(projectPolicy) {
			return errSaaSConflict
		}
		if err = e.save(model.Resource{ID: id, Kind: "definition", Name: input.Domain, Status: "reserved", Config: expected}); err != nil {
			return err
		}
	} else {
		return err
	}
	return json.NewEncoder(w).Encode(model.Config{"request": call.Request, "site_id": call.Site, "node": call.Node, "definition": saasHash(definition)})
}
func (e *Engine) attachDefinition(p *projectRecord, digest string) error {
	if digest == "" {
		return nil
	}
	row, err := e.load("definition-" + p.Request)
	if err != nil || row.Kind != "definition" || row.Name != p.Domain || row.Config.String("owner") != p.Principal || row.Config.String("node") != p.Node || row.Config.String("resource") != p.Site || row.Config.String("code") != filepath.Base(p.Root) {
		return errSaaSConflict
	}
	def := row.Config.String("definition")
	if !saasDigest.MatchString(digest) || saasHash([]byte(def)) != digest || p.Definition != "" && p.Definition != def {
		return errSaaSConflict
	}
	p.Definition = def
	return p.application().validate()
}
func (e *Engine) projectStage(p projectRecord, stage string) error {
	last, err := e.load("project-task-" + p.Request)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	since, _ := strconv.ParseInt(last.Config.String("started_ms"), 10, 64)
	return e.writeProjectStage(p, stage, since, last)
}

// Keep one bounded set of timings per attempt. A retry starts at reserved,
// excluding the time the administrator spent resolving the previous failure.
func (e *Engine) writeProjectStage(p projectRecord, stage string, since int64, last model.Resource) error {
	now := time.Now().UnixMilli()
	var elapsed int64
	durations, _ := last.Config["stage_ms"].(map[string]any)
	if durations == nil {
		durations = make(map[string]any)
	}
	lastSuccess := stage
	if stage == "probe_failed" {
		lastSuccess = last.Status
	}
	if since > 0 {
		elapsed = max(0, now-since)
		if stage != "probe_failed" && stage != "removing" && stage != "removed" {
			durations[stage] = elapsed
		}
	}
	return e.save(model.Resource{Kind: "project-task", ID: "project-task-" + p.Request, Name: p.Domain, Status: stage, Config: model.Config{
		"last_success": lastSuccess, "started_ms": strconv.FormatInt(now, 10), "elapsed_ms": elapsed, "stage_ms": durations,
		"node": p.Node, "resource": p.Site, "owner": p.Principal, "digest": p.Digest,
		"code": filepath.Base(p.Root), "definition": saasHash([]byte(p.Definition)),
	}})
}

func (e *Engine) projectTask(w http.ResponseWriter, call saasintegration.ProjectCall) error {
	item, err := e.load("project-task-" + call.Request)
	if errors.Is(err, os.ErrNotExist) {
		if _, projectErr := e.readProject("project-" + call.Code); errors.Is(projectErr, os.ErrNotExist) {
			return json.NewEncoder(w).Encode(model.Config{"stage": "absent", "repair_api": 1, "site_id": call.Site, "node": call.Node, "request": call.Request})
		}
	}
	if err != nil || item.Kind != "project-task" || !call.AllowsDomain(projectPolicy, item.Name) || item.Config.String("node") != call.Node || item.Config.String("resource") != call.Site || item.Config.String("owner") != call.Principal || item.Config.String("code") != call.Code {
		return errSaaSConflict
	}
	previous := ""
	if old, e := e.readProject("repair-" + call.Request); e == nil && old.Site == call.Site && old.Principal == call.Principal && old.Node == call.Node && old.Request == call.Request && old.Domain == item.Name {
		previous = old.Digest
	}
	return json.NewEncoder(w).Encode(model.Config{
		"repair_api": 1, "previous_digest": previous, "error_code": item.Config.String("error_code"),
		"retryable": item.Config["retryable"], "elapsed_ms": item.Config["elapsed_ms"], "stage_ms": item.Config["stage_ms"],
		"failed_stage": item.Config.String("failed_stage"), "last_success": item.Config.String("last_success"),
		"stage": item.Status, "site_id": call.Site, "node": call.Node, "request": call.Request,
		"digest": item.Config.String("digest"), "definition": item.Config.String("definition"),
	})
}

func (web projectWeb) directoryInfo(w http.ResponseWriter, r *http.Request, p projectRecord, call saasintegration.ProjectCall) error {
	if err := web.projectOwned(p, call.Code); err != nil {
		return err
	}
	var input struct {
		Path string `json:"path"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 2048))
	dec.DisallowUnknownFields()
	if dec.Decode(&input) != nil || dec.Decode(new(any)) != io.EOF || !filepath.IsLocal(input.Path) || filepath.Clean(input.Path) != input.Path {
		return errSaaSConflict
	}
	path := filepath.Join(p.Root, input.Path)
	real, err := filepath.EvalSymlinks(path)
	if err != nil || real != path || siteProjectRoot(real) != p.Root {
		return errSaaSConflict
	}
	var size int64
	count := 0
	err = web.engine.walkFiles(r.Context(), path, func(_ string, st os.FileInfo) error {
		if st.Mode().IsRegular() {
			size += st.Size()
			count++
		}
		return nil
	})
	if err != nil {
		return err
	}
	return json.NewEncoder(w).Encode(model.Config{"site_id": p.Site, "request": p.Request, "path": input.Path, "files": count, "size": size})
}
