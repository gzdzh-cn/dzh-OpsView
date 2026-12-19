package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
)

type saasOwner struct {
	Node, Principal, Site, Nginx string
	Port                         int
}

type saasSwitch struct {
	Owner                                         saasOwner
	Request, Expected, Upload, Manifest, Rollback string
}

type saasActivated struct {
	Revision, Manifest string
}

type saasJournal struct {
	Change   saasSwitch
	Old, New saasActivated
}

var errSaaSConflict = errors.New("site revision or request has changed")

const saasLiveVerified = "SaaS loopback ingress verified; committing activation receipt"

func saasReply(state string, active saasActivated) (model.Config, error) {
	return model.Config{"state": state, "revision": active.Revision, "manifest_sha256": active.Manifest, "active_revision": active.Revision}, nil
}

func saasJSON(root *os.Root, path string, value any) error {
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return saasAtomic(root, path, 0600, b)
}

func saasLoad(root *os.Root, path string, value any) error {
	b, err := saasRead(root, path, 16<<10)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, value)
}

func saasMkdir(root *os.Root, p string, permission os.FileMode) error {
	if err := root.Mkdir(p, permission); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	st, err := root.Lstat(p)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 {
		return errors.New("invalid release workspace")
	}
	if err := root.Chmod(p, permission); err != nil {
		return err
	}
	return saasSyncDir(root, filepath.Dir(p))
}

func (e *Engine) saasReleaseRoot(owner saasOwner, create bool) (*os.Root, error) {
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	dir := "saas-sites/" + owner.Site
	if create {
		for _, p := range []string{"saas-sites", dir, dir + "/versions", dir + "/requests"} {
			perm := os.FileMode(0711)
			if p == dir+"/requests" {
				perm = 0700
			}
			if err := saasMkdir(root, p, perm); err != nil {
				return nil, err
			}
		}
	} else {
		for _, p := range []string{"saas-sites", dir} {
			st, err := root.Lstat(p)
			if err != nil {
				return nil, err
			}
			if !st.IsDir() || st.Mode().Perm()&0022 != 0 {
				return nil, errSaaSConflict
			}
		}
	}
	site, err := root.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	var got saasOwner
	err = saasLoad(site, "owner.json", &got)
	if errors.Is(err, os.ErrNotExist) && create {
		err = saasJSON(site, "owner.json", owner)
		got = owner
	}
	if err != nil || got != owner {
		site.Close()
		if err != nil {
			return nil, err
		}
		return nil, errSaaSConflict
	}
	return site, nil
}

func (e *Engine) saasLocalRelease(ctx context.Context, op model.Operation, log func(string)) (model.Config, error) {
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	p := op.Params
	owner := saasOwner{Node: p.String("node"), Principal: p.String("principal"), Site: p.String("site"), Nginx: op.Resource.ID, Port: p.Int("port")}
	request := p.String("request")
	if runtime.GOOS != "linux" || !saasID.MatchString(owner.Node) || !saasID.MatchString(owner.Principal) || !saasID.MatchString(owner.Site) ||
		!saasID.MatchString(owner.Nginx) || !saasID.MatchString(request) || owner.Port < 1024 || owner.Port > 65535 || !saasConfigRoot.MatchString(e.Root) {
		return saasReply("blocked", saasActivated{})
	}
	inst, err := e.load(owner.Nginx)
	if err != nil || inst.Kind != "instance" || inst.Config.String("software") != "nginx" ||
		inst.Config.String("mode") != "native" || inst.Config.Bool("installationIncomplete") ||
		owner.Port == inst.Config.Int("port") || owner.Port == inst.Config.Int("statusPort") {
		return saasReply("blocked", saasActivated{})
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	action := p.String("action")
	if action != "status" && action != "activate" && action != "rollback" {
		return saasReply("blocked", saasActivated{})
	}
	root, err := e.saasReleaseRoot(owner, action != "status")
	if errors.Is(err, os.ErrNotExist) {
		return saasReply("missing", saasActivated{})
	}
	if errors.Is(err, errSaaSConflict) {
		return saasReply("conflict", saasActivated{})
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	var active saasActivated
	if err := saasLoad(root, "active.json", &active); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if active.Revision != "" && (!saasID.MatchString(active.Revision) || !saasDigest.MatchString(active.Manifest)) {
		return nil, errSaaSConflict
	}
	receipt := "requests/" + request + ".json"
	var accepted saasJournal
	found := saasLoad(root, receipt, &accepted)
	if found != nil && !errors.Is(found, os.ErrNotExist) {
		return nil, found
	}
	var pending saasJournal
	reading := saasLoad(root, "pending.json", &pending)
	if reading != nil && !errors.Is(reading, os.ErrNotExist) {
		return nil, reading
	}
	hasPending := reading == nil
	if (hasPending && !validSaaSJournal(pending, owner, pending.Change.Request)) ||
		(found == nil && !validSaaSJournal(accepted, owner, request)) {
		return nil, errSaaSConflict
	}
	nginxRoot, err := os.OpenRoot(filepath.Join(e.Root, "instances", inst.ID, "conf", "sites"))
	if err != nil {
		return nil, err
	}
	defer nginxRoot.Close()
	liveName := "saas-test-" + owner.Site + ".conf"
	candidateName := "saas-test-candidate-" + owner.Site + ".conf"
	receiptStatus := func() (model.Config, error) {
		state := "completed"
		if active.Revision == request {
			layout, err := saasLoadLayout(root, active.Manifest)
			if err != nil || active != accepted.New {
				return saasReply("drift", active)
			}
			config, err := layout.config(filepath.Join(root.Name(), "versions", active.Manifest), saasTestHost(owner.Site, active.Revision, false), owner.Port, owner.Site, active.Revision, false)
			actual, actualErr := saasConfigRead(nginxRoot, liveName)
			if err != nil || actualErr != nil || string(actual) != string(config) {
				return saasReply("drift", active)
			}
			if err := saasProbeRevision(ctx, owner, active, layout, false, 2*time.Second); err != nil {
				return saasReply("reconcile", active)
			}
			state = "active"
		}
		return model.Config{"state": state, "revision": accepted.New.Revision, "manifest_sha256": accepted.New.Manifest, "active_revision": active.Revision}, nil
	}
	if action == "status" {
		if hasPending && pending.Change.Request == request {
			return saasReply("reconcile", active)
		}
		if found != nil {
			return saasReply("missing", active)
		}
		return receiptStatus()
	}
	change := saasSwitch{Owner: owner, Request: request, Expected: p.String("expected"), Upload: p.String("upload"), Manifest: p.String("manifest"), Rollback: p.String("rollback")}
	if change.Expected != "" && !saasID.MatchString(change.Expected) {
		return saasReply("conflict", active)
	}
	switch action {
	case "activate":
		if !saasID.MatchString(change.Upload) || !saasDigest.MatchString(change.Manifest) || change.Rollback != "" {
			return saasReply("blocked", active)
		}
	case "rollback":
		if change.Upload != "" || change.Manifest != "" || !saasID.MatchString(change.Rollback) || change.Rollback == change.Expected {
			return saasReply("blocked", active)
		}
	}
	if found == nil && accepted.Change != change {
		return saasReply("conflict", active)
	}
	if hasPending && pending.Change != change {
		return saasReply("reconcile", active)
	}
	if !hasPending && found == nil {
		return receiptStatus()
	}
	if active.Revision != change.Expected && (!hasPending || active != pending.New) {
		return saasReply("conflict", active)
	}

	if !hasPending {
		if _, err := nginxRoot.Lstat(candidateName); !errors.Is(err, os.ErrNotExist) {
			return saasReply("drift", active)
		}
		next := saasActivated{Revision: request, Manifest: change.Manifest}
		if action == "rollback" {
			var prior saasJournal
			if err := saasLoad(root, "requests/"+change.Rollback+".json", &prior); err != nil || !validSaaSJournal(prior, owner, change.Rollback) {
				return saasReply("conflict", active)
			}
			next.Manifest = prior.New.Manifest
			if _, err := saasLoadLayout(root, next.Manifest); err != nil {
				return nil, err
			}
		} else {
			ref := saasintegration.LocalPackage{Node: owner.Node, Principal: owner.Principal, Site: owner.Site, Upload: change.Upload, Manifest: change.Manifest}
			if disk := saasintegration.AvailableDisk(root.Name()); disk == nil || *disk < 640<<20 {
				return saasReply("disk_insufficient", active)
			}
			if err := saasLayoutBudget(root, next.Manifest, 8); err != nil {
				return saasReply("disk_insufficient", active)
			}
			if _, err := saasBuildLayout(ctx, root, p.String("panel_dir"), ref, false); err != nil {
				return saasReply("package_rejected", active)
			}
		}
		pending = saasJournal{Change: change, Old: active, New: next}
		if err := saasJSON(root, "pending.json", pending); err != nil {
			return nil, err
		}
	}
	var old, next, candidate []byte
	var nextLayout saasLayout
	produce := func(ref saasActivated, staging bool) ([]byte, saasLayout, error) {
		if ref.Revision == "" {
			return nil, saasLayout{}, nil
		}
		l, err := saasLoadLayout(root, ref.Manifest)
		if err != nil {
			return nil, l, err
		}
		b, err := l.config(filepath.Join(root.Name(), "versions", ref.Manifest), saasTestHost(owner.Site, ref.Revision, staging), owner.Port, owner.Site, ref.Revision, staging)
		return b, l, err
	}
	old, _, err = produce(pending.Old, false)
	if err != nil {
		return nil, err
	}
	next, nextLayout, err = produce(pending.New, false)
	if err != nil {
		return nil, err
	}
	candidate, _, err = produce(pending.New, true)
	if err != nil {
		return nil, err
	}
	actual, err := saasConfigRead(nginxRoot, liveName)
	if err != nil {
		return saasReply("drift", active)
	}
	staged, err := saasConfigRead(nginxRoot, candidateName)
	if err != nil || (len(staged) > 0 && string(staged) != string(candidate)) {
		return saasReply("drift", active)
	}
	matchesOld, matchesNew := string(actual) == string(old), string(actual) == string(next)
	if !matchesOld && !matchesNew {
		return saasReply("drift", active)
	}
	if !matchesNew && active == pending.New {
		return saasReply("drift", active)
	}
	if err := saasCheckVersion(ctx, root, pending.New.Manifest, nextLayout); err != nil {
		if matchesNew && active != pending.New && ctx.Err() == nil {
			if err := e.saasRestore(inst, nginxRoot, liveName, candidateName, old, owner, pending.Old, log); err != nil {
				return saasReply("reconcile", active)
			}
		}
		return saasReply("drift", active)
	}
	if matchesNew {
		// The executor may have stopped after reload but before the receipt.
		// Observe the live bytes and ingress revision before acknowledging it.
		if err := saasProbeRevision(ctx, owner, pending.New, nextLayout, false, 2*time.Second); err == nil && ctx.Err() == nil {
			if err := saasRemoveConfig(nginxRoot, candidateName); err != nil {
				return nil, err
			}
			if ctx.Err() == nil {
				return saasCommit(root, pending)
			}
		}
		if active == pending.New || ctx.Err() != nil {
			return saasReply("reconcile", active)
		}
		if err := e.saasRestore(inst, nginxRoot, liveName, candidateName, old, owner, pending.Old, log); err != nil {
			return saasReply("reconcile", active)
		}
	}
	if ctx.Err() != nil {
		return saasReply("reconcile", active)
	}
	if err := saasAtomic(nginxRoot, candidateName, 0644, candidate); err != nil {
		return nil, err
	}
	runReload := func() error {
		if err := e.nginx(ctx, inst, log, "-t"); err != nil {
			return err
		}
		return e.nginx(ctx, inst, log, "-s", "reload")
	}
	restoreFailure := func() (model.Config, error) {
		if err := e.saasRestore(inst, nginxRoot, liveName, candidateName, old, owner, pending.Old, log); err != nil {
			return saasReply("reconcile", active)
		}
		// Keep the request journal so repeat attempts must be identical.
		return saasReply("candidate_failed", pending.Old)
	}
	if err := runReload(); err != nil {
		return restoreFailure()
	}
	if err := saasProbeRevision(ctx, owner, pending.New, nextLayout, true, 5*time.Second); err != nil {
		return restoreFailure()
	}
	if ctx.Err() != nil {
		return restoreFailure()
	}
	if err := saasRemoveConfig(nginxRoot, candidateName); err != nil {
		return restoreFailure()
	}
	if err := saasAtomic(nginxRoot, liveName, 0644, next); err != nil {
		return restoreFailure()
	}
	if err := runReload(); err != nil {
		return restoreFailure()
	}
	if err := saasProbeRevision(ctx, owner, pending.New, nextLayout, false, 5*time.Second); err != nil {
		return restoreFailure()
	}
	log(saasLiveVerified)
	if ctx.Err() != nil {
		return restoreFailure()
	}
	return saasCommit(root, pending)
}

func validSaaSJournal(j saasJournal, owner saasOwner, request string) bool {
	return j.Change.Owner == owner && saasID.MatchString(request) && j.Change.Request == request &&
		j.New.Revision == request && saasDigest.MatchString(j.New.Manifest) && j.Old.Revision == j.Change.Expected &&
		(j.Old == (saasActivated{}) || saasID.MatchString(j.Old.Revision) && saasDigest.MatchString(j.Old.Manifest))
}

func saasLayoutBudget(root *os.Root, hash string, limit int) error {
	f, err := root.Open("versions")
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := root.Lstat("versions/" + hash); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	count := 0
	for {
		items, err := f.ReadDir(32)
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		for _, item := range items {
			if saasDigest.MatchString(item.Name()) {
				count++
			}
		}
		if count >= limit {
			return errors.New("immutable version budget reached")
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
	}
}

func saasCommit(root *os.Root, j saasJournal) (model.Config, error) {
	if err := saasJSON(root, "active.json", j.New); err != nil {
		return nil, err
	}
	if err := saasJSON(root, "requests/"+j.New.Revision+".json", j); err != nil {
		return nil, err
	}
	if err := saasRemoveConfig(root, "pending.json"); err != nil {
		return nil, err
	}
	return model.Config{"state": "active", "revision": j.New.Revision, "manifest_sha256": j.New.Manifest, "active_revision": j.New.Revision}, nil
}

func saasConfigRead(root *os.Root, name string) ([]byte, error) {
	b, err := saasRead(root, name, 16<<20)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err == nil && len(b) == 0 {
		return nil, errSaaSConflict
	}
	return b, err
}

func saasRemoveConfig(root *os.Root, name string) error {
	if err := root.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return saasSyncDir(root, filepath.Dir(name))
}

func (e *Engine) saasRestore(inst model.Resource, root *os.Root, live, candidate string, old []byte,
	owner saasOwner, previous saasActivated, log func(string)) error {
	if err := saasRemoveConfig(root, candidate); err != nil {
		return err
	}
	if len(old) == 0 {
		if err := saasRemoveConfig(root, live); err != nil {
			return err
		}
	} else if err := saasAtomic(root, live, 0644, old); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := e.nginx(ctx, inst, log, "-t"); err != nil {
		return err
	}
	if err := e.nginx(ctx, inst, log, "-s", "reload"); err != nil {
		return err
	}
	if previous.Revision != "" {
		return saasProbeRevision(ctx, owner, previous, saasLayout{}, false, 5*time.Second)
	}
	return saasProbeRevision(ctx, owner, saasActivated{}, saasLayout{}, false, 5*time.Second)
}

// Only the configured loopback socket is contacted; caller domains, headers
// and paths cannot redirect validation or invoke a network request elsewhere.
func saasProbeRevision(ctx context.Context, owner saasOwner, rev saasActivated, layout saasLayout, candidate bool, maxWait time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, maxWait)
	defer cancel()
	transport := &http.Transport{DisableCompression: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	base := "http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(owner.Port))
	host := saasTestHost(owner.Site, rev.Revision, candidate)
	return saasProbeStatic(ctx, client, base, host, "", rev, layout)
}

func saasProbeStatic(ctx context.Context, client *http.Client, base, host, site string, rev saasActivated, layout saasLayout) error {
	files := []saasintegration.StaticFile{{URL: "/"}}
	for _, f := range layout.Files {
		if f.URL == "/" || (f.Device == "" && len(files) < 4) {
			files = append(files, f)
		}
	}
	if len(files) > 1 {
		files = files[1:]
	}
	for _, f := range layout.Files {
		if f.CDN {
			if !slices.Contains(files, f) {
				files = append(files, f)
			}
			break
		}
	}
	for {
		ok := true
		for _, f := range files {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+f.URL, nil)
			if err != nil {
				return err
			}
			req.Host = host
			req.Header.Set("User-Agent", "OpsView "+f.Device)
			res, err := client.Do(req)
			if rev.Revision == "" && err != nil {
				var op *net.OpError
				if errors.As(err, &op) && op.Op == "dial" && strings.Contains(op.Error(), "connection refused") {
					return nil
				}
			}
			if err != nil {
				ok = false
				break
			}
			b, err := io.ReadAll(io.LimitReader(res.Body, 8<<20+1))
			_ = res.Body.Close()
			if rev.Revision == "" {
				ok = res.StatusCode == http.StatusNotFound && res.Header.Get("X-OpsView-Revision") == ""
			} else {
				ok = err == nil && res.Header.Get("X-OpsView-Revision") == rev.Revision &&
					(res.StatusCode == http.StatusOK && !f.CDN && (f.SHA256 == "" || int64(len(b)) == f.Size && saasHash(b) == f.SHA256) ||
						f.Device == "" && saasruntime.VerifiedCDNRedirect(res, site, f.URL, f.SHA256))
			}
			if !ok {
				break
			}
		}
		if ok {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("release ingress did not confirm the expected revision: %w", ctx.Err())
		case <-time.After(120 * time.Millisecond):
		}
	}
}
