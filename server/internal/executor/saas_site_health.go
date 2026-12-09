package executor

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"opsview/internal/logic"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/security"
)

// saasSiteHealth verifies the revision on the local ingress of an existing
// enrolled site. It neither checks public DNS/TLS nor tests page content.
func (e *Engine) saasSiteHealth(ctx context.Context, op model.Operation) (model.Config, error) {
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	status := func(value string) (model.Config, error) { return model.Config{"local_ingress": value}, nil }
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !saasID.MatchString(op.Resource.ID) {
		return status("unavailable")
	}
	r, err := e.load(op.Resource.ID)
	if errors.Is(err, os.ErrNotExist) {
		return status("unconfigured")
	}
	if err != nil || r.Kind != "site" || !saasID.MatchString(r.ID) {
		return status("unavailable")
	}
	instanceID := r.Config.String("instanceId")
	if !saasID.MatchString(instanceID) || instanceID != op.Resource.Config.String("instanceId") {
		return status("drift")
	}
	inst, err := e.load(instanceID)
	if err != nil || inst.Kind != "instance" || !model.IsWebServer(inst.Config.String("software")) {
		return status("unavailable")
	}
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return status("unavailable")
	}
	defer root.Close()
	raw, err := saasRead(root, "instances/"+instanceID+"/conf/sites/"+r.ID+".conf", 16<<20)
	if errors.Is(err, os.ErrNotExist) {
		return status("unconfigured")
	}
	if err != nil {
		return status("unavailable")
	}
	canonical := raw
	if r.Config.String("saasManagedRevision") != "" {
		canonical, _, err = saasSplitIngress(raw)
		if err != nil {
			return status("drift")
		}
	}
	digest := security.Hash(string(canonical))
	if r.Config.String("configHash") != digest {
		return status("drift")
	}
	if op.Resource.Config.String("configHash") != digest {
		return status("reconcile")
	}
	if r.Config.String("saasManagedRevision") != "" {
		return e.saasManagedHealth(ctx, r, op.Resource, raw)
	}
	if r.Config.Bool("expirySuspended") || siteExpired(r, time.Now()) {
		return status("expired")
	}
	if r.Config.Bool("disabled") {
		return status("disabled")
	}
	probe, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := probeSaaSWebConfig(probe, inst, raw); err != nil {
		return status("unavailable")
	}
	return status("observed")
}

var (
	saasCaddyHealth = regexp.MustCompile(`handle /[.]opsview-health-([a-f0-9]{32}) \{`)
	saasCaddyHost   = regexp.MustCompile(`(?m)^http://([a-z0-9.-]+):([0-9]+) \{`)
)

func probeSaaSWebConfig(ctx context.Context, inst model.Resource, config []byte) error {
	if inst.Config.String("software") != "caddy" {
		return probeNginx(ctx, inst, config)
	}
	marker, host := saasCaddyHealth.FindSubmatch(config), saasCaddyHost.FindSubmatch(config)
	if len(marker) != 2 || len(host) != 3 || string(host[2]) != strconv.Itoa(inst.Config.Int("port")) {
		return errSaaSConflict
	}
	r := model.Resource{Config: model.Config{"domains": string(host[1]), "probeToken": string(marker[1])}}
	return probeCaddySite(ctx, r, inst)
}

// Verify that the real local virtual host does not serve a just-prepared site.
func probeSaaSDisabled(ctx context.Context, inst model.Resource, host string) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	transport := &http.Transport{DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(inst.Config.Int("port"))+"/", nil)
		if err != nil {
			return err
		}
		req.Host = host
		if resp, err := transport.RoundTrip(req); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusForbidden {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return errors.New("待发布站点入口未按预期关闭")
		case <-time.After(80 * time.Millisecond):
		}
	}
}

// A lost panel response can be recovered only from the exact executor-owned
// proof, matching config bytes and the still-loaded stopped local ingress.
func (e *Engine) observeSaaSPreparedSite(ctx context.Context, op model.Operation) (model.Config, error) {
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	ref := op.Resource
	iid := ref.Config.String("instanceId")
	proof := op.Params.String("proof")
	fail := errors.New("无法核实原建站入口")
	group := op.Params.String("saasDomainGroup")
	request, site := op.Params.String("saasRequest"), op.Params.String("saasSite")
	database := ref.Config.String("databaseId")
	if !saasID.MatchString(ref.ID) || !saasID.MatchString(iid) || !saasDigest.MatchString(proof) || ref.Kind != "site" || ref.Status != "pending" || group == "" && database != "" {
		return nil, fail
	}
	r, err := e.load(ref.ID)
	if err != nil || r.ID != ref.ID || r.Kind != "site" || r.Status != "stopped" || !r.Config.Bool("disabled") || r.Config.Bool("tls") || r.Config.String("type") != "static" ||
		r.Config.String("domains") != ref.Config.String("domains") || r.Config.String("instanceId") != iid || r.Config.String("databaseId") != database || r.Config.String("saasPrepareProof") != proof ||
		r.Config.String("saasPrepareDomainGroup") != group {
		return nil, fail
	}
	inst, err := e.load(iid)
	if err != nil || inst.Kind != "instance" || !model.IsWebServer(inst.Config.String("software")) || inst.Config.String("mode") != "native" {
		return nil, fail
	}
	if group != "" {
		names := strings.Fields(group)
		owner := saasPreparedOwnerDigest(op.Params.String("saasNode"), op.Params.String("saasPrincipal"), site, ref.ID)
		digest := op.Params.String("saasAdmissionSHA")
		deadline := op.Params.String("saasSiteExpiresAt")
		if _, ok := saasintegration.DomainHandoffDeadline(deadline); !ok || deadline != ref.Config.String("expiresAt") || deadline != r.Config.String("expiresAt") || len(names) < 2 || names[0] != ref.Config.String("domains") || owner == "" || owner != r.Config.String("saasPrepareOwner") ||
			!saasDigest.MatchString(digest) || digest != r.Config.String("saasPrepareAdmissionSHA") {
			return nil, fail
		}
		for _, name := range names {
			if !logic.Domain.MatchString(name) || e.checkPreparedDomainAuthority(inst, name, r.ID) != nil {
				return nil, fail
			}
		}
		if database != "" {
			if !saasID.MatchString(request) || r.Config.String("saasMySQLTargetRequest") != request ||
				ref.Config.String("saasMySQLTargetRequest") != request || e.verifyEmptySaaSMySQLTarget(ctx, ref, site, request) != nil {
				return nil, fail
			}
		}
	}
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return nil, fail
	}
	defer root.Close()
	raw, err := saasRead(root, "instances/"+iid+"/conf/sites/"+r.ID+".conf", 1<<20)
	if err != nil || r.Config.String("configHash") != security.Hash(string(raw)) {
		return nil, fail
	}
	privateHome := filepath.Join(e.Root, "sites", r.ID, "www")
	if r.Config.String("documentRoot") != privateHome || r.Config.String("runningRoot") != privateHome {
		return nil, fail
	}
	verify, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	if err = probeSaaSWebConfig(verify, inst, raw); err != nil {
		return nil, fail
	}
	if err = probeSaaSDisabled(verify, inst, r.Config.String("domains")); err != nil {
		return nil, fail
	}
	return model.Config{"configHash": r.Config.String("configHash"), "documentRoot": privateHome, "runningRoot": privateHome, "disabled": true, "runtimeStatus": "stopped"}, nil
}

// The panel does not retry CREATE after crossing its write boundary. An
// observation succeeds only for the executor's exact empty dedicated database.
func (e *Engine) observeSaaSPreparedDatabase(ctx context.Context, op model.Operation) (model.Config, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	r := op.Resource
	if r.Status != "pending" || op.Params.String("saasDomainGroup") == "" ||
		e.verifyEmptySaaSMySQLTargetDatabase(ctx, r, op.Params.String("saasSite"), op.Params.String("saasRequest")) != nil {
		return nil, errSaaSConflict
	}
	return model.Config{"verified": true, "engine": "mysql", "owner": r.Config.String("username"), "managedAccount": true}, nil
}

func (e *Engine) checkPreparedDomainAuthority(inst model.Resource, name, exclude string) error {
	for _, other := range e.states() {
		if other.Kind != "site" || other.ID == exclude {
			continue
		}
		if taken, valid := logic.SaaSAuthorityTaken(other.Config, inst.Config.Int("port"), name); taken || !valid {
			return errors.New("网站入口冲突，需先核对")
		}
	}
	return nil
}
