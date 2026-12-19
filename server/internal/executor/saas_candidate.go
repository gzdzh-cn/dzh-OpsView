package executor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/saasruntime"
	"opsview/internal/security"
)

type saasCandidateOwner struct{ Node, Principal, Site, Resource string }

type saasCandidateAttempt struct {
	Request, Upload, Manifest, Ingress string
	ResourceVersion                    int
	Namespace                          string `json:",omitempty"`
}

type saasCandidateProof struct {
	Attempt saasCandidateAttempt
	State   string
}

// Managed sites can publish automatically on content changes. Keep enough
// revisions for routine builds without silently retiring rollback targets.
const saasManagedVersionLimit = 32

// A candidate receipt attests only to private static validation. It does not
// create, enable or reload the site's configured public virtual host.
func (e *Engine) saasCandidate(ctx context.Context, op model.Operation) (model.Config, error) {
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	p, ref := op.Params, op.Resource
	owner := saasCandidateOwner{p.String("node"), p.String("principal"), p.String("site"), ref.ID}
	attempt := saasCandidateAttempt{Request: p.String("request"), Upload: p.String("upload"), Manifest: p.String("manifest"),
		Ingress: ref.Config.String("configHash"), ResourceVersion: ref.Revision}
	action := p.String("action")
	status := func(state string, attempt saasCandidateAttempt) (model.Config, error) {
		return model.Config{"state": state, "manifest_sha256": attempt.Manifest, "resource_version": attempt.ResourceVersion}, nil
	}
	if runtime.GOOS != "linux" || !saasConfigRoot.MatchString(e.Root) || ref.Kind != "site" || ref.Revision < 1 ||
		!saasID.MatchString(owner.Node) || !saasID.MatchString(owner.Principal) || !saasID.MatchString(owner.Site) ||
		!saasID.MatchString(owner.Resource) || !saasID.MatchString(attempt.Request) ||
		(action != "verify" && action != "status") ||
		(action == "verify" && (!saasID.MatchString(attempt.Upload) || !saasDigest.MatchString(attempt.Manifest))) {
		return status("blocked", attempt)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	current, err := e.load(ref.ID)
	if err != nil {
		return status("drift", attempt)
	}
	iid := current.Config.String("instanceId")
	if !saasID.MatchString(iid) {
		return status("blocked", attempt)
	}
	inst, err := e.load(iid)
	if err != nil || inst.ID != iid || inst.Kind != "instance" ||
		!model.IsWebServer(inst.Config.String("software")) || inst.Config.String("mode") != "native" || inst.Config.Bool("installationIncomplete") ||
		current.ID != ref.ID || current.Kind != "site" || current.Config.String("type") != "static" || current.Config.Bool("expirySuspended") || siteExpired(current, time.Now()) {
		return status("blocked", attempt)
	}
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	var handoff saasintegration.TargetDomainReleaseBinding
	if raw := p.String("domain_handoff"); raw != "" {
		key := saasintegration.ActivationKey{Node: owner.Node, Principal: owner.Principal, Site: owner.Site, Request: attempt.Request}
		if json.Unmarshal([]byte(raw), &handoff) != nil || !saasID.MatchString(handoff.Receipt) ||
			!handoff.Target.IsDomainGroup() || !handoff.Target.For(key, owner.Resource) ||
			handoff.Target.Version != ref.Revision || handoff.Target.Ingress != attempt.Ingress ||
			action == "verify" && (attempt.Upload != key.Request || attempt.Manifest != handoff.Target.Claim().Manifest) {
			return status("blocked", attempt)
		}
		attempt.Namespace = handoff.Namespace()
		attempt.Ingress = handoff.Target.Group.Ingress
	}
	ingress := "instances/" + iid + "/conf/sites/" + ref.ID + ".conf"
	checkIngress := func() bool {
		if attempt.Namespace != "" {
			return iid == ref.Config.String("instanceId") && e.verifyStoppedDomainPayloadTarget(ctx, handoff.Target, current, root) == nil
		}
		if iid != ref.Config.String("instanceId") || current.Config.String("configHash") != attempt.Ingress || !saasDigest.MatchString(attempt.Ingress) {
			return false
		}
		b, err := saasRead(root, ingress, 16<<20)
		if err != nil {
			return false
		}
		// Candidate bytes are private; live activation separately verifies
		// the entire bundle against the registered aliases before reload.
		if current.Config.String("saasManagedRevision") != "" {
			b, _, err = saasSplitIngress(b)
		}
		return err == nil && security.Hash(string(b)) == attempt.Ingress
	}
	if !checkIngress() {
		return status("drift", attempt)
	}
	dir := "saas-candidates/" + ref.ID
	for _, name := range []string{"saas-candidates", dir, dir + "/versions", dir + "/requests"} {
		if action == "verify" {
			if err := saasMkdir(root, name, 0700); err != nil {
				return nil, err
			}
		} else if info, err := root.Lstat(name); errors.Is(err, os.ErrNotExist) {
			return status("missing", attempt)
		} else if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
			return status("drift", attempt)
		}
	}
	workspace, err := root.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer workspace.Close()
	var savedOwner saasCandidateOwner
	err = saasLoad(workspace, "owner.json", &savedOwner)
	if errors.Is(err, os.ErrNotExist) && action == "verify" {
		if err := saasJSON(workspace, "owner.json", owner); err != nil {
			return nil, err
		}
	} else if errors.Is(err, os.ErrNotExist) {
		return status("missing", attempt)
	} else if err != nil || savedOwner != owner {
		return status("conflict", attempt)
	}
	request := "requests/" + attempt.Request
	if attempt.Namespace != "" {
		request += "." + attempt.Namespace
	}
	var saved saasCandidateAttempt
	err = saasLoad(workspace, request, &saved)
	switch {
	case err == nil:
		if saved.Request != attempt.Request || !saasID.MatchString(saved.Upload) || !saasDigest.MatchString(saved.Manifest) || !saasDigest.MatchString(saved.Ingress) || saved.ResourceVersion < 1 {
			return status("drift", attempt)
		}
		if action == "verify" && saved != attempt {
			return status("conflict", attempt)
		}
		if saved.ResourceVersion != attempt.ResourceVersion || saved.Ingress != attempt.Ingress || saved.Namespace != attempt.Namespace ||
			attempt.Namespace != "" && (saved.Upload != attempt.Request || saved.Manifest != handoff.Target.Claim().Manifest) {
			return status("drift", saved)
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	case action == "status":
		return status("missing", attempt)
	default:
		requests, err := workspace.Open("requests")
		if err != nil {
			return nil, err
		}
		entries, err := requests.Readdirnames(257)
		requests.Close()
		if len(entries) >= 256 {
			return status("blocked", attempt)
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		if err := saasJSON(workspace, request, attempt); err != nil {
			return nil, err
		}
		saved = attempt
	}
	var receipt saasCandidateProof
	if err := saasLoad(workspace, request+".verified", &receipt); err == nil {
		if receipt.Attempt != saved || (receipt.State != "static_verified" && receipt.State != "runtime_verified") {
			return status("drift", saved)
		}
		return status(receipt.State, saved)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if action == "status" {
		return status("pending_verification", saved)
	}
	if disk := saasintegration.AvailableDisk(workspace.Name()); disk == nil || *disk < 640<<20 || saasLayoutBudget(workspace, saved.Manifest, saasManagedVersionLimit) != nil {
		return status("disk_insufficient", saved)
	}
	pkg := saasintegration.LocalPackage{Node: owner.Node, Principal: owner.Principal, Site: owner.Site, Upload: saved.Upload, Manifest: saved.Manifest, Namespace: saved.Namespace}
	layout, err := saasBuildLayout(ctx, workspace, p.String("panel_dir"), pkg, true)
	if err != nil {
		return status("package_rejected", saved)
	}
	if err := saasCheckVersion(ctx, workspace, saved.Manifest, layout); err != nil {
		return status("package_rejected", saved)
	}
	if err := saasCheckCDN(ctx, owner.Site, layout); err != nil {
		return status("cdn_unavailable", saved)
	}
	folder := filepath.Join("versions", saved.Manifest)
	var definition *saasruntime.Definition
	if saved.Namespace != "" && layout.Runtime == nil {
		return status("package_rejected", saved)
	}
	if rt := layout.Runtime; rt != nil {
		raw, readErr := saasRead(workspace, filepath.Join(folder, "runtime.json"), rt.Size)
		if readErr != nil || saasHash(raw) != rt.SHA256 {
			return status("package_rejected", saved)
		}
		d, err := layout.decodeRuntime(raw, owner.Site)
		if err != nil {
			return status("package_rejected", saved)
		}
		definition = &d
	}
	versionDir := filepath.Join(workspace.Name(), folder)
	version := saasActivated{Revision: saved.Request, Manifest: saved.Manifest}
	if saved.Namespace != "" {
		err = e.saasPrivateDomainHandoffCandidate(ctx, root, handoff.Target, current, inst, versionDir, version, layout, definition)
	} else {
		err = e.saasPrivateWebServer(ctx, inst, versionDir, version, layout, definition)
	}
	if err != nil {
		if e.testSaaSCandidateError != nil {
			e.testSaaSCandidateError(err)
		}
		return status("candidate_failed", saved)
	}
	if ctx.Err() != nil || !checkIngress() {
		return status("drift", saved)
	}
	state := "static_verified"
	if definition != nil {
		state = "runtime_verified"
	}
	if err := saasJSON(workspace, request+".verified", saasCandidateProof{saved, state}); err != nil {
		return nil, err
	}
	return status(state, saved)
}
