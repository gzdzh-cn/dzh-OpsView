//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

func (e *Engine) saasSeedRelease(ctx context.Context, op model.Operation) (model.Config, error) {
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	resource, p := op.Resource, op.Params
	ref := saasintegration.LocalPackage{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"),
		Site: p.String("saasSite"), Upload: p.String("saasRequest"), Manifest: p.String("manifest")}
	key := saasintegration.ActivationKey{Node: ref.Node, Principal: ref.Principal, Site: ref.Site, Request: ref.Upload}
	var delta saasintegration.ReleaseDelta
	if ctx.Err() != nil || !key.Valid() || !saasDigest.MatchString(ref.Manifest) || resource.Kind != "site" ||
		!saasID.MatchString(resource.ID) || json.Unmarshal([]byte(p.String("delta")), &delta) != nil ||
		resource.Revision != delta.ResourceVersion || !saasID.MatchString(delta.Revision) || !saasDigest.MatchString(delta.Manifest) {
		return nil, errSaaSConflict
	}
	site, err := e.load(resource.ID)
	if err != nil || site.Kind != "site" || site.Config.String("saasManagedRevision") != delta.Revision ||
		site.Config.String("instanceId") != resource.Config.String("instanceId") {
		return nil, errSaaSConflict
	}
	base, err := safePath(e.Root, filepath.Join("saas-managed", resource.ID))
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	var active saasManagedActive
	owner := saasCandidateOwner{Node: ref.Node, Principal: ref.Principal, Site: ref.Site, Resource: resource.ID}
	if err := saasLoad(root, "active.json", &active); err != nil || active.Owner != owner ||
		active.Version != (saasActivated{Revision: delta.Revision, Manifest: delta.Manifest}) ||
		active.ConfigHash != site.Config.String("configHash") {
		return nil, errSaaSConflict
	}
	layout, err := saasLoadLayout(root, delta.Manifest)
	if err != nil || layout.Runtime == nil {
		return nil, errSaaSConflict
	}
	if err := saasCheckVersion(ctx, root, delta.Manifest, layout); err != nil {
		return nil, err
	}
	allowed := make(map[string]int64, len(layout.Files))
	for _, f := range layout.Files {
		if !f.CDN {
			allowed[f.SHA256] = f.Size
		}
	}
	installed, err := root.OpenRoot("versions/" + delta.Manifest)
	if err != nil {
		return nil, err
	}
	defer installed.Close()
	err = saasintegration.SeedLocalRelease(ctx, p.String("panel_dir"), ref, &delta, func(ctx context.Context, digest string, size int64) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if allowed[digest] != size {
			return nil, errSaaSConflict
		}
		return saasRead(installed, digest, size)
	})
	return nil, err
}
