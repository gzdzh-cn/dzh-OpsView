//go:build linux

package executor

import (
	"context"
	"os"
	"path/filepath"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

func (e *Engine) saasManagedDiff(ctx context.Context, op model.Operation) (model.Config, error) {
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p, ref := op.Params, op.Resource
	key := saasintegration.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	base := p.String("saasBase")
	baseHash, targetHash := p.String("saasBaseManifest"), p.String("saasManifest")
	inst := ref.Config.String("instanceId")
	if !key.Valid() || ref.Kind != "site" || !saasID.MatchString(ref.ID) || !saasID.MatchString(inst) || !saasID.MatchString(base) ||
		!saasDigest.MatchString(baseHash) || !saasDigest.MatchString(targetHash) {
		return nil, errSaaSConflict
	}
	directory, err := safePath(e.Root, filepath.Join("saas-managed", ref.ID))
	if err != nil {
		return nil, err
	}
	read, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	defer read.Close()
	var owner saasCandidateOwner
	if err := saasLoad(read, "owner.json", &owner); err != nil || owner != (saasCandidateOwner{Node: key.Node, Principal: key.Principal, Site: key.Site, Resource: ref.ID}) {
		return nil, errSaaSConflict
	}
	load := func(revision, manifest string) (saasLayout, error) {
		root, layout, err := saasManagedRollbackSource(directory, revision, manifest, ref.ID, inst)
		if err == nil {
			root.Close()
		}
		return layout, err
	}
	source, err := load(base, baseHash)
	if err != nil {
		return nil, err
	}
	target, err := load(key.Request, targetHash)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out := saasVersionDifference(source, target)
	return model.Config{"pages": out.Pages, "assets": out.Assets, "runtime_changed": out.RuntimeChange}, nil
}

func saasVersionDifference(before, after saasLayout) saasintegration.VersionDifference {
	out := saasintegration.VersionDifference{RuntimeChange: *before.Runtime != *after.Runtime}
	prior := make(map[string]saasintegration.StaticFile, len(before.Files))
	stats := func(device string) *saasintegration.VersionChanges {
		if device == "" {
			return &out.Assets
		}
		return &out.Pages
	}
	for _, f := range before.Files {
		prior[f.Device+":"+f.URL] = f
	}
	for _, f := range after.Files {
		key := f.Device + ":" + f.URL
		s := stats(f.Device)
		switch old, ok := prior[key]; {
		case !ok:
			s.Added++
		case old.SHA256 == f.SHA256 && old.Size == f.Size && old.CDN == f.CDN && old.CDNBinding == f.CDNBinding:
			s.Unchanged++
		default:
			s.Changed++
		}
		delete(prior, key)
	}
	for _, f := range prior {
		stats(f.Device).Removed++
	}
	return out
}
