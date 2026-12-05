package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

// Only an exact runtime-verified candidate for the current resource snapshot
// may feed the independent site installer. An upload or static-only receipt
// cannot authorize the managed runtime.
func (e *Engine) saasLoadManagedCandidate(ctx context.Context, ref model.Resource, owner saasCandidateOwner, request, manifest string) (*os.Root, saasLayout, error) {
	return e.saasLoadBoundCandidate(ctx, ref, owner, request, manifest, ref.Config.String("configHash"), "")
}

// A group candidate is stored separately from ordinary publication attempts.
// The activation caller must independently verify the exact stopped entrance,
// staged payload and signed admission before using these private bytes.
func (e *Engine) saasLoadTargetDomainCandidate(ctx context.Context, ref model.Resource, key saasintegration.ActivationKey,
	binding saasintegration.TargetDomainReleaseBinding) (*os.Root, saasLayout, error) {
	q := binding.Target
	if !saasID.MatchString(binding.Receipt) || !q.IsDomainGroup() || !q.For(key, ref.ID) ||
		q.Version != ref.Revision || q.Ingress != ref.Config.String("configHash") {
		return nil, saasLayout{}, errSaaSConflict
	}
	owner := saasCandidateOwner{Node: key.Node, Principal: key.Principal, Site: key.Site, Resource: ref.ID}
	return e.saasLoadBoundCandidate(ctx, ref, owner, key.Request, q.Claim().Manifest, q.Group.Ingress, binding.Namespace())
}

func (e *Engine) saasLoadBoundCandidate(ctx context.Context, ref model.Resource, owner saasCandidateOwner, request, manifest, ingress, namespace string) (*os.Root, saasLayout, error) {
	var layout saasLayout
	if ref.Kind != "site" || ref.ID != owner.Resource || ref.Revision < 1 || !saasID.MatchString(owner.Resource) || !saasID.MatchString(owner.Site) ||
		!saasID.MatchString(owner.Node) || !saasID.MatchString(owner.Principal) || !saasID.MatchString(request) || !saasDigest.MatchString(manifest) ||
		!saasDigest.MatchString(ingress) || namespace != "" && !saasDigest.MatchString(namespace) {
		return nil, layout, errSaaSConflict
	}
	root, err := os.OpenRoot(e.Root)
	if err != nil {
		return nil, layout, err
	}
	defer root.Close()
	dir := "saas-candidates/" + ref.ID
	for _, name := range []string{"saas-candidates", dir, dir + "/versions", dir + "/requests"} {
		if st, err := root.Lstat(name); err != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
			return nil, layout, errSaaSConflict
		}
	}
	workspace, err := root.OpenRoot(dir)
	if err != nil {
		return nil, layout, err
	}
	fail := func(err error) (*os.Root, saasLayout, error) { _ = workspace.Close(); return nil, layout, err }
	var registered saasCandidateOwner
	if err := saasLoad(workspace, "owner.json", &registered); err != nil || registered != owner {
		return fail(errors.Join(err, errSaaSConflict))
	}
	entry := filepath.Join("requests", request)
	if namespace != "" {
		entry += "." + namespace
	}
	var attempt saasCandidateAttempt
	var proof saasCandidateProof
	if err := saasLoad(workspace, entry, &attempt); err != nil || attempt.Request != request || !saasID.MatchString(attempt.Upload) || attempt.Manifest != manifest ||
		attempt.Namespace != namespace || attempt.Ingress != ingress || attempt.ResourceVersion != ref.Revision ||
		namespace != "" && attempt.Upload != request {
		return fail(errors.Join(err, errSaaSConflict))
	}
	if err := saasLoad(workspace, entry+".verified", &proof); err != nil || proof.Attempt != attempt || proof.State != "runtime_verified" {
		return fail(errors.Join(err, errSaaSConflict))
	}
	layout, err = saasLoadLayout(workspace, manifest)
	if err != nil || layout.Runtime == nil {
		return fail(errors.Join(err, errSaaSConflict))
	}
	if err := saasCheckVersion(ctx, workspace, manifest, layout); err != nil {
		return fail(err)
	}
	return workspace, layout, nil
}
