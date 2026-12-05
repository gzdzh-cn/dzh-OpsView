//go:build linux

package executor

import (
	"context"
	"encoding/json"

	"opsview/internal/model"
	api "opsview/internal/saasintegration"
)

// Fresh-site verification, before a site resource exists. A protected key
// installed by the destination operator is the sole source of trust.
func (e *Engine) saasVerifyTargetDomainAdmission(ctx context.Context, op model.Operation) (model.Config, error) {
	p := op.Params
	key := api.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"),
		Site: p.String("saasSite"), Request: p.String("saasRequest")}
	var in api.TargetHandoffDomainAdmission
	b, err := json.Marshal(p["saasAdmission"])
	if err != nil || len(b) > 20<<10 || json.Unmarshal(b, &in) != nil || !in.Valid(key) {
		return nil, errSaaSConflict
	}
	peer, err := e.saasHandoffPeerKey(in.Source)
	if err != nil || !in.Verify(key, peer) {
		return nil, errSaaSConflict
	}
	digest, ok := in.Digest(key)
	if !ok || ctx.Err() != nil {
		return nil, errSaaSConflict
	}
	return model.Config{"verified_admission_sha256": digest}, nil
}
