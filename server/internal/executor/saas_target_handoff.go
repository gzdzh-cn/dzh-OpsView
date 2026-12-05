package executor

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"opsview/internal/saasintegration"
)

const (
	saasTargetHandoffUploadPath = "/saas-target-handoff/upload"
	saasTargetHandoffStatusPath = "/saas-target-handoff/status"
	saasTargetHandoffHeader     = "X-OpsView-Handoff-Binding"
	saasTargetHandoffFinal      = "target-state"
	saasMySQLTargetState        = "target-mysql-state"
	saasTargetHandoffMetaMax    = 4096
)

type SaaSTargetHandoffBinding = saasintegration.SaaSTargetHandoffBinding
type SaaSTargetHandoffStage = saasintegration.SaaSTargetHandoffStage

func saasPreparedOwnerDigest(node, principal, site, resource string) string {
	for _, id := range []string{node, principal, site, resource} {
		if !saasID.MatchString(id) {
			return ""
		}
	}
	return saasHash([]byte("opsview:saas:prepared-owner:v1:" + node + ":" + principal + ":" + site + ":" + resource))
}

// StageSaaSTargetHandoff is a private Unix transfer. It checks the signed
// bytes and rebuilds a fresh database outside the site and publication trees.
func (c *Client) StageSaaSTargetHandoff(ctx context.Context, q SaaSTargetHandoffBinding, in io.Reader) (SaaSTargetHandoffStage, error) {
	if in == nil {
		return SaaSTargetHandoffStage{}, errSaaSConflict
	}
	return c.targetHandoff(ctx, q, in)
}

func (c *Client) ObserveSaaSTargetHandoff(ctx context.Context, q SaaSTargetHandoffBinding) (SaaSTargetHandoffStage, error) {
	return c.targetHandoff(ctx, q, nil)
}

func (c *Client) targetHandoff(ctx context.Context, q SaaSTargetHandoffBinding, in io.Reader) (SaaSTargetHandoffStage, error) {
	var result SaaSTargetHandoffStage
	if !q.Valid() {
		return result, errSaaSConflict
	}
	meta, err := json.Marshal(q)
	if err != nil || len(meta) > saasTargetHandoffMetaMax {
		return result, errSaaSConflict
	}
	endpoint, method := saasTargetHandoffUploadPath, http.MethodPut
	if in == nil {
		endpoint, method = saasTargetHandoffStatusPath, http.MethodPost
		in = http.NoBody
	}
	request, err := http.NewRequestWithContext(ctx, method, "http://executor"+endpoint, in)
	if err != nil {
		return result, err
	}
	request.Header.Set(saasTargetHandoffHeader, base64.RawURLEncoding.EncodeToString(meta))
	if method == http.MethodPut {
		request.ContentLength = q.TransferBytes()
		request.Header.Set("Content-Type", "application/octet-stream")
		request.Header.Set("Expect", "100-continue")
	}
	response, err := c.HTTP.Do(request)
	if err != nil {
		return result, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return result, saasintegration.ErrActivationMissing
	}
	if response.StatusCode == http.StatusConflict {
		return result, errors.Join(errSaaSConflict, saasintegration.ErrActivationConflict)
	}
	if response.StatusCode != http.StatusOK {
		return result, errSaaSConflict
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 2049))
	if err != nil || len(body) > 2048 {
		return result, errSaaSConflict
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if dec.Decode(&result) != nil || !errors.Is(dec.Decode(new(any)), io.EOF) ||
		result != q.Stage() {
		return SaaSTargetHandoffStage{}, errSaaSConflict
	}
	return result, ctx.Err()
}
