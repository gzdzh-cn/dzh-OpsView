package logic

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"opsview/internal/dao"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/service"
)

func CheckSaaSCandidate(ctx context.Context, store *dao.Store, executor service.Executor, panelDir string, in saasintegration.CandidateInput) (saasintegration.CandidateReceipt, error) {
	r, err := store.ResourceContext(ctx, in.Resource)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && r.Kind != "site") {
		return saasintegration.CandidateReceipt{State: "missing"}, nil
	}
	if err != nil {
		return saasintegration.CandidateReceipt{}, err
	}
	if in.Action == "verify" && r.Revision != in.ResourceVersion {
		return saasintegration.CandidateReceipt{State: "conflict", ResourceVersion: r.Revision}, nil
	}
	params := model.Config{
		"action": in.Action, "node": in.Node, "principal": in.Principal, "site": in.Site, "request": in.Request,
		"upload": in.Upload, "manifest": in.Manifest, "panel_dir": panelDir,
	}
	if in.DomainHandoff != (saasintegration.TargetDomainReleaseBinding{}) {
		data, err := json.Marshal(in.DomainHandoff)
		if err != nil {
			return saasintegration.CandidateReceipt{}, err
		}
		params["domain_handoff"] = string(data)
	}
	result, err := executor.Execute(ctx, model.Operation{Name: "site.saas-candidate", Resource: r, Params: params}, func(string) {})
	if err != nil {
		return saasintegration.CandidateReceipt{}, err
	}
	current, err := store.ResourceContext(ctx, in.Resource)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (current.Revision != r.Revision || current.Kind != r.Kind)) {
		return saasintegration.CandidateReceipt{State: "drift", ResourceVersion: r.Revision}, nil
	}
	if err != nil {
		return saasintegration.CandidateReceipt{}, err
	}
	return saasintegration.CandidateReceipt{
		State: result.String("state"), ResourceVersion: result.Int("resource_version"), Manifest: result.String("manifest_sha256"),
	}, nil
}
