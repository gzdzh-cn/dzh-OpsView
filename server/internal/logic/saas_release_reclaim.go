package logic

import (
	"context"
	"log"
	"net/netip"
	"slices"
	"time"

	"opsview/internal/dao"
	"opsview/internal/model"
	api "opsview/internal/saasintegration"
)

func (a *App) SetSaaSReleaseReclaim(allowlist string, ips []netip.Addr) {
	if allowlist == "" || len(ips) == 0 {
		a.saasReleaseReclaim.Store(nil)
		return
	}
	a.saasReleaseReclaim.Store(&saasActivationPolicy{Allowlist: allowlist, Addresses: slices.Clone(ips)})
}

func (b *SaaSActivation) PreviewReclaim(ctx context.Context, key api.ActivationKey, id string, spec api.ReleaseRetireSpec, auth func() bool) (api.ReleaseRetirePreview, error) {
	var out api.ReleaseRetirePreview
	policy := b.App.saasReleaseReclaim.Load()
	if policy == nil || auth == nil || !auth() {
		return out, api.ErrActivationDenied
	}
	base, err := b.App.Store.ReleaseReclaimBaseline(ctx, key, id, spec)
	if err != nil {
		return out, err
	}
	if b.App.Executor == nil {
		return out, api.ErrActivationBusy
	}
	op := dao.ReleaseReclaimCheckOperation(base, key, spec)
	op.Params["saasNodeAddresses"] = policy.Addresses
	result, err := b.App.Executor.Execute(ctx, op, func(string) {})
	if err != nil || result.String("state") != "ready" || result.String("request_id") != key.Request ||
		result.String("manifest_sha256") != base.Manifest || b.App.saasReleaseReclaim.Load() != policy {
		return out, api.ErrActivationBusy
	}
	return b.App.Store.IssueReleaseReclaim(ctx, key, id, spec, base, auth)
}

func (b *SaaSActivation) SubmitReclaim(ctx context.Context, key api.ActivationKey, id string, spec api.ReleaseRetireSpec, token, ip string, grant api.ProvisionGrant, auth func() bool) (api.ReleaseReclaimReceipt, error) {
	if b.App.saasReleaseReclaim.Load() == nil {
		return api.ReleaseReclaimReceipt{}, api.ErrActivationDenied
	}
	return b.App.Store.SubmitReleaseReclaim(ctx, key, id, spec, token, ip, grant, auth)
}

func (b *SaaSActivation) LookupReclaim(ctx context.Context, key api.ActivationKey, id string) (api.ReleaseReclaimReceipt, error) {
	if b.App.saasReleaseReclaim.Load() == nil {
		return api.ReleaseReclaimReceipt{}, api.ErrActivationDenied
	}
	return b.App.Store.ReleaseReclaim(ctx, key, id)
}

func (b *SaaSActivation) CancelReclaim(ctx context.Context, key api.ActivationKey, id, ip string, auth func() bool) (api.ReleaseReclaimReceipt, error) {
	if b.App.saasReleaseReclaim.Load() == nil {
		return api.ReleaseReclaimReceipt{}, api.ErrActivationDenied
	}
	return b.App.Store.CancelReleaseReclaim(ctx, key, id, ip, auth)
}

func (b *SaaSActivation) ContinueReclaim(ctx context.Context, key api.ActivationKey, id, ip string, grant api.ProvisionGrant, auth func() bool) (api.ReleaseReclaimReceipt, error) {
	if b.App.saasReleaseReclaim.Load() == nil {
		return api.ReleaseReclaimReceipt{}, api.ErrActivationDenied
	}
	return b.App.Store.ContinueReleaseReclaim(ctx, key, id, ip, grant, auth)
}

func (a *App) runSaaSReleaseReclaim(ctx context.Context, t model.Task, op model.Operation, emit func(string)) {
	policy := a.saasReleaseReclaim.Load()
	p := op.Params
	key := api.ActivationKey{Node: p.String("saasNode"), Principal: p.String("saasPrincipal"), Site: p.String("saasSite"), Request: p.String("saasRequest")}
	grant := api.ProvisionGrant{Fingerprint: p.String("saasCertificate"), Expires: int64(p.Int("saasCertificateExpiry"))}
	auth := func() bool {
		return ctx.Err() == nil && policy != nil && a.saasReleaseReclaim.Load() == policy &&
			api.AuthorizeReleaseReclaim(policy.Allowlist, key, op.Resource.ID, op.Resource.Config.String("domains"), grant)
	}
	finish := func(reason string) {
		if err := a.Store.Finish(t.ID, "interrupted", reason); err != nil {
			log.Printf("SaaS 发布文件清理回执待核对 task=%s: %v", t.ID, err)
		}
		emit(reason)
	}
	if !auth() || a.Executor == nil || a.Store.ValidateReleaseReclaim(ctx, key, t, op) != nil {
		finish("节点未启用发布文件清理、授权已变更或原请求需核对")
		return
	}
	p["saasNodeAddresses"] = policy.Addresses
	worker, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-worker.Done():
				return
			case <-ticker.C:
				if !auth() {
					cancel()
					return
				}
			}
		}
	}()
	result, err := a.Executor.Execute(worker, op, emit)
	stopped := worker.Err() != nil
	cancel()
	<-done
	if err != nil || stopped || result.String("state") != "reclaimed" || result.String("request_id") != key.Request ||
		result.String("manifest_sha256") != p.String("saasRetiredManifest") || !auth() {
		finish("清理现场或 Nginx 进程尚未确认，请核对原请求后继续")
		return
	}
	if err := a.Store.CompleteReleaseReclaim(ctx, key, t, op, auth); err != nil {
		finish("旧版本文件已处理，原请求回执仍待核对")
		return
	}
	emit("旧版本文件已移除，当前发布仍可访问")
}
