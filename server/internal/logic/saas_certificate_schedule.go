package logic

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/security"
)

func certificateRenewalDue(site model.Resource, now time.Time) bool {
	expiry, err := time.Parse(time.RFC3339, site.Config.String("certificateExpires"))
	if err != nil {
		return false
	}
	threshold := 30 * 24 * time.Hour
	if start, err := time.Parse(time.RFC3339, site.Config.String("certificateNotBefore")); err == nil && expiry.After(start) {
		threshold = min(threshold, expiry.Sub(start)/3)
	}
	return expiry.Sub(now) < threshold
}

// QueueSaaSScheduledRenewal is called by the node's existing certificate
// scheduler. It shares the machine renewal task and both site write fences.
// Known failures may retry on another day; an unresolved task fences new
// requests even across different scheduler buckets or process restarts.
func (a *App) QueueSaaSScheduledRenewal(ctx context.Context, site model.Resource, now time.Time) (saasintegration.CertificateReceipt, error) {
	if !certificateRenewalDue(site, now) {
		return saasintegration.CertificateReceipt{}, nil
	}
	return a.queueSaaSLiveRenewal(ctx, site, now, "")
}

func (a *App) QueueLibrarySaaSRenewal(ctx context.Context, certificate, siteID string, revision int, fingerprint string) (model.Task, error) {
	if raw, err := hex.DecodeString(fingerprint); err != nil || len(raw) != sha256.Size {
		return model.Task{}, errors.New("证书指纹无效，请刷新后重试")
	}
	site, err := a.Store.Resource(siteID)
	if err != nil || site.Kind != "site" || site.Revision != revision || certificate != security.Hash("saas:" + siteID)[:32] ||
		site.Config.String("saasManagedRevision") == "" || site.Config.String("certificateProvider") != "acme" {
		return model.Task{}, errors.New("SaaS 站点或证书已变更，请刷新后重试")
	}
	receipt, err := a.queueSaaSLiveRenewal(ctx, site, time.Now(), fingerprint)
	if err != nil {
		return model.Task{}, err
	}
	if receipt.Task == "" {
		return model.Task{}, errors.New("此入口没有可用的 SaaS 续期授权，或现有证书已不能用于续期校验")
	}
	return a.Store.Task(receipt.Task)
}

func (a *App) queueSaaSLiveRenewal(ctx context.Context, site model.Resource, now time.Time, requestedLeaf string) (saasintegration.CertificateReceipt, error) {
	var empty saasintegration.CertificateReceipt
	policy := a.certificatePolicy(true, false)
	if policy == nil || !policy.Automatic || a.Executor == nil || site.Config.String("certificateProvider") != "acme" {
		return empty, nil
	}
	if expiry, err := time.Parse(time.RFC3339, site.Config.String("certificateExpires")); err != nil || expiry.Sub(now) < 5*time.Minute {
		// The normal switch requires the previous certificate still work so a
		// failure can be rolled back. Leave expired cases for explicit recovery.
		return empty, nil
	}
	owner, err := a.Store.ManagedRenewalOwner(ctx, site)
	if err != nil {
		return empty, err
	}
	authorize := func() bool {
		return ctx.Err() == nil && a.certificatePolicy(true, false) == policy &&
			saasintegration.AuthorizeScheduledRenewal(policy.Allowlist, owner, site.ID, site.Config.String("domains"))
	}
	if !authorize() {
		return empty, saasintegration.ErrActivationDenied
	}
	if requestedLeaf != "" {
		if _, err := a.saasACMEContact(policy.Allowlist, owner.Principal, policy.Contact); err != nil {
			return empty, err
		}
	}
	probe, closeProbe := context.WithTimeout(ctx, 4*time.Second)
	health, err := CheckSaaSManagedHealth(probe, a.Store, a.Executor, site.ID)
	closeProbe()
	if err != nil {
		return empty, err
	}
	if health == nil || health.Certificate == nil || health.Certificate.Provider != "acme" || health.Revision != site.Revision ||
		health.Certificate.NotAfter != site.Config.String("certificateExpires") || health.InstalledRevision != owner.Request ||
		requestedLeaf != "" && health.Certificate.SHA256 != requestedLeaf {
		return empty, saasintegration.ErrActivationConflict
	}
	spec := saasintegration.CertificateSpec{Version: site.Revision, Installed: owner.Request, PreviousSHA: health.Certificate.SHA256}
	sum := sha256.Sum256([]byte("opsview:renewal:v1:" + owner.Node + ":" + owner.Principal + ":" + owner.Site + ":" + spec.PreviousSHA + ":" + now.UTC().Format("2006-01-02")))
	owner.Request = hex.EncodeToString(sum[:16])
	return a.Store.SubmitScheduledSaaSCertificate(ctx, owner, spec, site.ID, authorize)
}
