package logic

import (
	"context"
	"database/sql"
	"errors"

	"opsview/internal/dao"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/service"
)

func CheckSaaSManagedHealth(ctx context.Context, store *dao.Store, executor service.Executor, id string) (*saasintegration.ManagedSiteHealth, error) {
	site, err := store.ResourceContext(ctx, id)
	if errors.Is(err, sql.ErrNoRows) || err == nil && site.Kind != "site" {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	health, err := executor.Execute(ctx, model.Operation{Name: "site.saas-health", Resource: site}, func(string) {})
	if err != nil {
		return nil, err
	}
	latest, err := store.ResourceContext(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if latest.Revision != site.Revision || dao.SitePolicyVersion(latest) != dao.SitePolicyVersion(site) ||
		latest.Config.String("saasPolicyDigest") != site.Config.String("saasPolicyDigest") ||
		latest.Config.String("certificateExpires") != site.Config.String("certificateExpires") {
		return &saasintegration.ManagedSiteHealth{Revision: latest.Revision, Ingress: "reconcile"}, nil
	}
	out := &saasintegration.ManagedSiteHealth{Revision: site.Revision, Ingress: health.String("local_ingress"), InstalledRevision: health.String("installed_revision")}
	if _, ok := health["pending_messages"]; ok {
		count := health.Int("pending_messages")
		out.PendingMessages = &count
	}
	if sha := health.String("certificate_sha256"); sha != "" {
		cert := &saasintegration.ManagedCertificateHealth{SHA256: sha, NotBefore: health.String("certificate_not_before"),
			NotAfter: health.String("certificate_not_after"), Provider: health.String("certificate_provider")}
		if health.Bool("certificate_expired") {
			out.ExpiredCertificate = cert
		} else {
			out.Certificate = cert
		}
	}
	return out, nil
}
