package logic

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"opsview/internal/dao"
	"opsview/internal/saasintegration"
)

func ReadSaaSManagedSite(ctx context.Context, store *dao.Store, id string, editEnabled bool) (*saasintegration.ManagedSite, error) {
	site, err := store.ResourceContext(ctx, id)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && site.Kind != "site") {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	lifecycle, err := store.SiteLifecycleRegistration(ctx, site.ID)
	if err != nil {
		return nil, err
	}
	result := &saasintegration.ManagedSite{
		Name: site.Name, Revision: site.Revision, State: site.Status, Lifecycle: lifecycle,
		Kind: site.Config.String("type"), Disabled: site.Config.Bool("disabled") || site.Config.Bool("expirySuspended") || dao.SitePolicyMode(site) == "disabled",
		Domains: SiteDomainNames(site.Config), TLS: site.Config.Bool("tls"),
	}
	if editEnabled && lifecycle == "" && result.Kind == "static" && len(result.Domains) == 1 {
		mode, installed := dao.SitePolicyMode(site), site.Config.String("saasManagedRevision")
		if installed == "" && site.Status == "stopped" && site.Config.Bool("disabled") {
			mode = "prepared"
		}
		if installed != "" && site.Status == "ready" || mode == "prepared" {
			// Keep the existing whole-second API baseline. Domain-group handoff
			// receipts still use the full deadline stored on the resource.
			var expires string
			if stamp, err := time.Parse(time.RFC3339, site.Config.String("expiresAt")); err == nil {
				expires = stamp.UTC().Format(time.RFC3339)
			}
			result.EditBaseline = &saasintegration.ManagedSiteEditBaseline{PolicyVersion: dao.SitePolicyVersion(site),
				Installed: installed, Mode: mode, Note: site.Config.String("note"), ExpiresAt: expires}
		}
	}
	if expiry, err := time.Parse(time.RFC3339, site.Config.String("certificateExpires")); err == nil && result.TLS {
		result.TLSNotAfter = expiry.UTC().Format(time.RFC3339)
	}
	return result, nil
}
