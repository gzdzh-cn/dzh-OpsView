//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"fmt"

	"opsview/internal/dao"
	"opsview/internal/model"
)

func (e *Engine) saasMySQLRecycle(ctx context.Context, op model.Operation, log func(string)) (model.Config, error) {
	var site model.Resource
	p := op.Params
	encoded, err := json.Marshal(p["stoppedSite"])
	if err != nil || json.Unmarshal(encoded, &site) != nil || site.Kind != "site" || !saasID.MatchString(site.ID) ||
		site.Revision < 1 || site.Config.String("databaseId") != op.Resource.ID || dao.SitePolicyMode(site) != "disabled" ||
		!saasID.MatchString(site.Config.String("saasManagedRevision")) || !saasDigest.MatchString(site.Config.String("saasPolicyDigest")) {
		return nil, errSaaSConflict
	}
	baseline, err := json.Marshal(struct {
		Resource, Nginx, Database, Installed, IngressHash, PolicyHash string
		ResourceVersion, PolicyVersion                                int
	}{site.ID, site.Config.String("instanceId"), site.Config.String("databaseId"), site.Config.String("saasManagedRevision"),
		site.Config.String("configHash"), site.Config.String("saasPolicyDigest"), site.Revision, dao.SitePolicyVersion(site)})
	if err != nil {
		return nil, err
	}
	e.siteMu.Lock()
	defer e.siteMu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	verifyStopped := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		out, err := e.saasSitePolicyLocked(ctx, model.Operation{Name: saasSitePolicyObserve, Resource: site, Params: p}, func(string) {})
		if err != nil || out.String("effective_mode") != "disabled" || out.String("mode") != "disabled" ||
			out.String("installed_revision") != site.Config.String("saasManagedRevision") || out.String("policy_sha256") != site.Config.String("saasPolicyDigest") ||
			out.Int("policy_version") != dao.SitePolicyVersion(site) {
			return fmt.Errorf("stopped site ingress does not match the recycle baseline: %w", errSaaSConflict)
		}
		return ctx.Err()
	}
	if op.Name == saasMySQLRestoreOperation {
		return e.saasMySQLRestoreLocked(ctx, op, saasHash(baseline), verifyStopped, log)
	}
	if op.Name == saasMySQLPurgeOperation || op.Name == saasMySQLPurgePreflight {
		return e.saasMySQLPurgeLocked(ctx, op, saasHash(baseline), verifyStopped, log)
	}
	if op.Name == saasMySQLMigrationOperation || op.Name == saasMySQLMigrationPreflight {
		return e.saasMySQLMigrationLocked(ctx, op, saasHash(baseline), verifyStopped, log)
	}
	if op.Name == saasMySQLMigrationCleanupOperation || op.Name == saasMySQLMigrationCleanupPreflight {
		return e.saasMySQLMigrationCleanupLocked(ctx, op, saasHash(baseline), verifyStopped, log)
	}
	return e.saasMySQLRecycleLocked(ctx, op, saasHash(baseline), verifyStopped, log)
}
