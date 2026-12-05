package saasintegration

import (
	"context"
	"net"
	"net/http"
	"regexp"
	"slices"
	"time"
)

const DatabaseMigrationCleanupScope = "site.database.migration.cleanup"

var databaseMigrationCleanupPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/database/migration-cleanup-requests/([a-f0-9]{32})(/preflight|/continue|/cancel)?$")

type DatabaseMigrationCleanupPreviewSpec struct {
	DatabaseRecyclePreviewSpec
	MoveRequest   string `json:"migration_request_id"`
	ArchiveSHA256 string `json:"archive_sha256"`
}

func (s DatabaseMigrationCleanupPreviewSpec) Valid(request string) bool {
	return s.DatabaseRecyclePreviewSpec.Valid() && s.Stopped.PolicyVersion >= 2 &&
		idPattern.MatchString(s.MoveRequest) && s.MoveRequest != request && certPattern.MatchString(s.ArchiveSHA256)
}

type DatabaseMigrationCleanupSpec struct {
	DatabaseMigrationCleanupPreviewSpec
	Token string `json:"preflight_token"`
}

func (s DatabaseMigrationCleanupSpec) Valid(request string) bool {
	return s.DatabaseMigrationCleanupPreviewSpec.Valid(request) && idPattern.MatchString(s.Token)
}

type DatabaseMigrationCleanupPreview struct {
	Node    string `json:"node_id"`
	Site    string `json:"site_id"`
	Request string `json:"request_id"`
	DatabaseMigrationCleanupPreviewSpec
	SourceName     string           `json:"source_name"`
	SourceInstance string           `json:"source_instance_id"`
	ActiveInstance string           `json:"active_instance_id"`
	Backup         DatabaseArtifact `json:"retained_backup"`
	Token          string           `json:"preflight_token"`
	ExpiresAt      string           `json:"expires_at"`
}

type DatabaseMigrationCleanupReceipt struct {
	DatabaseTaskReceipt
	MoveRequest    string `json:"migration_request_id"`
	SourceName     string `json:"source_name"`
	SourceInstance string `json:"source_instance_id"`
	ActiveInstance string `json:"active_instance_id"`
}

type DatabaseMigrationCleanupPreflightBackend func(context.Context, ActivationKey, string, []string, DatabaseMigrationCleanupPreviewSpec, ProvisionGrant, func() bool) (DatabaseMigrationCleanupPreview, error)
type DatabaseMigrationCleanupBackend func(context.Context, ActivationKey, string, []string, string, *DatabaseMigrationCleanupSpec, ProvisionGrant, string, func() bool) (DatabaseMigrationCleanupReceipt, error)

func serveDatabaseMigrationCleanup(ctx context.Context, cfg Config, w http.ResponseWriter, r *http.Request, key ActivationKey,
	resource string, instances []string, action string, preflight bool, input *DatabaseMigrationCleanupSpec, grant ProvisionGrant, authorized func() bool) {
	respond := databaseMoveResponder(w, authorized, "DATABASE_MIGRATION_CLEANUP_")
	scoped := func(source, active, name, move string) bool {
		return slices.Contains(instances, source) && slices.Contains(instances, active) && ValidManagedDatabaseName(key.Site, name) &&
			idPattern.MatchString(move) && move != key.Request
	}
	if preflight {
		out, err := cfg.DatabaseMigrationCleanupPreflight(ctx, key, resource, instances, input.DatabaseMigrationCleanupPreviewSpec, grant, authorized)
		exp, expErr := time.Parse(time.RFC3339, out.ExpiresAt)
		respond(http.StatusOK, out, err, out.Node == key.Node && out.Site == key.Site && out.Request == key.Request &&
			out.DatabaseMigrationCleanupPreviewSpec == input.DatabaseMigrationCleanupPreviewSpec && out.Backup.Valid() && out.Backup.SHA256 == input.ArchiveSHA256 &&
			scoped(out.SourceInstance, out.ActiveInstance, out.SourceName, out.MoveRequest) && idPattern.MatchString(out.Token) && expErr == nil && exp.After(time.Now()))
		return
	}
	code := http.StatusOK
	if action == "" {
		action = "status"
		if r.Method == http.MethodPut {
			action = "submit"
		}
	}
	if action != "submit" {
		input = nil
	}
	if action == "submit" || action == "continue" {
		code = http.StatusAccepted
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	out, err := cfg.DatabaseMigrationCleanup(ctx, key, resource, instances, action, input, grant, ip, authorized)
	respond(code, out, err, out.Node == key.Node && out.Site == key.Site && out.Request == key.Request && out.Version == out.BaseVersion && out.BaseVersion > 0 &&
		idPattern.MatchString(out.Task) && out.Level == "" && out.Backup == nil && scoped(out.SourceInstance, out.ActiveInstance, out.SourceName, out.MoveRequest) &&
		slices.Contains([]string{"queued", "running", "interrupted", "failed", "cancelled", "succeeded"}, out.State) && ValidDatabaseTaskBlocker(out.Blocker, DatabaseMigrationCleanupScope))
}
