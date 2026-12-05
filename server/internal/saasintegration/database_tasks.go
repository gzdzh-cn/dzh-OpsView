package saasintegration

import (
	"context"
	"regexp"
	"slices"
	"time"
)

const (
	DatabaseGrantScope    = "site.database.grant"
	DatabaseRotationScope = "site.database.rotate"
	DatabaseBackupScope   = "site.database.backup"
	DatabaseRecycleScope  = "site.database.recycle"
	DatabaseRestoreScope  = "site.database.restore"
	DatabasePurgeScope    = "site.database.purge"
)

var databaseGrantPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/database/grant-requests/([a-f0-9]{32})(/continue|/cancel)?$")

var databaseRotationPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/database/rotation-requests/([a-f0-9]{32})(/continue|/cancel)?$")

var databaseBackupPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/database/backup-requests/([a-f0-9]{32})(/continue|/cancel)?$")

var databaseRecyclePath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/database/recycle-requests/([a-f0-9]{32})(/preflight|/continue|/cancel)?$")

var databaseRestorePath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/database/restore-requests/([a-f0-9]{32})(/continue|/cancel)?$")

type DatabaseRestoreSpec struct {
	Version        int            `json:"resource_version"`
	Stopped        SitePolicySpec `json:"stopped_site"`
	RecycleRequest string         `json:"recycle_request_id"`
	ArchiveSHA256  string         `json:"archive_sha256"`
}

func (s DatabaseRestoreSpec) Valid() bool {
	return s.Version > 1 && s.Stopped.Valid() && s.Stopped.PolicyVersion >= 2 && s.Stopped.Mode == "disabled" && idPattern.MatchString(s.RecycleRequest) && certPattern.MatchString(s.ArchiveSHA256)
}

type DatabaseRestoreBackend func(context.Context, ActivationKey, string, []string, string, *DatabaseRestoreSpec, ProvisionGrant, string, func() bool) (DatabaseTaskReceipt, error)

var databasePurgePath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/database/purge-requests/([a-f0-9]{32})(/preflight|/continue|/cancel)?$")

type DatabasePurgeSpec struct {
	DatabaseRestoreSpec
	Token string `json:"preflight_token"`
}

func (s DatabasePurgeSpec) Valid() bool {
	return s.DatabaseRestoreSpec.Valid() && idPattern.MatchString(s.Token)
}

type DatabasePurgePreview struct {
	Node         string `json:"node_id"`
	Site         string `json:"site_id"`
	Request      string `json:"request_id"`
	DatabaseName string `json:"database_name"`
	DatabaseRestoreSpec
	Backup                 DatabaseArtifact `json:"backup"`
	RemoveDedicatedAccount bool             `json:"remove_dedicated_account"`
	RemoveRecycleArchive   bool             `json:"remove_recycle_archive"`
	Token                  string           `json:"preflight_token"`
	ExpiresAt              string           `json:"expires_at"`
}

type DatabasePurgePreflightBackend func(context.Context, ActivationKey, string, []string, DatabaseRestoreSpec, ProvisionGrant, func() bool) (DatabasePurgePreview, error)
type DatabasePurgeBackend func(context.Context, ActivationKey, string, []string, string, *DatabasePurgeSpec, ProvisionGrant, string, func() bool) (DatabaseTaskReceipt, error)

type DatabaseArtifact struct {
	SHA256    string `json:"sha256"`
	Bytes     int64  `json:"bytes"`
	CreatedAt string `json:"created_at"`
}

func (a *DatabaseArtifact) Valid() bool {
	if a == nil || !certPattern.MatchString(a.SHA256) || a.Bytes <= 0 {
		return false
	}
	t, err := time.Parse(time.RFC3339, a.CreatedAt)
	return err == nil && !t.IsZero()
}

type databaseVersionSpec struct {
	Version int `json:"resource_version"`
}

type DatabaseGrantSpec struct {
	Version  int    `json:"resource_version"`
	Expected string `json:"expected_privilege"`
	Level    string `json:"privilege"`
}

type DatabaseRecycleSpec struct {
	Version int            `json:"resource_version"`
	Stopped SitePolicySpec `json:"stopped_site"`
	Token   string         `json:"preflight_token"`
}

type DatabaseRecyclePreviewSpec struct {
	Version int            `json:"resource_version"`
	Stopped SitePolicySpec `json:"stopped_site"`
}

func (s DatabaseRecyclePreviewSpec) Valid() bool {
	return s.Version > 0 && s.Stopped.Valid() && s.Stopped.Mode == "disabled"
}

type DatabaseRecyclePreview struct {
	Node         string `json:"node_id"`
	Site         string `json:"site_id"`
	Request      string `json:"request_id"`
	DatabaseName string `json:"database_name"`
	DatabaseRecyclePreviewSpec
	Token     string `json:"preflight_token"`
	ExpiresAt string `json:"expires_at"`
}

func (s DatabaseRecycleSpec) Valid() bool {
	return s.Version > 0 && s.Stopped.Valid() && s.Stopped.Mode == "disabled" && idPattern.MatchString(s.Token)
}

func (s DatabaseGrantSpec) Valid() bool {
	return s.Version > 0 && s.Expected != s.Level && validDatabasePrivilege(s.Expected) && validDatabasePrivilege(s.Level)
}

func validDatabasePrivilege(level string) bool {
	return slices.Contains([]string{"readonly", "readwrite", "admin"}, level)
}

type DatabaseTaskReceipt struct {
	Node        string            `json:"node_id"`
	Site        string            `json:"site_id"`
	Request     string            `json:"request_id"`
	Task        string            `json:"task_id"`
	BaseVersion int               `json:"base_resource_version"`
	Version     int               `json:"resource_version"`
	Level       string            `json:"privilege,omitempty"`
	State       string            `json:"state"`
	Blocker     string            `json:"blocker,omitempty"`
	CanContinue bool              `json:"can_continue"`
	CanCancel   bool              `json:"can_cancel"`
	Backup      *DatabaseArtifact `json:"backup,omitempty"`
}

type DatabaseTaskBackend func(context.Context, ActivationKey, string, []string, string, *DatabaseGrantSpec, ProvisionGrant, string, func() bool) (DatabaseTaskReceipt, error)

type DatabaseRecyclePreflightBackend func(context.Context, ActivationKey, string, []string, DatabaseRecyclePreviewSpec, ProvisionGrant, func() bool) (DatabaseRecyclePreview, error)

type DatabaseRecycleBackend func(context.Context, ActivationKey, string, []string, string, *DatabaseRecycleSpec, ProvisionGrant, string, func() bool) (DatabaseTaskReceipt, error)

func ValidDatabaseTaskBlocker(code, scope string) bool {
	if scope == DatabaseBackupScope {
		return slices.Contains([]string{"", "AUTHORIZATION_CHANGED", "DATABASE_BACKUP_BASELINE_CHANGED", "DATABASE_BACKUP_RESULT_UNCONFIRMED"}, code)
	}
	if scope == DatabaseMigrationCleanupScope {
		return slices.Contains([]string{"", "AUTHORIZATION_CHANGED", "DATABASE_MIGRATION_CLEANUP_BASELINE_CHANGED", "DATABASE_MIGRATION_CLEANUP_RESULT_UNCONFIRMED"}, code)
	}
	if scope == DatabaseMigrationScope {
		return slices.Contains([]string{"", "AUTHORIZATION_CHANGED", "DATABASE_MIGRATION_BASELINE_CHANGED", "DATABASE_MIGRATION_RESULT_UNCONFIRMED"}, code)
	}
	if scope == DatabasePurgeScope {
		return slices.Contains([]string{"", "AUTHORIZATION_CHANGED", "DATABASE_PURGE_BASELINE_CHANGED", "DATABASE_PURGE_RESULT_UNCONFIRMED"}, code)
	}
	if scope == DatabaseRestoreScope {
		return slices.Contains([]string{"", "AUTHORIZATION_CHANGED", "DATABASE_RESTORE_BASELINE_CHANGED", "DATABASE_RESTORE_RESULT_UNCONFIRMED"}, code)
	}
	if scope == DatabaseRecycleScope {
		return slices.Contains([]string{"", "AUTHORIZATION_CHANGED", "DATABASE_RECYCLE_BASELINE_CHANGED", "DATABASE_RECYCLE_RESULT_UNCONFIRMED"}, code)
	}
	if scope == DatabaseRotationScope {
		return slices.Contains([]string{"", "AUTHORIZATION_CHANGED", "DATABASE_ROTATION_BASELINE_CHANGED", "DATABASE_ROTATION_RESULT_UNCONFIRMED"}, code)
	}
	return slices.Contains([]string{"", "AUTHORIZATION_CHANGED", "DATABASE_GRANT_BASELINE_CHANGED", "DATABASE_GRANT_RESULT_UNCONFIRMED"}, code)
}

func AuthorizeDatabaseMutation(path string, key ActivationKey, resource, domain, instance, scope string, grant ProvisionGrant) bool {
	if scope != DatabaseGrantScope && scope != DatabaseRotationScope && scope != DatabaseBackupScope && scope != DatabaseRecycleScope && scope != DatabaseRestoreScope && scope != DatabasePurgeScope && scope != DatabaseMigrationScope && scope != DatabaseMigrationCleanupScope {
		return false
	}
	if !key.Valid() || !authorizeManagedBinding(path, ProvisionKey{Node: key.Node, Principal: key.Principal, Site: key.Site}, resource, domain, grant, scope) {
		return false
	}
	policy, err := readAllowlist(path)
	if err != nil || policy.NodeID != key.Node {
		return false
	}
	client := policy.Clients[grant.Fingerprint]
	return client.Principal == key.Principal && slices.Contains(client.Scopes, scope) && slices.Contains(client.MySQL, instance)
}
