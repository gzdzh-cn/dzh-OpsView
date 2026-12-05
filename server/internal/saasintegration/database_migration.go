package saasintegration

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"regexp"
	"slices"
	"time"
)

const DatabaseMigrationScope = "site.database.migrate"

var databaseMigrationPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/database/migration-requests/([a-f0-9]{32})(/preflight|/continue|/cancel)?$")

type DatabaseMigrationPreflightBackend func(context.Context, ActivationKey, string, []string, DatabaseMigrationPreviewSpec, ProvisionGrant, func() bool) (DatabaseMigrationPreview, error)
type DatabaseMigrationBackend func(context.Context, ActivationKey, string, []string, string, *DatabaseMigrationSpec, ProvisionGrant, string, func() bool) (DatabaseMigrationReceipt, error)

type DatabaseMigrationPreviewSpec struct {
	DatabaseRecyclePreviewSpec
	TargetInstance string `json:"target_instance_id"`
	TargetVersion  int    `json:"target_instance_version"`
	TargetLabel    string `json:"target_label,omitempty"`
}

func (s DatabaseMigrationPreviewSpec) Valid(site, request string) bool {
	name, _ := MigrationDatabaseNames(site, s.TargetLabel, request)
	return s.DatabaseRecyclePreviewSpec.Valid() && s.Stopped.PolicyVersion >= 2 &&
		idPattern.MatchString(s.TargetInstance) && s.TargetVersion > 0 && name != ""
}

type DatabaseMigrationSpec struct {
	DatabaseMigrationPreviewSpec
	Token string `json:"preflight_token"`
}

func (s DatabaseMigrationSpec) Valid(site, request string) bool {
	return s.DatabaseMigrationPreviewSpec.Valid(site, request) && idPattern.MatchString(s.Token)
}

type DatabaseMigrationPreview struct {
	Node           string `json:"node_id"`
	Site           string `json:"site_id"`
	Request        string `json:"request_id"`
	SourceInstance string `json:"source_instance_id"`
	SourceName     string `json:"source_name"`
	TargetName     string `json:"target_name"`
	DatabaseMigrationPreviewSpec
	Token     string `json:"preflight_token"`
	ExpiresAt string `json:"expires_at"`
}

type DatabaseMigrationReceipt struct {
	DatabaseTaskReceipt
	SourceInstance string `json:"source_instance_id"`
	SourceName     string `json:"source_name"`
	TargetInstance string `json:"target_instance_id"`
	TargetName     string `json:"target_name"`
}

func ValidManagedDatabaseName(site, name string) bool {
	original, _ := ProvisionDatabaseNames(site)
	if original == "" || len(name) < len(original) || name[:len(original)] != original {
		return false
	}
	if name == original {
		return true
	}
	if name[len(original)] != '_' || len(name) == len(original)+1 {
		return false
	}
	expected, _ := MigrationDatabaseNames(site, name[len(original)+1:], site)
	return name == expected
}

func serveDatabaseMigration(ctx context.Context, cfg Config, w http.ResponseWriter, r *http.Request,
	key ActivationKey, resource string, instances []string, action string, preflight bool,
	input *DatabaseMigrationSpec, grant ProvisionGrant, authorized func() bool) {
	respond := databaseMoveResponder(w, authorized, "DATABASE_MIGRATION_")
	isScoped := func(source, target, oldName, newName string) bool {
		return slices.Contains(instances, source) && slices.Contains(instances, target) &&
			ValidManagedDatabaseName(key.Site, oldName) && ValidManagedDatabaseName(key.Site, newName) &&
			(source != target || oldName != newName)
	}
	if preflight {
		out, err := cfg.DatabaseMigrationPreflight(ctx, key, resource, instances, input.DatabaseMigrationPreviewSpec, grant, authorized)
		name, _ := MigrationDatabaseNames(key.Site, input.TargetLabel, key.Request)
		expiry, expiryErr := time.Parse(time.RFC3339, out.ExpiresAt)
		respond(http.StatusOK, out, err, out.Node == key.Node && out.Site == key.Site && out.Request == key.Request &&
			out.DatabaseMigrationPreviewSpec == input.DatabaseMigrationPreviewSpec && out.TargetName == name &&
			isScoped(out.SourceInstance, out.TargetInstance, out.SourceName, out.TargetName) && idPattern.MatchString(out.Token) &&
			expiryErr == nil && expiry.After(time.Now()))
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
	out, err := cfg.DatabaseMigration(ctx, key, resource, instances, action, input, grant, ip, authorized)
	version := out.BaseVersion
	artifact := out.Backup == nil
	if out.State == "succeeded" {
		version++
		artifact = out.Backup.Valid()
	}
	respond(code, out, err, out.Node == key.Node && out.Site == key.Site && out.Request == key.Request &&
		idPattern.MatchString(out.Task) && out.BaseVersion > 0 && out.Version == version && out.Level == "" && artifact &&
		isScoped(out.SourceInstance, out.TargetInstance, out.SourceName, out.TargetName) &&
		slices.Contains([]string{"queued", "running", "interrupted", "failed", "cancelled", "succeeded"}, out.State) &&
		ValidDatabaseTaskBlocker(out.Blocker, DatabaseMigrationScope))
}

func databaseMoveResponder(w http.ResponseWriter, authorized func() bool, prefix string) func(int, any, error, bool) {
	return func(code int, value any, err error, valid bool) {
		switch {
		case !authorized() || errors.Is(err, ErrActivationDenied):
			writeReleaseError(w, errRevoked)
		case errors.Is(err, ErrActivationMissing):
			failure(w, http.StatusNotFound, prefix+"NOT_FOUND")
		case errors.Is(err, ErrActivationConflict):
			failure(w, http.StatusConflict, prefix+"CONFLICT")
		case errors.Is(err, ErrActivationBusy):
			failure(w, http.StatusConflict, "DATABASE_BUSY")
		case err != nil || !valid:
			failure(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE")
		default:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(value)
		}
	}
}
