package saasintegration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"regexp"
	"slices"
	"time"
)

const DedicatedDatabaseReadScope = "site.database.read"

var dedicatedDatabasePath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/database(/health)?$")

// Only this projection leaves the node. Never marshal a database resource or
// relay native MySQL output, which can include credentials and account data.
type DedicatedDatabase struct {
	Node       string                  `json:"node_id"`
	Site       string                  `json:"site_id"`
	Instance   string                  `json:"mysql_instance_id"`
	Name       string                  `json:"name"`
	Version    int                     `json:"resource_version"`
	Engine     string                  `json:"engine"`
	Note       string                  `json:"note"`
	Connection string                  `json:"connection,omitempty"`
	Privilege  string                  `json:"privilege,omitempty"`
	Handoff    *MySQLHandoffSourceInfo `json:"handoff,omitempty"`
}

// Contains only registration identifiers and schema settings. Allowed
// destinations are populated per requesting certificate by the HTTP layer.
type MySQLHandoffSourceInfo struct {
	Resource    string                    `json:"source_database_id"`
	Messages    bool                      `json:"mysql_messages"`
	Preparation MySQLHandoffPreparation   `json:"preparation"`
	Targets     []MySQLHandoffSourceGrant `json:"targets"`
}

type DedicatedDatabaseReader func(context.Context, ProvisionKey, string, []string, bool) (*DedicatedDatabase, error)

func serveDedicatedDatabase(cfg Config, node string, w http.ResponseWriter, r *http.Request, site, request, action, scope string, check bool) {
	methods := "GET"
	allowed := r.Method == http.MethodGet
	if request != "" {
		methods, allowed = "GET, PUT", r.Method == http.MethodGet || r.Method == http.MethodPut
	}
	if action != "" {
		methods, allowed = "POST", r.Method == http.MethodPost
	}
	if !allowed {
		methodFailure(w, methods)
		return
	}
	current, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	if !slices.Contains(current.Scopes, scope) || len(current.MySQL) == 0 {
		writeReleaseError(w, errRevoked)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	backup := scope == DatabaseBackupScope
	rotation := scope == DatabaseRotationScope
	recycle := scope == DatabaseRecycleScope
	restore := scope == DatabaseRestoreScope
	purge := scope == DatabasePurgeScope
	migration := scope == DatabaseMigrationScope
	cleanup := scope == DatabaseMigrationCleanupScope
	preflight := (recycle || purge || migration || cleanup) && action == "preflight"
	var input *DatabaseNoteSpec
	var grantInput *DatabaseGrantSpec
	var recycleInput DatabaseRecycleSpec
	var restoreInput DatabaseRestoreSpec
	var purgeInput DatabasePurgeSpec
	var previewInput DatabaseRecyclePreviewSpec
	var move DatabaseMigrationSpec
	var moveCleanup DatabaseMigrationCleanupSpec
	if (recycle || restore || purge || migration || cleanup) && r.URL.RawQuery != "" {
		writeReleaseError(w, errInput)
		return
	}
	if r.Method == http.MethodPut || preflight {
		body, err := receiveBytes(w, r, "application/json", 8192)
		if err != nil {
			writeReleaseError(w, errInput)
			return
		}
		if cleanup {
			if preflight {
				if decodeJSON(body, &moveCleanup.DatabaseMigrationCleanupPreviewSpec) != nil || !moveCleanup.DatabaseMigrationCleanupPreviewSpec.Valid(request) {
					writeReleaseError(w, errInput)
					return
				}
			} else if decodeJSON(body, &moveCleanup) != nil || !moveCleanup.Valid(request) {
				writeReleaseError(w, errInput)
				return
			}
		} else if migration {
			if preflight {
				if decodeJSON(body, &move.DatabaseMigrationPreviewSpec) != nil || !move.DatabaseMigrationPreviewSpec.Valid(site, request) {
					writeReleaseError(w, errInput)
					return
				}
			} else if decodeJSON(body, &move) != nil || !move.Valid(site, request) {
				writeReleaseError(w, errInput)
				return
			}
		} else if preflight && purge {
			if decodeJSON(body, &restoreInput) != nil || !restoreInput.Valid() || restoreInput.RecycleRequest == request {
				writeReleaseError(w, errInput)
				return
			}
		} else if preflight {
			if decodeJSON(body, &previewInput) != nil || !previewInput.Valid() {
				writeReleaseError(w, errInput)
				return
			}
		} else if recycle {
			if decodeJSON(body, &recycleInput) != nil || !recycleInput.Valid() {
				writeReleaseError(w, errInput)
				return
			}
		} else if purge {
			if decodeJSON(body, &purgeInput) != nil || !purgeInput.Valid() || purgeInput.RecycleRequest == request {
				writeReleaseError(w, errInput)
				return
			}
		} else if restore {
			if decodeJSON(body, &restoreInput) != nil || !restoreInput.Valid() || restoreInput.RecycleRequest == request {
				writeReleaseError(w, errInput)
				return
			}
		} else if scope == DatabaseGrantScope {
			var patch DatabaseGrantSpec
			if decodeJSON(body, &patch) != nil || !patch.Valid() {
				writeReleaseError(w, errInput)
				return
			}
			grantInput = &patch
		} else if rotation || backup {
			var patch databaseVersionSpec
			if decodeJSON(body, &patch) != nil || patch.Version < 1 {
				writeReleaseError(w, errInput)
				return
			}
			grantInput = &DatabaseGrantSpec{Version: patch.Version}
		} else {
			var patch DatabaseNoteSpec
			if decodeJSON(body, &patch) != nil || !patch.Valid() {
				writeReleaseError(w, errInput)
				return
			}
			input = &patch
		}
	} else if r.ContentLength != 0 {
		writeReleaseError(w, errInput)
		return
	}
	limit := 5 * time.Second
	if preflight {
		limit = 35 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), limit)
	defer cancel()
	resource, err := resolveManagedSite(ctx, cfg, node, current, site)
	if err != nil {
		failure(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE")
		return
	}
	if resource == "" {
		failure(w, http.StatusNotFound, "DATABASE_NOT_FOUND")
		return
	}
	registered, err := cfg.ReadManagedSite(ctx, resource)
	if err != nil {
		failure(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE")
		return
	}
	if registered == nil || len(registered.Domains) != 1 {
		failure(w, http.StatusNotFound, "DATABASE_NOT_FOUND")
		return
	}
	key := ProvisionKey{Node: node, Principal: current.Principal, Site: site}
	cert := r.TLS.PeerCertificates[0]
	fingerprint := sha256.Sum256(cert.Raw)
	grant := ProvisionGrant{Fingerprint: hex.EncodeToString(fingerprint[:]), Expires: cert.NotAfter.Unix()}
	authorized := func() bool {
		latest, err := machineAccess(cfg, node, r)
		return ctx.Err() == nil && err == nil && managedAdmissionEqual(current, latest) && slices.Contains(latest.Scopes, scope) &&
			slices.Equal(current.MySQL, latest.MySQL) && slices.Equal(current.ProvisionDomains, latest.ProvisionDomains) &&
			slices.Equal(current.ProvisionExact, latest.ProvisionExact) &&
			authorizeManagedBinding(cfg.Allowlist, key, resource, registered.Domains[0], grant, scope)
	}
	if !authorized() {
		writeReleaseError(w, errRevoked)
		return
	}
	select {
	case cfg.databaseReadSlots <- struct{}{}:
		defer func() { <-cfg.databaseReadSlots }()
	default:
		w.Header().Set("Retry-After", "1")
		failure(w, http.StatusServiceUnavailable, "DATABASE_BUSY")
		return
	}
	activation := ActivationKey{Node: node, Principal: current.Principal, Site: site, Request: request}
	if cleanup {
		serveDatabaseMigrationCleanup(ctx, cfg, w, r, activation, resource, current.MySQL, action, preflight, &moveCleanup, grant, authorized)
		return
	}
	if migration {
		serveDatabaseMigration(ctx, cfg, w, r, activation, resource, current.MySQL, action, preflight, &move, grant, authorized)
		return
	}
	if preflight && purge {
		out, err := cfg.DatabasePurgePreflight(ctx, activation, resource, current.MySQL, restoreInput, grant, authorized)
		if !authorized() || errors.Is(err, ErrActivationDenied) {
			writeReleaseError(w, errRevoked)
			return
		}
		expiry, expiryErr := time.Parse(time.RFC3339, out.ExpiresAt)
		switch {
		case errors.Is(err, ErrActivationMissing):
			failure(w, http.StatusNotFound, "DATABASE_PURGE_NOT_FOUND")
		case errors.Is(err, ErrActivationConflict):
			failure(w, http.StatusConflict, "DATABASE_PURGE_CONFLICT")
		case errors.Is(err, ErrActivationBusy):
			failure(w, http.StatusConflict, "DATABASE_BUSY")
		case err != nil || out.Node != node || out.Site != site || out.Request != request || !ValidManagedDatabaseName(site, out.DatabaseName) || out.DatabaseRestoreSpec != restoreInput ||
			!out.Backup.Valid() || out.Backup.SHA256 != restoreInput.ArchiveSHA256 || !out.RemoveDedicatedAccount || !out.RemoveRecycleArchive ||
			!idPattern.MatchString(out.Token) || expiryErr != nil || !expiry.After(time.Now()):
			failure(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE")
		default:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			_ = json.NewEncoder(w).Encode(out)
		}
		return
	}
	if preflight {
		out, err := cfg.DatabaseRecyclePreflight(ctx, activation, resource, current.MySQL, previewInput, grant, authorized)
		if !authorized() || errors.Is(err, ErrActivationDenied) {
			writeReleaseError(w, errRevoked)
			return
		}
		expiry, expiryErr := time.Parse(time.RFC3339, out.ExpiresAt)
		switch {
		case errors.Is(err, ErrActivationMissing):
			failure(w, http.StatusNotFound, "DATABASE_RECYCLE_NOT_FOUND")
		case errors.Is(err, ErrActivationConflict):
			failure(w, http.StatusConflict, "DATABASE_RECYCLE_CONFLICT")
		case errors.Is(err, ErrActivationBusy):
			failure(w, http.StatusConflict, "DATABASE_BUSY")
		case err != nil || out.Node != node || out.Site != site || out.Request != request || !ValidManagedDatabaseName(site, out.DatabaseName) ||
			out.DatabaseRecyclePreviewSpec != previewInput || !idPattern.MatchString(out.Token) || expiryErr != nil || !expiry.After(time.Now()):
			failure(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE")
		default:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			_ = json.NewEncoder(w).Encode(out)
		}
		return
	}
	if scope == DatabaseGrantScope || rotation || backup || recycle || restore || purge {
		if action == "" {
			action = "status"
			if r.Method == http.MethodPut {
				action = "submit"
			}
		}
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		backend, errorPrefix := cfg.DatabaseGrant, "DATABASE_GRANT_"
		if rotation {
			backend, errorPrefix = cfg.DatabaseRotation, "DATABASE_ROTATION_"
		} else if backup {
			backend, errorPrefix = cfg.DatabaseBackup, "DATABASE_BACKUP_"
		}
		var out DatabaseTaskReceipt
		if recycle {
			errorPrefix = "DATABASE_RECYCLE_"
			var confirmed *DatabaseRecycleSpec
			if action == "submit" {
				confirmed = &recycleInput
			}
			out, err = cfg.DatabaseRecycle(ctx, activation, resource, current.MySQL, action, confirmed, grant, ip, authorized)
		} else if purge {
			errorPrefix = "DATABASE_PURGE_"
			var in *DatabasePurgeSpec
			if action == "submit" {
				in = &purgeInput
			}
			out, err = cfg.DatabasePurge(ctx, activation, resource, current.MySQL, action, in, grant, ip, authorized)
		} else if restore {
			errorPrefix = "DATABASE_RESTORE_"
			var input *DatabaseRestoreSpec
			if action == "submit" {
				input = &restoreInput
			}
			out, err = cfg.DatabaseRestore(ctx, activation, resource, current.MySQL, action, input, grant, ip, authorized)
		} else {
			out, err = backend(ctx, activation, resource, current.MySQL, action, grantInput, grant, ip, authorized)
		}
		if !authorized() || errors.Is(err, ErrActivationDenied) {
			writeReleaseError(w, errRevoked)
			return
		}
		resultVersion := out.BaseVersion
		succeeded := out.State == "succeeded"
		if succeeded && !backup {
			resultVersion++
		}
		withArtifact := backup || recycle
		validArtifact := withArtifact && succeeded && out.Backup.Valid() || (!withArtifact || !succeeded) && out.Backup == nil
		validLevel := scope == DatabaseGrantScope && validDatabasePrivilege(out.Level) || scope != DatabaseGrantScope && out.Level == ""
		switch {
		case errors.Is(err, ErrActivationMissing):
			failure(w, http.StatusNotFound, errorPrefix+"NOT_FOUND")
		case errors.Is(err, ErrActivationConflict):
			failure(w, http.StatusConflict, errorPrefix+"CONFLICT")
		case errors.Is(err, ErrActivationBusy):
			failure(w, http.StatusConflict, "DATABASE_BUSY")
		case err != nil || out.Node != node || out.Site != site || out.Request != request || !idPattern.MatchString(out.Task) ||
			out.BaseVersion < 1 || !validLevel || !validArtifact || !ValidDatabaseTaskBlocker(out.Blocker, scope) ||
			!slices.Contains([]string{"queued", "running", "interrupted", "failed", "cancelled", "succeeded"}, out.State) ||
			out.Version != resultVersion:
			failure(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE")
		default:
			w.Header().Set("Content-Type", "application/json")
			if action == "submit" || action == "continue" {
				w.WriteHeader(http.StatusAccepted)
			}
			_ = json.NewEncoder(w).Encode(out)
		}
		return
	}
	if request != "" {
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		out, err := cfg.DatabaseNote(ctx, ActivationKey{Node: node, Principal: current.Principal, Site: site, Request: request}, resource, current.MySQL, input, ip, authorized)
		if !authorized() || errors.Is(err, ErrActivationDenied) {
			writeReleaseError(w, errRevoked)
			return
		}
		switch {
		case errors.Is(err, ErrActivationMissing):
			failure(w, http.StatusNotFound, "DATABASE_NOTE_NOT_FOUND")
		case errors.Is(err, ErrActivationConflict):
			failure(w, http.StatusConflict, "DATABASE_NOTE_CONFLICT")
		case errors.Is(err, ErrActivationBusy):
			failure(w, http.StatusConflict, "DATABASE_BUSY")
		case err != nil || out.Node != node || out.Site != site || out.Request != request ||
			out.BaseVersion < 1 || out.Version != out.BaseVersion+1:
			failure(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE")
		default:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(out)
		}
		return
	}
	out, err := cfg.ReadDedicatedDatabase(ctx, key, resource, current.MySQL, check)
	if !authorized() {
		writeReleaseError(w, errRevoked)
		return
	}
	if errors.Is(err, ErrActivationConflict) {
		failure(w, http.StatusConflict, "DATABASE_BINDING_CHANGED")
		return
	}
	if err != nil {
		failure(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE")
		return
	}
	if out == nil {
		failure(w, http.StatusNotFound, "DATABASE_NOT_FOUND")
		return
	}
	if out.Node != node || out.Site != site || !ValidManagedDatabaseName(site, out.Name) || out.Engine != "mysql" ||
		out.Version < 1 || !slices.Contains(current.MySQL, out.Instance) ||
		check && !slices.Contains([]string{"verified", "unavailable"}, out.Connection) || !check && out.Connection != "" ||
		out.Connection == "verified" && !slices.Contains([]string{"readonly", "readwrite", "admin"}, out.Privilege) ||
		out.Connection != "verified" && out.Privilege != "" {
		failure(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE")
		return
	}
	if info := out.Handoff; info != nil {
		out.Handoff = nil
		if cfg.EnableSiteMySQLSourceHandoff && idPattern.MatchString(info.Resource) && info.Preparation.Valid(info.Messages) {
			copy := *info
			copy.Targets = nil
			for _, target := range current.MySQLHandoffSources {
				if target.SourceInstance != out.Instance {
					continue
				}
				spec := SiteLifecycleSpec{TargetNode: target.TargetNode, SourceMySQL: MySQLHandoffSourceBinding{
					Database: info.Resource, Instance: out.Instance, Version: out.Version, TargetInstance: target.TargetInstance, Messages: info.Messages,
				}}
				if AuthorizeMySQLSourceHandoff(cfg.Allowlist, key, resource, registered.Domains[0], grant, spec) {
					copy.Targets = append(copy.Targets, target)
				}
			}
			if len(copy.Targets) > 0 {
				out.Handoff = &copy
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
