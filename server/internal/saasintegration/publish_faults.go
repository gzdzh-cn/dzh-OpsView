package saasintegration

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

var publishFaultsPath = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/publish-faults/([a-f0-9]{32})$")

type publishFault struct {
	ID    string    `json:"id"`
	Stage string    `json:"stage"`
	Code  string    `json:"code"`
	Time  time.Time `json:"occurred_at"`
}

func publishFailureCode(code string) bool {
	switch code {
	case "RELEASE_DELTA_BASELINE_INVALID", "RELEASE_DELTA_UNSUPPORTED", "RELEASE_STORE_UNAVAILABLE", "RELEASE_STAGING_FULL",
		"RELEASE_DIGEST_MISMATCH", "RELEASE_INCOMPLETE", "CANDIDATE_UNAVAILABLE", "CANDIDATE_FAILED",
		"ACTIVATION_UNAVAILABLE", "ACTIVATION_RECONCILIATION_REQUIRED", "ACTIVATION_FAILED":
		return true
	}
	return false
}

func (s *releaseInbox) recordPublishFault(key releaseRecord, stage, code string) {
	if s == nil || key.Namespace != "" || !publishFailureCode(code) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.boundRecord(key); err != nil {
		return
	}
	id := hashBytes([]byte(stage + ":" + code))
	dir := requestKey(key)
	name := "fault-" + id
	if _, err := s.root.Lstat(dir + "/" + name); !errors.Is(err, os.ErrNotExist) {
		return
	}
	data, err := json.Marshal(publishFault{ID: id, Stage: stage, Code: code, Time: time.Now().UTC()})
	if err == nil {
		_ = writeReceiptFile(s.root, dir, name, data)
	}
}

// Only machine-authenticated requests for a prepared or registered site can
// read and acknowledge its own original upload's private fault records.
func servePublishFaults(cfg Config, node string, w http.ResponseWriter, r *http.Request, site, request string) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		methodFailure(w, "GET, POST")
		return
	}
	client, err := machineAccess(cfg, node, r)
	if err != nil || !slices.Contains(client.Scopes, "release.read") {
		writeReleaseError(w, errRevoked)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	resource, err := resolveManagedSite(r.Context(), cfg, node, client, site)
	if err != nil || resource == "" {
		writeReleaseError(w, errRevoked)
		return
	}
	key := releaseRecord{releaseReceipt: releaseReceipt{Node: node, Site: site, Request: request}, Principal: client.Principal}
	dir := requestKey(key)
	s := cfg.inbox
	s.mu.Lock()
	defer s.mu.Unlock()
	if latest, err := machineAccess(cfg, node, r); err != nil || !managedAdmissionEqual(client, latest) || !slices.Contains(latest.Scopes, "release.read") {
		writeReleaseError(w, errRevoked)
		return
	}
	_, err = s.boundRecord(key)
	if err != nil && err != errReleaseMissing {
		writeReleaseError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodPost {
		if !slices.Contains(client.Scopes, "release.write") {
			writeReleaseError(w, errRevoked)
			return
		}
		var body struct {
			IDs []string `json:"ids"`
		}
		raw, readErr := receiveBytes(w, r, "application/json", 4096)
		if readErr != nil || decodeJSON(raw, &body) != nil || len(body.IDs) < 1 || len(body.IDs) > 16 {
			writeReleaseError(w, errInput)
			return
		}
		for _, id := range body.IDs {
			if !certPattern.MatchString(id) {
				writeReleaseError(w, errInput)
				return
			}
		}
		for _, id := range body.IDs {
			if err := s.root.Remove(dir + "/fault-" + id); err != nil && !errors.Is(err, os.ErrNotExist) {
				writeReleaseError(w, errInbox)
				return
			}
		}
		if err == nil && syncDir(s.root, dir) != nil {
			writeReleaseError(w, errInbox)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"acked": true})
		return
	}
	faults := make([]publishFault, 0)
	if err == nil {
		root, err := s.root.OpenRoot(dir)
		if err != nil {
			writeReleaseError(w, errInbox)
			return
		}
		defer root.Close()
		entries, err := os.ReadDir(root.Name())
		if err != nil || len(entries) > maxReleaseFiles+50 {
			writeReleaseError(w, errInbox)
			return
		}
		for _, entry := range entries {
			id, ok := strings.CutPrefix(entry.Name(), "fault-")
			if !ok || !certPattern.MatchString(id) {
				continue
			}
			raw, err := loadInboxFile(root, entry.Name(), 1024)
			var f publishFault
			if err != nil || decodeJSON(raw, &f) != nil || f.ID != id || !publishFailureCode(f.Code) || hashBytes([]byte(f.Stage+":"+f.Code)) != id {
				writeReleaseError(w, errInbox)
				return
			}
			faults = append(faults, f)
			if len(faults) == 16 {
				break
			}
		}
	}
	_ = json.NewEncoder(w).Encode(faults)
}
