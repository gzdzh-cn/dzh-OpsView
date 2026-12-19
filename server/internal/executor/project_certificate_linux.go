package executor

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"opsview/internal/security"
)

// The panel passes its configured contact only after the operator accepted
// the ACME terms. The caller holds siteMu, including during HTTP-01 cleanup.
func (web projectWeb) ensureProjectCertificate(ctx context.Context, p projectRecord, call saasintegration.ProjectCall, contact string, preview bool) (libraryCertificate, error) {
	e := web.engine
	existing, err := e.projectCertificate(p.Domain)
	if err == nil && (call.Action != "certificate" || existing.RenewalSource != "project" || time.Until(existing.Expires) > 30*24*time.Hour) {
		return existing, nil
	}
	if err != nil && !errors.Is(err, errProjectCertificateMissing) {
		return existing, err
	}
	if !saasintegration.ValidACMEContact(contact) || strings.HasSuffix(p.Domain, ".localhost") || !call.CanIssueCertificate(projectPolicy, p.Domain) {
		return existing, errors.New("project needs a matching certificate or authorized HTTP-01")
	}
	if preview {
		return existing, nil
	}
	provider, cleanup, err := e.managedHTTPProvider(ctx, []string{p.Domain}, func(string) {})
	if cleanup != nil {
		defer cleanup()
	}
	if err != nil {
		return existing, err
	}
	stage, err := os.MkdirTemp(e.Root, ".project-acme-")
	if err != nil {
		return existing, err
	}
	defer os.RemoveAll(stage)
	if err = os.Mkdir(filepath.Join(stage, "cert"), 0700); err != nil {
		return existing, err
	}
	resource := model.Resource{Config: model.Config{"domains": p.Domain, "email": contact, "acceptACMETerms": true}}
	if err = e.obtainCertificate(ctx, resource, stage, provider, false); err != nil {
		return existing, err
	}
	cert, key, err := readSiteCertificate(stage)
	if err != nil {
		return existing, err
	}
	record := libraryCertificate{ID: security.ID(), Method: "http", Source: "letsencrypt", RenewalSource: "project"}
	if err = setLibraryMaterial(&record, cert, key); err != nil {
		return existing, err
	}
	if len(record.Domains) != 1 || record.Domains[0] != p.Domain || record.NotBefore.After(time.Now()) || !record.Expires.After(time.Now()) || !record.Expires.After(existing.Expires) || !call.CanIssueCertificate(projectPolicy, p.Domain) {
		return existing, errSaaSConflict
	}
	return record, e.saveLibraryVersion(record)
}

func (web projectWeb) refreshProjectCertificate(w http.ResponseWriter, r *http.Request, p projectRecord, call saasintegration.ProjectCall) error {
	if err := web.projectOwned(p, call.Code); err != nil {
		return err
	}
	row, err := web.ensureProjectCertificate(r.Context(), p, call, r.Header.Get("OpsView-ACME-Contact"), false)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(web.config(call.Code))
	if err != nil {
		return err
	}
	if !strings.Contains(string(raw), "/cert/"+row.ID+"/fullchain.pem;") {
		if !call.AllowsDomain(projectPolicy, p.Domain) {
			return errSaaSConflict
		}
		if err = web.apply(r.Context(), p); err != nil {
			return err
		}
	}
	return json.NewEncoder(w).Encode(model.Config{"site_id": p.Site, "expires": row.Expires, "fingerprint": row.Fingerprint})
}
