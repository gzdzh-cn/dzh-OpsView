package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"opsview/internal/logic"
	"opsview/internal/model"
	"opsview/internal/preferences"
	"opsview/internal/security"
)

func caddyCertificateID(site string, domains []string) string {
	domains = slices.Clone(domains)
	slices.Sort(domains)
	return security.Hash("caddy:" + site + ":" + strings.Join(domains, " "))[:32]
}

func validateCaddyAutomaticSite(site model.Resource) error {
	if !preferences.ValidCertificateEmail(site.Config.String("email")) || !site.Config.Bool("acceptACMETerms") {
		return errors.New("启用 Caddy 自动 HTTPS 需要常用设置中的有效邮箱及服务条款确认")
	}
	_, err := certificateDomains(strings.Join(logic.SiteDomainNames(site.Config), " "), false, false)
	return err
}

func (e *Engine) archiveCaddySite(ctx context.Context, site model.Resource) error {
	if site.Config.String("tlsMode") != "caddy-auto" {
		return nil
	}
	instance, err := e.load(site.Config.String("instanceId"))
	if err != nil {
		return err
	}
	if instance.Config.String("software") != "caddy" {
		return errors.New("Caddy 自动证书的入口发生变化")
	}
	storage := filepath.Join(e.Root, "instances", instance.ID, "data", "caddy", "certificates")
	root, err := os.OpenRoot(storage)
	if os.IsNotExist(err) {
		return nil // ACME issuance is asynchronous.
	}
	if err != nil {
		return err
	}
	defer root.Close()
	cas, err := os.ReadDir(storage)
	if err != nil {
		return err
	}
	for _, name := range logic.SiteDomainNames(site.Config) {
		if !caddyTLSForHost(site.Config, name) {
			continue
		}
		id := caddyCertificateID(site.ID, []string{name})
		for _, ca := range cas {
			if !ca.IsDir() {
				continue
			}
			path := filepath.Join(ca.Name(), name, name)
			cert, err := saasRead(root, path+".crt", 128<<10)
			if err != nil {
				continue
			}
			key, err := saasRead(root, path+".key", 32<<10)
			if err != nil {
				continue
			}
			record := libraryCertificate{ID: id, Source: "caddy", RenewalSource: "caddy", CaddySite: site.ID}
			if err = setLibraryMaterial(&record, cert, key); err != nil || len(record.Domains) != 1 || record.Domains[0] != name {
				continue
			}
			var previous libraryCertificate
			if err := e.readCertificateRecord("library", id, &previous); err == nil {
				if previous.RenewalSource == "panel" || record.Expires.Before(previous.Expires) ||
					previous.RenewalSource == "caddy" && record.Fingerprint == previous.Fingerprint {
					continue
				}
			} else if !os.IsNotExist(err) {
				return err
			}
			probe, cancel := context.WithTimeout(ctx, 2*time.Second)
			err = probeLibraryCertificate(probe, []string{name}, record.Fingerprint)
			cancel()
			if err != nil {
				continue
			}
			if err := e.keepCertificateName(&record); err != nil {
				return err
			}
			if err := e.saveLibraryVersion(record); err != nil {
				return err
			}
		}
	}
	return nil
}

func (e *Engine) reconcileCaddyRenewal() error {
	ids, err := e.certificateIDs("library")
	if err != nil {
		return err
	}
	for _, id := range ids {
		var record libraryCertificate
		if err := e.readCertificateRecord("library", id, &record); err != nil {
			return err
		}
		if record.RenewalSource != "caddy" || len(record.Domains) != 1 {
			continue
		}
		site, err := e.load(record.CaddySite)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if err == nil && site.Config.String("tlsMode") == "caddy-auto" && caddyTLSForHost(site.Config, record.Domains[0]) && slices.Contains(logic.SiteDomainNames(site.Config), record.Domains[0]) {
			continue
		}
		record.RenewalSource = ""
		if err := e.writeCertificateRecord("library", id, record); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) releaseCaddyRenewal(site model.Resource, remaining []string) error {
	if site.Config.String("tlsMode") != "caddy-auto" {
		return nil
	}
	for _, name := range logic.SiteDomainNames(site.Config) {
		if slices.Contains(remaining, name) {
			continue
		}
		id := caddyCertificateID(site.ID, []string{name})
		var record libraryCertificate
		if err := e.readCertificateRecord("library", id, &record); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		if record.RenewalSource == "caddy" {
			record.RenewalSource = ""
			if err := e.writeCertificateRecord("library", id, record); err != nil {
				return err
			}
		}
	}
	return nil
}
