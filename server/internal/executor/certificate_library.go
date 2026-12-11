package executor

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-acme/lego/v4/challenge"

	"opsview/internal/logic"
	"opsview/internal/model"
	"opsview/internal/preferences"
	"opsview/internal/security"
)

type libraryCertificate struct {
	ID            string    `json:"id"`
	Name          string    `json:"name,omitempty"`
	Domains       []string  `json:"domains"`
	Source        string    `json:"source"`
	Method        string    `json:"method,omitempty"`
	ProfileID     string    `json:"profileId,omitempty"`
	Owner         string    `json:"owner,omitempty"`
	SaaSAlias     string    `json:"saasAlias,omitempty"`
	Issuer        string    `json:"issuer"`
	Expires       time.Time `json:"expires"`
	NotBefore     time.Time `json:"notBefore"`
	Fingerprint   string    `json:"fingerprint"`
	CaddySite     string    `json:"caddySite,omitempty"`
	RenewalSource string    `json:"renewalSource,omitempty"`
	Certificate   []byte    `json:"certificate,omitempty"`
	PrivateKey    []byte    `json:"privateKey,omitempty"`
}

type certificateDNSProfile struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Provider  string   `json:"provider"`
	Zones     []string `json:"zones"`
	AccessKey string   `json:"accessKey,omitempty"`
	SecretKey string   `json:"secretKey,omitempty"`
}

func (e *Engine) certificatePath(kind, id string) string {
	return filepath.Join(e.Root, "certificates", kind, id+".enc")
}

func validCertificateRecordID(kind, id string) bool {
	if certificateID, version := strings.CutPrefix(kind, "versions/"); version {
		return saasID.MatchString(certificateID) && saasDigest.MatchString(id)
	}
	return saasID.MatchString(id)
}

func (e *Engine) writeCertificateRecord(kind, id string, record any) error {
	if !validCertificateRecordID(kind, id) {
		return errors.New("证书记录编号无效")
	}
	path := e.certificatePath(kind, id)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if err := security.WriteAtomic(path, []byte(e.Vault.Encrypt(data)), 0600); err != nil {
		return err
	}
	for parent := filepath.Dir(path); ; parent = filepath.Dir(parent) {
		dir, err := os.Open(parent)
		if err != nil {
			return err
		}
		err = dir.Sync()
		closeErr := dir.Close()
		if err != nil || closeErr != nil {
			return errors.Join(err, closeErr)
		}
		if parent == filepath.Clean(e.Root) {
			return nil
		}
	}
}

func (e *Engine) readCertificateRecord(kind, id string, record any) error {
	if !validCertificateRecordID(kind, id) {
		return errors.New("证书记录编号无效")
	}
	path := e.certificatePath(kind, id)
	if err := regularManagedLimit(path, filepath.Dir(path), 4<<20); err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	data, err = e.Vault.Decrypt(string(data))
	if err != nil {
		return err
	}
	return json.Unmarshal(data, record)
}

func (e *Engine) certificateIDs(kind string) ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(e.Root, "certificates", kind))
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	ids := make([]string, 0, len(entries))
	for _, entry := range entries {
		id := strings.TrimSuffix(entry.Name(), ".enc")
		if id != entry.Name() && saasID.MatchString(id) && entry.Type().IsRegular() {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

func parseLibraryCertificate(cert, key []byte) (*x509.Certificate, error) {
	if len(cert) == 0 || len(key) == 0 || len(cert) > 128<<10 || len(key) > 32<<10 {
		return nil, errors.New("证书链或私钥大小无效")
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, errors.New("证书与私钥不匹配")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	if len(leaf.ExtKeyUsage) > 0 && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) &&
		!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return nil, errors.New("证书未授权用于 TLS 服务端")
	}
	child := leaf
	for i := 1; i < len(pair.Certificate); i++ {
		issuer, err := x509.ParseCertificate(pair.Certificate[i])
		if err != nil || child.CheckSignatureFrom(issuer) != nil {
			return nil, errors.New("证书链不完整或顺序无效")
		}
		child = issuer
	}
	return leaf, nil
}

func libraryCertificateCovers(leaf *x509.Certificate, host string) bool {
	if strings.HasPrefix(host, "*.") {
		return slices.ContainsFunc(leaf.DNSNames, func(name string) bool { return strings.EqualFold(host, name) })
	}
	return leaf.VerifyHostname(host) == nil
}

func certificateDomains(input string, wildcard, ip bool) ([]string, error) {
	names := strings.Fields(strings.ToLower(input))
	if len(names) == 0 || len(names) > 50 {
		return nil, errors.New("请填写 1–50 个证书域名")
	}
	out := make([]string, 0, len(names))
	for _, name := range names {
		host := strings.TrimPrefix(name, "*.")
		if len(name) > 253 || !logic.Domain.MatchString(host) || !strings.Contains(host, ".") ||
			(host != name && !wildcard) || (net.ParseIP(host) != nil && (!ip || host != name)) {
			return nil, errors.New("存在无效域名，通配符须使用 DNS 验证")
		}
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out, nil
}

func sameCertificateDomains(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

func setLibraryMaterial(record *libraryCertificate, cert, key []byte) error {
	leaf, err := parseLibraryCertificate(cert, key)
	if err != nil {
		return err
	}
	record.Domains = append([]string{}, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		record.Domains = append(record.Domains, ip.String())
	}
	if len(record.Domains) == 0 {
		return errors.New("证书没有可部署的域名或 IP")
	}
	record.Expires, record.NotBefore, record.Issuer = leaf.NotAfter, leaf.NotBefore, leaf.Issuer.CommonName
	digest := sha256.Sum256(leaf.Raw)
	record.Fingerprint = hex.EncodeToString(digest[:])
	cert, _ = splitCertificatePEM(cert)
	_, key = splitCertificatePEM(key)
	record.Certificate, record.PrivateKey = cert, key
	return nil
}

func (e *Engine) saveLibraryVersion(record libraryCertificate) error {
	if err := e.writeCertificateRecord("versions/"+record.ID, record.Fingerprint, record); err != nil {
		return err
	}
	return e.writeCertificateRecord("library", record.ID, record)
}

func (e *Engine) keepCertificateName(record *libraryCertificate) error {
	var previous libraryCertificate
	if err := e.readCertificateRecord("library", record.ID, &previous); err == nil {
		record.Name = previous.Name
	} else if !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (e *Engine) libraryCertificates() (model.Config, error) {
	ids, err := e.certificateIDs("library")
	if err != nil {
		return nil, err
	}
	rows := make([]libraryCertificate, 0, len(ids))
	for _, id := range ids {
		var row libraryCertificate
		if err = e.readCertificateRecord("library", id, &row); err != nil {
			return nil, err
		}
		row.Certificate, row.PrivateKey = nil, nil
		rows = append(rows, row)
	}
	orders, err := e.pendingManualDNSOrders()
	return model.Config{"rows": rows, "manualOrders": orders}, err
}

func (e *Engine) certificateDNS(op model.Operation) (model.Config, error) {
	switch op.Name {
	case "ssl.dns-list":
		ids, err := e.certificateIDs("dns")
		if err != nil {
			return nil, err
		}
		rows := make([]certificateDNSProfile, 0, len(ids))
		for _, id := range ids {
			var row certificateDNSProfile
			if err := e.readCertificateRecord("dns", id, &row); err != nil {
				return nil, err
			}
			row.AccessKey, row.SecretKey = "", ""
			rows = append(rows, row)
		}
		return model.Config{"rows": rows}, nil
	case "ssl.dns-create":
		p := op.Params
		zones, err := certificateDomains(p.String("zones"), false, false)
		if err != nil {
			return nil, err
		}
		row := certificateDNSProfile{ID: security.ID(), Name: strings.TrimSpace(p.String("name")), Zones: zones, Provider: p.String("provider"), AccessKey: p.String("accessKey"), SecretKey: p.String("secretKey")}
		if row.Name == "" || len(row.Name) > 100 || strings.ContainsAny(row.Name, "\x00\r\n") ||
			row.AccessKey == "" || row.SecretKey == "" || len(row.AccessKey)+len(row.SecretKey) > 1024 ||
			strings.ContainsAny(row.AccessKey+row.SecretKey, "\x00\r\n") || row.Provider != "alidns" && row.Provider != "tencentcloud" {
			return nil, errors.New("DNS 配置名称、服务商或访问密钥无效")
		}
		return model.Config{"id": row.ID}, e.writeCertificateRecord("dns", row.ID, row)
	}
	return nil, errors.New("未知 DNS 操作")
}

func (e *Engine) libraryDNSProvider(ctx context.Context, profileID string, names []string) (challenge.Provider, error) {
	var profile certificateDNSProfile
	if err := e.readCertificateRecord("dns", profileID, &profile); err != nil || profile.ID != profileID {
		return nil, errors.New("DNS 服务商配置不存在或无法读取")
	}
	return e.newManagedCertificateDNS(ctx, profile, names)
}

func (e *Engine) archiveSiteCertificate(cert, key []byte, source string) (libraryCertificate, error) {
	record := libraryCertificate{Source: source}
	if err := setLibraryMaterial(&record, cert, key); err != nil {
		return record, err
	}
	if source == "letsencrypt" {
		record.Method, record.RenewalSource = "http", "panel"
	}
	ids, err := e.certificateIDs("library")
	if err != nil {
		return record, err
	}
	for _, id := range ids {
		var row libraryCertificate
		if err := e.readCertificateRecord("library", id, &row); err != nil {
			return record, err
		}
		if row.Owner == "" && row.Fingerprint == record.Fingerprint && row.RenewalSource == record.RenewalSource {
			return row, nil
		}
	}
	record.ID = security.Hash("site-certificate:" + record.Fingerprint + ":" + record.RenewalSource)[:32]
	return record, e.saveLibraryVersion(record)
}

func readSiteCertificate(base string) (cert, key []byte, err error) {
	root, err := os.OpenRoot(base)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	cert, err = saasRead(root, "cert/fullchain.pem", 128<<10)
	if err != nil {
		return nil, nil, err
	}
	key, err = saasRead(root, "cert/key.pem", 32<<10)
	return cert, key, err
}

func (e *Engine) saveRestrictedCertificate(record libraryCertificate, cert, key []byte, fingerprint string) error {
	if err := setLibraryMaterial(&record, cert, key); err != nil {
		return err
	}
	if fingerprint != "" && record.Fingerprint != fingerprint {
		return errors.New("受管证书指纹与登记不符")
	}
	if err := e.keepCertificateName(&record); err != nil {
		return err
	}
	record.Certificate, record.PrivateKey = nil, nil
	return e.writeCertificateRecord("library", record.ID, record)
}

func certificateSiteSource(site model.Resource) string {
	if site.Config.String("certificateProvider") == "acme" {
		return "letsencrypt"
	}
	return "uploaded"
}

func (e *Engine) archiveOrdinarySiteCertificate(site model.Resource) (libraryCertificate, error) {
	cert, key, err := readSiteCertificate(filepath.Join(e.Root, "sites", site.ID))
	if err != nil {
		return libraryCertificate{}, err
	}
	return e.archiveSiteCertificate(cert, key, certificateSiteSource(site))
}

func (e *Engine) scanLibraryCertificates(ctx context.Context) ([]model.Config, []string, error) {
	bindings := []model.Config{}
	var warnings []string
	for _, site := range e.states() {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if site.Kind != "site" {
			continue
		}
		if site.Config.String("tlsMode") == "caddy-auto" {
			probe, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := e.archiveCaddySite(probe, site)
			cancel()
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("%s 的 Caddy 自动证书暂未归档", site.Name))
			}
			continue
		}
		if !site.Config.Bool("tls") {
			continue
		}
		managed, err := e.saasIngressManaged(site.ID)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s 的证书管理归属待核对", site.Name))
			continue
		}
		if managed || site.Config.String("saasPrepareProof") != "" || site.Config.String("saasManagedRevision") != "" ||
			site.Config.String("saasPrepareOwner") != "" || site.Config.String("saasPrepareDomainGroup") != "" ||
			site.Config.String("saasCertificateRequest") != "" {
			if err := e.scanSaaSCertificates(site); err != nil {
				warnings = append(warnings, fmt.Sprintf("%s 的 SaaS 证书暂未归档", site.Name))
			}
			continue
		}
		if site.Config.String("certificateId") == "" {
			record, err := e.archiveOrdinarySiteCertificate(site)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("%s 的现有证书无法归档，请核对证书链和私钥", site.Name))
				continue
			}
			site.Config["certificateId"], site.Config["certificateFingerprint"] = record.ID, record.Fingerprint
			if err := e.save(site); err != nil {
				warnings = append(warnings, fmt.Sprintf("%s 的证书已归档，站点绑定待重试", site.Name))
				continue
			}
		}
		bindings = append(bindings, model.Config{
			"siteId": site.ID, "configHash": site.Config.String("configHash"),
			"certificateId": site.Config.String("certificateId"), "fingerprint": site.Config.String("certificateFingerprint"),
		})
	}
	if err := e.refreshPanelCertificateInventory(); err != nil {
		warnings = append(warnings, "面板证书暂未归档")
	}
	if err := e.reconcileCaddyRenewal(); err != nil {
		warnings = append(warnings, "Caddy 证书续期归属待核对")
	}
	return bindings, warnings, nil
}

func (e *Engine) panelCertificateRecord(data []byte) (libraryCertificate, error) {
	record := libraryCertificate{ID: security.Hash("certificate:panel")[:32], Source: "uploaded", Owner: "panel"}
	cert, key := splitCertificatePEM(data)
	if len(data) == 0 {
		return libraryCertificate{}, nil
	}
	leaf, err := parseLibraryCertificate(cert, key)
	if err != nil {
		return libraryCertificate{}, nil
	}
	if leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil {
		record.Source = "self-signed"
	}
	if err := setLibraryMaterial(&record, cert, key); err != nil {
		return libraryCertificate{}, err
	}
	if _, err := os.Stat(filepath.Join(e.Root, "panel-acme", "renewal.enc")); err == nil {
		record.Source, record.RenewalSource, record.Method = "letsencrypt", "panel", "http"
	} else if !os.IsNotExist(err) {
		return libraryCertificate{}, err
	}
	return record, nil
}

func (e *Engine) archivePanelCertificate(data []byte) error {
	record, err := e.panelCertificateRecord(data)
	if err != nil || record.ID == "" {
		return err
	}
	return e.writeCertificateRecord("versions/"+record.ID, record.Fingerprint, record)
}

func (e *Engine) refreshPanelCertificateInventory() error {
	data, err := os.ReadFile(e.panelCertificatePath())
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	record, err := e.panelCertificateRecord(data)
	if err != nil {
		return err
	}
	if record.ID == "" {
		id := security.Hash("certificate:panel")[:32]
		if err := os.Remove(e.certificatePath("library", id)); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := e.writeCertificateRecord("versions/"+record.ID, record.Fingerprint, record); err != nil {
		return err
	}
	if err := e.keepCertificateName(&record); err != nil {
		return err
	}
	record.Certificate, record.PrivateKey = nil, nil
	return e.writeCertificateRecord("library", record.ID, record)
}

func (e *Engine) scanSaaSCertificates(site model.Resource) error {
	base, err := saasManagedCertificateDirectory(e.Root, site)
	if err != nil {
		return err
	}
	cert, key, err := readSiteCertificate(base)
	if err == nil {
		record := libraryCertificate{ID: security.Hash("saas:" + site.ID)[:32], Source: certificateSiteSource(site), Owner: site.ID}
		if err := e.saveRestrictedCertificate(record, cert, key, site.Config.String("saasTLSFingerprint")); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return e.scanSaaSSecondaryCertificates(site)
}

func splitCertificatePEM(data []byte) (certificate, key []byte) {
	for len(data) != 0 {
		block, remaining := pem.Decode(data)
		if block == nil {
			break
		}
		data = remaining
		if block.Type == "CERTIFICATE" {
			certificate = append(certificate, pem.EncodeToMemory(block)...)
		} else if strings.HasSuffix(block.Type, "PRIVATE KEY") && len(key) == 0 {
			key = pem.EncodeToMemory(block)
		}
	}
	return certificate, key
}

func (e *Engine) certificateLibrary(ctx context.Context, op model.Operation, log func(string)) (model.Config, error) {
	switch op.Name {
	case "ssl.list":
		return e.libraryCertificates()
	case "ssl.edit":
		e.dnsOrderMu.Lock()
		defer e.dnsOrderMu.Unlock()
		e.siteMu.Lock()
		defer e.siteMu.Unlock()
		var record libraryCertificate
		if err := e.readCertificateRecord("library", op.Resource.ID, &record); err != nil {
			return nil, err
		}
		name := strings.TrimSpace(op.Params.String("name"))
		if utf8.RuneCountInString(name) > 80 || strings.ContainsAny(name, "\r\n\x00") {
			return nil, errors.New("证书显示名称无效")
		}
		record.Name = name
		if op.Params.String("certificate") != "" || op.Params.String("privateKey") != "" {
			return e.replaceUploadedLibraryCertificate(record, op.Params)
		}
		return model.Config{"certificateId": record.ID}, e.writeCertificateRecord("library", record.ID, record)
	case "ssl.dns-list", "ssl.dns-create":
		return e.certificateDNS(op)
	case "ssl.import":
		e.siteMu.Lock()
		defer e.siteMu.Unlock()
		record := libraryCertificate{ID: security.ID(), Source: "uploaded"}
		if err := setLibraryMaterial(&record, []byte(op.Params.String("certificate")), []byte(op.Params.String("privateKey"))); err != nil {
			return nil, err
		}
		return model.Config{"certificateId": record.ID}, e.saveLibraryVersion(record)
	case "ssl.issue", "ssl.renew":
		e.dnsOrderMu.Lock()
		defer e.dnsOrderMu.Unlock()
		return e.issueLibraryCertificate(ctx, op, log)
	case "ssl.dns-continue":
		e.dnsOrderMu.Lock()
		defer e.dnsOrderMu.Unlock()
		return e.manualDNSCertificate(ctx, op, libraryCertificate{}, log)
	case "ssl.dns-discard":
		e.dnsOrderMu.Lock()
		defer e.dnsOrderMu.Unlock()
		if !saasID.MatchString(op.Resource.ID) {
			return nil, errors.New("手动 DNS 订单编号无效")
		}
		err := os.Remove(e.certificatePath(manualDNSOrders, op.Resource.ID))
		if os.IsNotExist(err) {
			err = nil
		}
		return model.Config{}, err
	case "ssl.scan":
		e.siteMu.Lock()
		defer e.siteMu.Unlock()
		bindings, warnings, err := e.scanLibraryCertificates(ctx)
		if err != nil {
			return nil, err
		}
		metadata, metadataErr := e.panelRenewalMetadata()
		known := metadataErr == nil || os.IsNotExist(metadataErr)
		if !known {
			warnings = append(warnings, "原面板证书续期记录无法读取")
		}
		receipts, err := e.certificateDeletionReceipts()
		if err != nil {
			return nil, err
		}
		for _, warning := range warnings {
			log(warning)
		}
		return model.Config{
			"deletedCertificates":   receipts,
			"panelCertificateEmail": metadata.String("email"), "panelCertificateEmailKnown": known,
			"bindings": bindings, "inventoryWarnings": warnings,
		}, nil
	case "ssl.renewal-configure":
		e.dnsOrderMu.Lock()
		defer e.dnsOrderMu.Unlock()
		e.siteMu.Lock()
		defer e.siteMu.Unlock()
		var pending manualDNSOrder
		if err := e.readCertificateRecord(manualDNSOrders, op.Resource.ID, &pending); err == nil && !pending.terminal() {
			return nil, errors.New("证书仍有关联的手动 DNS 续期订单")
		} else if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		var record libraryCertificate
		if err := e.readCertificateRecord("library", op.Resource.ID, &record); err != nil {
			return nil, err
		}
		if record.Owner != "" || record.RenewalSource == "caddy" {
			return nil, errors.New("证书已有受管续期来源")
		}
		method := op.Params.String("method")
		if method == "none" {
			record.Method, record.ProfileID, record.RenewalSource = "", "", ""
			return model.Config{"certificateId": record.ID}, e.writeCertificateRecord("library", record.ID, record)
		}
		if _, err := certificateDomains(strings.Join(record.Domains, " "), method != "http", false); err != nil {
			return nil, err
		}
		if method == "dns-auto" {
			if _, err := e.libraryDNSProvider(ctx, op.Params.String("profileId"), record.Domains); err != nil {
				return nil, err
			}
		} else if method != "http" && method != "dns-manual" {
			return nil, errors.New("续期验证方式无效")
		}
		record.Method, record.ProfileID, record.RenewalSource = method, op.Params.String("profileId"), "panel"
		return model.Config{"certificateId": record.ID}, e.writeCertificateRecord("library", record.ID, record)
	case "ssl.delete-receipt-confirm":
		e.siteMu.Lock()
		defer e.siteMu.Unlock()
		var result model.Config
		id := certificateDeletionResultID(op.Resource.ID, op.Params.String("taskId"), op.Params.String("revision"))
		if err := e.readCertificateRecord(certificateDeletionResults, id, &result); err != nil {
			return nil, err
		}
		if result.String("operationRevision") != op.Params.String("revision") {
			return nil, errors.New("证书删除回执已变更")
		}
		return nil, os.Remove(e.certificatePath(certificateDeletionResults, id))
	case "ssl.delete-preview", "ssl.delete":
		e.dnsOrderMu.Lock()
		defer e.dnsOrderMu.Unlock()
		e.siteMu.Lock()
		defer e.siteMu.Unlock()
		if op.Name == "ssl.delete-preview" {
			_, preview, err := e.planCertificateDeletion(op.Resource.ID, false)
			return preview, err
		}
		return e.deleteLibraryCertificate(ctx, op, log)
	}
	return nil, errors.New("未知证书操作")
}

func (e *Engine) replaceUploadedLibraryCertificate(record libraryCertificate, params model.Config) (model.Config, error) {
	if record.Source != "uploaded" || record.Owner != "" || record.RenewalSource == "caddy" || record.Fingerprint != params.String("fingerprint") {
		return nil, errors.New("证书来源或指纹已变更，请重新打开编辑")
	}
	var order manualDNSOrder
	if err := e.readCertificateRecord(manualDNSOrders, record.ID, &order); err == nil && !order.terminal() {
		return nil, errors.New("请先处理关联的手动 DNS 续期订单")
	} else if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	previous := record
	if err := setLibraryMaterial(&record, []byte(params.String("certificate")), []byte(params.String("privateKey"))); err != nil {
		return nil, err
	}
	now := time.Now()
	if now.Before(record.NotBefore) || !now.Before(record.Expires) {
		return nil, errors.New("证书不在有效期内")
	}
	if record.Method != "" && !sameCertificateDomains(record.Domains, previous.Domains) {
		return nil, errors.New("启用续期的证书须保留原域名，请先调整续期设置")
	}
	leaf, err := parseLibraryCertificate(record.Certificate, record.PrivateKey)
	if err != nil {
		return nil, err
	}
	for _, site := range e.states() {
		if site.Kind != "site" || site.Config.String("certificateId") != record.ID {
			continue
		}
		for _, domain := range logic.SiteDomainNames(site.Config) {
			if !libraryCertificateCovers(leaf, domain) {
				return nil, fmt.Errorf("新证书未覆盖 %s 的域名 %s", site.Name, domain)
			}
		}
	}
	if err := e.saveLibraryVersion(record); err != nil {
		return nil, err
	}
	return model.Config{"certificateId": record.ID, "replaced": previous.Fingerprint != record.Fingerprint}, nil
}

func (e *Engine) issueLibraryCertificate(ctx context.Context, op model.Operation, log func(string)) (model.Config, error) {
	if !preferences.ValidCertificateEmail(op.Params.String("email")) || !op.Params.Bool("acceptTerms") {
		return nil, errors.New("证书申请需要常用设置中的有效邮箱及服务条款确认")
	}
	record := libraryCertificate{ID: op.Resource.ID, Source: "letsencrypt", RenewalSource: "panel", Method: op.Params.String("method"), ProfileID: op.Params.String("profileId")}
	if op.Name == "ssl.renew" {
		if err := e.readCertificateRecord("library", op.Resource.ID, &record); err != nil {
			return nil, errors.New("未找到待续期证书")
		}
		if record.Owner != "" || record.RenewalSource != "panel" {
			return nil, errors.New("此证书没有可用的面板续期配置")
		}
	} else {
		if record.ID == "" {
			record.ID = security.ID()
			op.Resource.ID = record.ID
		}
		var err error
		record.Domains, err = certificateDomains(op.Params.String("domains"), record.Method != "http", false)
		if err != nil {
			return nil, err
		}
	}
	scoped := op.Params.String("siteId") != ""
	if scoped {
		e.siteMu.Lock()
		defer e.siteMu.Unlock()
		if err := e.verifyCertificateIssueSite(op.Params.String("siteId"), op.Params.String("siteConfigHash"), record.Domains); err != nil {
			return nil, err
		}
	}
	if record.Method == "dns-manual" {
		return e.manualDNSCertificate(ctx, op, record, log)
	}
	base := filepath.Join(e.Root, "certificates")
	if err := os.MkdirAll(base, 0700); err != nil {
		return nil, err
	}
	stage, err := os.MkdirTemp(base, "order-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(stage)
	if err := os.Mkdir(filepath.Join(stage, "cert"), 0700); err != nil {
		return nil, err
	}
	var provider challenge.Provider
	var cleanup func()
	switch record.Method {
	case "http":
		if scoped {
			provider, cleanup, err = e.managedHTTPProvider(ctx, record.Domains, log)
		} else {
			provider, cleanup, err = e.libraryHTTPProvider(ctx, record.Domains, log)
		}
		if cleanup != nil {
			defer cleanup()
		}
	case "dns-auto":
		provider, err = e.libraryDNSProvider(ctx, record.ProfileID, record.Domains)
	default:
		return nil, errors.New("请选择有效的证书验证方式")
	}
	if err != nil {
		return nil, err
	}
	resource := model.Resource{Config: model.Config{"domains": strings.Join(record.Domains, " "), "email": op.Params.String("email"), "acceptACMETerms": true}}
	if err := e.obtainCertificate(ctx, resource, stage, provider, record.Method != "http"); err != nil {
		return nil, fmt.Errorf("证书签发未完成：%w", err)
	}
	cert, err := os.ReadFile(filepath.Join(stage, "cert", "fullchain.pem"))
	if err != nil {
		return nil, err
	}
	key, err := os.ReadFile(filepath.Join(stage, "cert", "key.pem"))
	if err != nil {
		return nil, err
	}
	previousExpiry := record.Expires
	requested := append([]string{}, record.Domains...)
	if err = setLibraryMaterial(&record, cert, key); err != nil {
		return nil, err
	}
	if !sameCertificateDomains(record.Domains, requested) || record.NotBefore.After(time.Now()) {
		return nil, errors.New("签发证书的域名或生效时间与申请不符")
	}
	if !record.Expires.After(previousExpiry) || !record.Expires.After(time.Now()) {
		return nil, errors.New("签发结果没有延长证书有效期")
	}
	return model.Config{"certificateId": record.ID}, e.saveLibraryVersion(record)
}

// The caller holds siteMu so no site or domain switch can change the binding.
func (e *Engine) verifyCertificateIssueSite(id, configHash string, domains []string) error {
	site, err := e.load(id)
	if err != nil || site.Kind != "site" || configHash == "" || site.Config.String("configHash") != configHash {
		return errors.New("站点入口已变更，请刷新后重新申请")
	}
	managed, err := e.saasIngressManaged(id)
	if err != nil {
		return err
	}
	if managed || site.Config.String("saasPrepareProof") != "" || site.Config.String("saasPrepareOwner") != "" ||
		site.Config.String("saasManagedRevision") != "" || site.Config.String("saasPrepareDomainGroup") != "" {
		return errors.New("SaaS 受管站点须通过原发布流程申请证书")
	}
	bound := logic.SiteDomainNames(site.Config)
	for _, domain := range domains {
		if !slices.Contains(bound, domain) {
			return fmt.Errorf("%s 未绑定到该站点", domain)
		}
	}
	return nil
}

type libraryHTTP map[string]webroot

func (p libraryHTTP) Present(domain, token, keyAuth string) error {
	root, ok := p[domain]
	if !ok {
		return errors.New("证书域名缺少受管 HTTP 验证入口")
	}
	return root.Present(domain, token, keyAuth)
}

func (p libraryHTTP) CleanUp(domain, token, keyAuth string) error {
	return p[domain].CleanUp(domain, token, keyAuth)
}

func (e *Engine) libraryHTTPProvider(ctx context.Context, names []string, log func(string)) (challenge.Provider, func(), error) {
	e.siteMu.Lock()
	provider, cleanup, err := e.managedHTTPProvider(ctx, names, log)
	if err != nil {
		e.siteMu.Unlock()
		return nil, nil, err
	}
	return provider, func() {
		cleanup()
		e.siteMu.Unlock()
	}, nil
}

// The caller holds siteMu until the temporary listener is removed.
func (e *Engine) managedHTTPProvider(ctx context.Context, names []string, log func(string)) (challenge.Provider, func(), error) {
	provider := libraryHTTP{}
	blocked := map[string]bool{}
	var entry model.Resource
	states := e.states()
	for _, instance := range states {
		if instance.Kind == "instance" && model.IsWebServer(instance.Config.String("software")) &&
			instance.Config.Int("port") == 80 && (instance.Status == "ready" || instance.Status == "running") {
			if entry.ID != "" {
				return nil, nil, errors.New("无法确认唯一受管 HTTP 验证入口")
			}
			entry = instance
		}
	}
	if entry.ID == "" {
		return nil, nil, errors.New("文件验证需要可通过公网 80 端口访问的受管 Web 服务")
	}
	for _, site := range states {
		if site.Kind != "site" || site.Config.String("instanceId") != entry.ID {
			continue
		}
		bindings, err := logic.SiteBindings(site.Config, 80)
		if err != nil {
			return nil, nil, err
		}
		for _, binding := range bindings {
			if binding.Port != 80 {
				continue
			}
			for _, name := range names {
				wildcard := strings.HasPrefix(binding.Host, "*.") && strings.HasSuffix(name, binding.Host[1:])
				if name != binding.Host && !wildcard {
					continue
				}
				if site.Config.String("saasPrepareProof") != "" || site.Config.String("saasManagedRevision") != "" ||
					site.Config.String("saasPrepareDomainGroup") != "" || site.Config.String("saasPrepareOwner") != "" {
					blocked[name] = true
				} else if !wildcard {
					provider[name] = webroot{filepath.Join(e.Root, "sites", site.ID, "acme", ".well-known", "acme-challenge")}
				}
			}
		}
	}
	var missing []string
	for _, name := range names {
		if blocked[name] {
			return nil, nil, errors.New("SaaS 域名须通过原站点流程申请证书")
		}
		if _, ok := provider[name]; !ok {
			missing = append(missing, name)
		}
	}
	if len(missing) == 0 {
		return provider, func() {}, ctx.Err()
	}
	// The protected order directory cannot be traversed by the web worker.
	// Publish only the isolated challenge files under the instance.
	public, err := os.MkdirTemp(filepath.Join(e.Root, "instances", entry.ID), "acme-public-")
	if err != nil {
		return nil, nil, err
	}
	path := filepath.Join(e.Root, "instances", entry.ID, "conf", "sites", "opsview-acme-"+security.ID()+".conf")
	cleanup := func() {
		recovery, cancel := context.WithTimeout(context.Background(), siteReloadTimeout)
		defer cancel()
		_ = os.Remove(path)
		if err := e.webConfig(recovery, entry, log, true); err != nil {
			log("临时 HTTP 验证入口的清理待核对")
		}
		_ = os.RemoveAll(public)
	}
	if err := os.Chmod(public, 0755); err != nil {
		cleanup()
		return nil, nil, err
	}
	if err := os.MkdirAll(public+"/.well-known/acme-challenge", 0755); err != nil {
		cleanup()
		return nil, nil, err
	}
	for _, dir := range []string{public + "/.well-known", public + "/.well-known/acme-challenge"} {
		if err := os.Chmod(dir, 0755); err != nil {
			cleanup()
			return nil, nil, err
		}
	}
	var config strings.Builder
	for _, name := range missing {
		provider[name] = webroot{public + "/.well-known/acme-challenge"}
		if entry.Config.String("software") == "caddy" {
			fmt.Fprintf(&config, "http://%s:80 {\n handle /.well-known/acme-challenge/* {\n", name)
			caddyFiles(&config, public, nil)
			fmt.Fprintln(&config, " }\n handle {\n  respond 404\n }\n}")
		} else {
			fmt.Fprintf(&config, "server { listen 80; server_name %s; location ^~ /.well-known/acme-challenge/ { root %s; } location / { return 404; } }\n", name, public)
		}
	}
	if err := security.WriteAtomic(path, []byte(config.String()), 0644); err != nil {
		cleanup()
		return nil, nil, err
	}
	if err := e.webConfig(ctx, entry, log, false); err != nil {
		cleanup()
		return nil, nil, err
	}
	if err := e.webConfig(ctx, entry, log, true); err != nil {
		cleanup()
		return nil, nil, err
	}
	return provider, cleanup, nil
}

func probeLibraryCertificate(ctx context.Context, names []string, fingerprint string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for _, host := range names {
		name := strings.Replace(host, "*.", "opsview-certificate-check.", 1)
		for {
			dialer := tls.Dialer{
				NetDialer: &net.Dialer{Timeout: time.Second},
				// The exact leaf digest and its hostname are verified below.
				Config: &tls.Config{ServerName: name, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12},
			}
			conn, err := dialer.DialContext(ctx, "tcp", "127.0.0.1:443")
			if err == nil {
				certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
				_ = conn.Close()
				if len(certs) > 0 {
					digest := sha256.Sum256(certs[0].Raw)
					if hex.EncodeToString(digest[:]) == fingerprint && libraryCertificateCovers(certs[0], host) {
						break
					}
				}
			}
			select {
			case <-ctx.Done():
				return fmt.Errorf("未确认 %s 的实际 HTTPS 证书", host)
			case <-time.After(250 * time.Millisecond):
			}
		}
	}
	return nil
}
