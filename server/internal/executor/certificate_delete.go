package executor

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"opsview/internal/logic"
	"opsview/internal/model"
	"opsview/internal/runtimeconfig"
	"opsview/internal/security"
)

const certificateDeletionRecords = "deletions"
const certificateDeletionResults = "deletion-results"

type certificateDeletionSite struct {
	Original    model.Resource
	Next        model.Resource
	Domains     []string
	Fingerprint string
}

type certificateDeletion struct {
	ID          string
	PanelID     string
	TaskID      string
	Fingerprint string
	Revision    string
	Committed   bool
	SharedIDs   []string
	Sites       []certificateDeletionSite
	Files       []string
}

func certificateDeletionResultID(id, task, revision string) string {
	return security.Hash("certificate-deletion:" + id + ":" + task + ":" + revision)[:32]
}

func (e *Engine) planCertificateDeletion(id string, panelConfirmation bool) (certificateDeletion, model.Config, error) {
	var record libraryCertificate
	if err := e.readCertificateRecord("library", id, &record); err != nil {
		return certificateDeletion{}, nil, err
	}
	if !saasDigest.MatchString(record.Fingerprint) {
		return certificateDeletion{}, nil, errors.New("证书指纹缺失或不可核对")
	}
	plan := certificateDeletion{ID: id, Fingerprint: record.Fingerprint}
	targets := []model.Config{}
	var blocker, panelURL string
	var shared []libraryCertificate
	var caddyRecords []libraryCertificate
	managedDomains := map[string][]string{}
	if record.RenewalSource == "caddy" {
		caddyRecords = append(caddyRecords, record)
	}
	ids, err := e.certificateIDs("library")
	if err != nil {
		return plan, nil, err
	}
	for _, other := range ids {
		if other == id {
			continue
		}
		var duplicate libraryCertificate
		if err := e.readCertificateRecord("library", other, &duplicate); err != nil {
			return plan, nil, err
		}
		if duplicate.Fingerprint != record.Fingerprint {
			continue
		}
		if duplicate.RenewalSource == "caddy" {
			caddyRecords = append(caddyRecords, duplicate)
		}
		plan.SharedIDs = append(plan.SharedIDs, other)
		shared = append(shared, duplicate)
	}
	for _, related := range append([]libraryCertificate{record}, shared...) {
		switch related.Owner {
		case "":
		case "panel":
			plan.PanelID = related.ID
			targets = append(targets, model.Config{"name": "OpsView 面板", "domains": related.Domains})
			cfg, err := runtimeconfig.Load(e.panelConfigPath())
			pem, pemErr := os.ReadFile(e.panelCertificatePath())
			actual, recordErr := e.panelCertificateRecord(pem)
			if err != nil || (cfg.Scheme() == "http") != panelConfirmation || pemErr != nil || recordErr != nil || actual.Fingerprint != record.Fingerprint {
				blocker = "面板入口或实际证书无法核对，请先同步现有证书"
				continue
			}
			host := cfg.AllowedHost
			if host == "" {
				host = cfg.PublicHost
			}
			if host == "" {
				host = runtimeconfig.LocalHost()
			}
			cfg.Protocol = "http"
			panelURL = cfg.URL(host)
		default:
			domains := related.Domains
			if related.SaaSAlias != "" {
				domains = []string{related.SaaSAlias}
			}
			managedDomains[related.Owner] = append(managedDomains[related.Owner], domains...)
			blocker = "此证书仍由 SaaS 入口使用，请先通过原发布流程换证"
		}
	}
	files, err := filepath.Glob(filepath.Join(e.Root, "state", "*.json"))
	if err != nil {
		return plan, nil, err
	}
	caddyTargets := map[string]bool{}
	for _, file := range files {
		site, err := e.load(strings.TrimSuffix(filepath.Base(file), ".json"))
		if err != nil {
			return plan, nil, errors.New("部分资源无法读取，证书使用范围待核查")
		}
		if site.Kind != "site" {
			continue
		}
		var autoDomains []string
		for _, candidate := range caddyRecords {
			if candidate.CaddySite == site.ID && site.Config.String("tlsMode") == "caddy-auto" &&
				len(candidate.Domains) == 1 && slices.Contains(logic.SiteDomainNames(site.Config), candidate.Domains[0]) &&
				caddyTLSForHost(site.Config, candidate.Domains[0]) {
				autoDomains = append(autoDomains, candidate.Domains[0])
				caddyTargets[candidate.ID] = true
			}
		}
		auto := len(autoDomains) != 0
		explicit := site.Config.String("certificateId") == id || slices.Contains(plan.SharedIDs, site.Config.String("certificateId")) ||
			site.Config.String("certificateFingerprint") == record.Fingerprint ||
			site.Config.String("saasTLSFingerprint") == record.Fingerprint
		assigned, managedRecord := managedDomains[site.ID]
		if !auto && !explicit && !managedRecord {
			continue
		}
		domains := logic.SiteDomainNames(site.Config)
		if auto {
			slices.Sort(autoDomains)
			domains = slices.Compact(autoDomains)
		}
		if managedRecord {
			delete(managedDomains, site.ID)
			slices.Sort(assigned)
			targets = append(targets, model.Config{"id": site.ID, "name": site.Name, "domains": slices.Compact(assigned)})
			continue
		}
		targets = append(targets, model.Config{"id": site.ID, "name": site.Name, "domains": domains})
		managed, err := e.saasIngressManaged(site.ID)
		if err != nil {
			return plan, nil, err
		}
		if managed || site.Config.String("saasPrepareProof") != "" ||
			site.Config.String("saasPrepareOwner") != "" || site.Config.String("saasPrepareDomainGroup") != "" ||
			site.Config.String("saasManagedRevision") != "" || site.Config.String("saasCertificateRequest") != "" {
			blocker = "此证书仍由 SaaS 入口使用，请先通过原发布流程换证"
			continue
		}
		if !site.Config.Bool("tls") || len(domains) == 0 ||
			site.Config.String("advanced") != "" || (site.Config.String("tlsMode") == "caddy-auto" && !auto) {
			blocker = "站点入口包含需要单独核验的 SSL 或访问设置"
			continue
		}
		inst, err := e.load(site.Config.String("instanceId"))
		if err != nil || inst.Kind != "instance" || !model.IsWebServer(inst.Config.String("software")) {
			blocker = "无法核对关联的 Web 服务"
			continue
		}
		base := filepath.Join(e.Root, "sites", site.ID)
		configPath := e.certificateDeletionSiteConfig(site)
		if err := regularManagedLimit(configPath, filepath.Dir(configPath), 1<<20); err != nil {
			blocker = "无法核对站点配置文件"
			continue
		}
		actual, err := os.ReadFile(configPath)
		if err != nil || security.Hash(string(actual)) != site.Config.String("configHash") {
			blocker = "站点当前配置已变更，请先核对 Web 入口"
			continue
		}
		site.Config["renderedConfig"] = string(actual)
		next := site
		next.Config = cloneConfig(site.Config)
		fingerprint := record.Fingerprint
		if auto {
			disabled := caddyCertificateDisabledDomains(site.Config)
			for _, domain := range domains {
				if !slices.Contains(disabled, domain) {
					disabled = append(disabled, domain)
				}
			}
			slices.Sort(disabled)
			next.Config["certificateDisabledDomains"] = strings.Join(disabled, " ")
			next.Config["tls"] = slices.ContainsFunc(logic.SiteDomainNames(site.Config), func(domain string) bool {
				return !slices.Contains(disabled, domain)
			})
			storage, err := e.caddyDeletionFiles(inst.ID, domains, record.Fingerprint)
			if err != nil {
				blocker = err.Error()
				continue
			}
			plan.Files = append(plan.Files, storage...)
		} else {
			cert, key, err := readSiteCertificate(base)
			leaf, parseErr := parseLibraryCertificate(cert, key)
			if err != nil || parseErr != nil {
				blocker = "无法核对站点正在使用的证书材料"
				continue
			}
			digest := sha256.Sum256(leaf.Raw)
			fingerprint = hex.EncodeToString(digest[:])
			expected := site.Config.String("certificateFingerprint")
			if expected == "" {
				expected = record.Fingerprint
			}
			if fingerprint != expected {
				blocker = "站点证书指纹与登记不一致"
				continue
			}
			next.Config["tls"] = false
			next.Config["tlsMode"] = "managed"
			delete(next.Config, "certificateDisabledDomains")
			plan.Files = append(plan.Files, filepath.Join(base, "cert", "fullchain.pem"), filepath.Join(base, "cert", "key.pem"))
		}
		if !next.Config.Bool("tls") {
			next.Config["redirectHTTPS"] = false
			for _, field := range []string{"certificateId", "certificateFingerprint", "certificateProvider",
				"certificateExpires", "certificateNotBefore", "acceptACMETerms"} {
				delete(next.Config, field)
			}
		}
		plan.Sites = append(plan.Sites, certificateDeletionSite{Original: site, Next: next, Domains: domains, Fingerprint: fingerprint})
	}
	missingOwners := make([]string, 0, len(managedDomains))
	for owner := range managedDomains {
		missingOwners = append(missingOwners, owner)
	}
	slices.Sort(missingOwners)
	for _, owner := range missingOwners {
		domains := managedDomains[owner]
		slices.Sort(domains)
		targets = append(targets, model.Config{"id": owner, "name": "SaaS 受管站点", "domains": slices.Compact(domains)})
	}
	for _, candidate := range caddyRecords {
		if !caddyTargets[candidate.ID] {
			blocker = "Caddy 证书的在线入口待核验，请先同步现有证书"
			break
		}
	}
	var orders []model.Config
	pendingDNS := false
	for _, certificateID := range append([]string{id}, plan.SharedIDs...) {
		var order manualDNSOrder
		if err := e.readCertificateRecord(manualDNSOrders, certificateID, &order); err == nil {
			pendingDNS = pendingDNS || !order.terminal()
			orders = append(orders, model.Config{"id": certificateID, "url": order.URL, "closed": order.Closed})
		} else if !os.IsNotExist(err) {
			return plan, nil, err
		}
	}
	revisionInput, err := json.Marshal([]any{record, shared, plan.Sites, plan.Files, targets, blocker, panelURL, orders})
	if err != nil {
		return plan, nil, err
	}
	plan.Revision = security.Hash(string(revisionInput))
	return plan, model.Config{
		"revision": plan.Revision, "targets": targets, "blocker": blocker,
		"panel": plan.PanelID != "", "url": panelURL, "fingerprint": record.Fingerprint,
		"pendingDNS": pendingDNS, "sharedRecords": len(plan.SharedIDs),
	}, nil
}

func (e *Engine) certificateDeletionSiteConfig(site model.Resource) string {
	return filepath.Join(e.Root, "instances", site.Config.String("instanceId"), "conf", "sites", site.ID+".conf")
}

func (e *Engine) caddyDeletionFiles(instanceID string, domains []string, fingerprint string) ([]string, error) {
	storage := filepath.Join(e.Root, "instances", instanceID, "data", "caddy", "certificates")
	root, err := os.OpenRoot(storage)
	if err != nil {
		return nil, errors.New("无法核对 Caddy 自动证书材料")
	}
	defer root.Close()
	issuers, err := os.ReadDir(storage)
	if err != nil {
		return nil, err
	}
	var files []string
	found := false
	for _, issuer := range issuers {
		if !issuer.IsDir() {
			continue
		}
		for _, domain := range domains {
			prefix := filepath.Join(issuer.Name(), domain, domain)
			cert, err := saasRead(root, prefix+".crt", 128<<10)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return nil, err
			}
			key, err := saasRead(root, prefix+".key", 32<<10)
			if err != nil {
				return nil, err
			}
			leaf, err := parseLibraryCertificate(cert, key)
			if err != nil || !sameCertificateDomains(leaf.DNSNames, []string{domain}) {
				return nil, errors.New("Caddy 证书包含其他域名，无法单独清理")
			}
			digest := sha256.Sum256(leaf.Raw)
			found = found || hex.EncodeToString(digest[:]) == fingerprint
			for _, suffix := range []string{".crt", ".key", ".json"} {
				files = append(files, filepath.Join(storage, prefix+suffix))
			}
		}
	}
	if !found {
		return nil, errors.New("未找到登记的 Caddy 自动证书指纹")
	}
	return files, nil
}

func (e *Engine) deleteLibraryCertificate(ctx context.Context, op model.Operation, log func(string)) (model.Config, error) {
	id := op.Resource.ID
	var recorded model.Config
	receiptID := certificateDeletionResultID(id, op.Params.String("taskId"), op.Params.String("revision"))
	if err := e.readCertificateRecord(certificateDeletionResults, receiptID, &recorded); err == nil {
		return recorded, nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	var pending certificateDeletion
	if err := e.readCertificateRecord(certificateDeletionRecords, id, &pending); err == nil {
		if pending.TaskID != op.Params.String("taskId") || !pending.Committed ||
			op.Params.String("revision") != "" && pending.Revision != op.Params.String("revision") {
			return nil, errors.New("上次删除尚待核对，请查看原任务")
		}
		return e.finishCertificateDeletion(pending, log)
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	plan, preview, err := e.planCertificateDeletion(id, false)
	if err != nil {
		return nil, err
	}
	if blocker := preview.String("blocker"); blocker != "" {
		return nil, errors.New(blocker)
	}
	if preview.Bool("panel") {
		return nil, errors.New("面板证书须通过确认后的 HTTP 入口删除")
	}
	revision := op.Params.String("revision")
	if (revision != "" || len(plan.Sites) > 0 || len(plan.SharedIDs) > 0 || preview.Bool("pendingDNS")) && revision != plan.Revision {
		return nil, errors.New("证书部署或订单状态已变更，请重新预检")
	}
	plan.TaskID = op.Params.String("taskId")
	return e.applyCertificateDeletion(ctx, plan, log)
}

func (e *Engine) applyCertificateDeletion(ctx context.Context, plan certificateDeletion, log func(string)) (model.Config, error) {
	if err := e.prepareCertificateDeletion(ctx, &plan); err != nil {
		return nil, err
	}
	if err := e.switchCertificateDeletion(ctx, plan, log); err != nil {
		return nil, e.abortCertificateDeletion(plan, err, log)
	}
	plan.Committed = true
	if err := e.writeCertificateRecord(certificateDeletionRecords, plan.ID, plan); err != nil {
		return nil, e.abortCertificateDeletion(plan, err, log)
	}
	return e.finishCertificateDeletion(plan, log)
}

func (e *Engine) prepareCertificateDeletion(ctx context.Context, plan *certificateDeletion) error {
	for i := range plan.Sites {
		site := &plan.Sites[i]
		if err := probeLibraryCertificate(ctx, site.Domains, site.Fingerprint); err != nil {
			return err
		}
		inst, err := e.load(site.Next.Config.String("instanceId"))
		if err != nil {
			return err
		}
		base := filepath.Join(e.Root, "sites", site.Next.ID)
		site.Next.Config["probeToken"] = security.ID()
		if err := prepareSiteAccess(site.Next, base); err != nil {
			return err
		}
		next := e.renderSite(site.Next, inst, base)
		site.Next.Config["renderedConfig"] = next
		site.Next.Config["configHash"] = security.Hash(next)
	}
	raw, err := json.Marshal(plan)
	if err != nil || len(raw) > 2<<20 {
		return errors.New("证书关联的配置过大，无法保存可恢复的删除任务")
	}
	return e.writeCertificateRecord(certificateDeletionRecords, plan.ID, plan)
}

func (e *Engine) abortCertificateDeletion(plan certificateDeletion, cause error, log func(string)) error {
	recovery, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := e.rollbackCertificateDeletion(recovery, plan, log); err != nil {
		return errors.Join(cause, fmt.Errorf("证书删除回退待核查：%w", err))
	}
	return cause
}

func (e *Engine) switchCertificateDeletion(ctx context.Context, plan certificateDeletion, log func(string)) error {
	for _, site := range plan.Sites {
		inst, err := e.load(site.Next.Config.String("instanceId"))
		if err != nil {
			return err
		}
		log("停用 HTTPS：" + site.Next.Name)
		path := e.certificateDeletionSiteConfig(site.Next)
		if err := e.applySiteWebConfig(ctx, site.Next, inst, path, []byte(site.Next.Config.String("renderedConfig")),
			[]byte(site.Original.Config.String("renderedConfig")), log); err != nil {
			return err
		}
	}
	// A shared certificate can still be served by the other virtual hosts
	// until every associated configuration has been reloaded.
	for _, site := range plan.Sites {
		if err := verifyRetiredCertificate(ctx, site.Domains, plan.Fingerprint, site.Fingerprint); err != nil {
			return err
		}
	}
	return nil
}

func verifyRetiredCertificate(ctx context.Context, domains []string, fingerprints ...string) error {
	for _, domain := range domains {
		host := strings.Replace(domain, "*.", "opsview-probe.", 1)
		probe, cancel := context.WithTimeout(ctx, 3*time.Second)
		conn, err := (&tls.Dialer{
			NetDialer: &net.Dialer{Timeout: 2 * time.Second},
			Config:    &tls.Config{ServerName: host, InsecureSkipVerify: true}, // compare the actual SNI certificate, including expired certificates
		}).DialContext(probe, "tcp", "127.0.0.1:443")
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				return fmt.Errorf("无法核对 %s 的 HTTPS 停用状态", domain)
			}
			continue
		}
		peers := conn.(*tls.Conn).ConnectionState().PeerCertificates
		_ = conn.Close()
		if len(peers) > 0 {
			digest := sha256.Sum256(peers[0].Raw)
			if slices.Contains(fingerprints, hex.EncodeToString(digest[:])) || peers[0].VerifyHostname(host) == nil {
				return fmt.Errorf("%s 仍在提供待删除证书", domain)
			}
		}
	}
	return nil
}

func (e *Engine) rollbackCertificateDeletion(ctx context.Context, plan certificateDeletion, log func(string)) error {
	for _, site := range slices.Backward(plan.Sites) {
		path := e.certificateDeletionSiteConfig(site.Original)
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		switch string(raw) {
		case site.Original.Config.String("renderedConfig"):
			if probeLibraryCertificate(ctx, site.Domains, site.Fingerprint) == nil {
				continue
			}
		case site.Next.Config.String("renderedConfig"):
		default:
			return errors.New("检测到外部修改，保留入口和删除记录")
		}
		inst, err := e.load(site.Original.Config.String("instanceId"))
		if err != nil {
			return err
		}
		if err := e.applySiteWebConfig(ctx, site.Original, inst, path,
			[]byte(site.Original.Config.String("renderedConfig")), raw, log); err != nil {
			return err
		}
	}
	for _, site := range plan.Sites {
		if err := probeLibraryCertificate(ctx, site.Domains, site.Fingerprint); err != nil {
			return err
		}
	}
	return os.Remove(e.certificatePath(certificateDeletionRecords, plan.ID))
}

func (e *Engine) finishCertificateDeletion(plan certificateDeletion, log func(string)) (model.Config, error) {
	targets := make([]model.Config, 0, len(plan.Sites))
	for _, site := range plan.Sites {
		current, err := e.load(site.Next.ID)
		if err != nil {
			return nil, err
		}
		raw, err := os.ReadFile(e.certificateDeletionSiteConfig(site.Next))
		if err != nil || security.Hash(string(raw)) != site.Next.Config.String("configHash") {
			return nil, errors.New("实际入口与删除回执不符，保留证书材料供核对")
		}
		if current.Config.String("configHash") == site.Original.Config.String("configHash") {
			if err := e.save(site.Next); err != nil {
				return nil, err
			}
		} else if current.Config.String("configHash") != site.Next.Config.String("configHash") {
			return nil, errors.New("站点已变更，保留证书材料供核对")
		}
		targets = append(targets, model.Config{
			"siteId": site.Next.ID, "previousConfigHash": site.Original.Config.String("configHash"),
			"configHash": site.Next.Config.String("configHash"), "tls": site.Next.Config.Bool("tls"),
			"tlsMode": site.Next.Config.String("tlsMode"), "redirectHTTPS": site.Next.Config.Bool("redirectHTTPS"),
			"certificateDisabledDomains": site.Next.Config.String("certificateDisabledDomains"),
			"probeToken":                 site.Next.Config.String("probeToken"),
		})
	}
	ids := append([]string{plan.ID}, plan.SharedIDs...)
	paths := slices.Clone(plan.Files)
	for _, id := range ids {
		paths = append(paths, e.certificatePath(manualDNSOrders, id), e.certificatePath("library", id))
	}
	for _, path := range paths {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}
	for _, id := range ids {
		if err := os.RemoveAll(filepath.Join(e.Root, "certificates", "versions", id)); err != nil {
			return nil, err
		}
	}
	result := model.Config{"certificateId": plan.ID, "sharedCertificateIds": plan.SharedIDs, "sites": targets, "operationRevision": plan.Revision, "taskId": plan.TaskID}
	receiptID := certificateDeletionResultID(plan.ID, plan.TaskID, plan.Revision)
	if err := e.writeCertificateRecord(certificateDeletionResults, receiptID, result); err != nil {
		return nil, err
	}
	if err := os.Remove(e.certificatePath(certificateDeletionRecords, plan.ID)); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	log("证书及受管副本已清理")
	return result, nil
}

func (e *Engine) recoverCertificateDeletions(ctx context.Context) error {
	ids, err := e.certificateIDs(certificateDeletionRecords)
	if err != nil {
		return err
	}
	for _, id := range ids {
		var plan certificateDeletion
		if err := e.readCertificateRecord(certificateDeletionRecords, id, &plan); err != nil {
			return err
		}
		if plan.PanelID != "" {
			pending, err := e.loadPending()
			if err != nil || pending.DeleteRequestID != id || pending.DeleteRevision != plan.Revision {
				return errors.Join(err, errors.New("面板证书删除状态待核对"))
			}
			plan.Committed = pending.DeleteConfirmed
		}
		if plan.Committed {
			if _, err := e.finishCertificateDeletion(plan, func(string) {}); err != nil {
				return err
			}
		} else if err := e.rollbackCertificateDeletion(ctx, plan, func(string) {}); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) certificateDeletionReceipts() ([]model.Config, error) {
	ids, err := e.certificateIDs(certificateDeletionResults)
	if err != nil {
		return nil, err
	}
	results := make([]model.Config, 0, len(ids))
	for _, id := range ids {
		var result model.Config
		if err := e.readCertificateRecord(certificateDeletionResults, id, &result); err != nil {
			return nil, err
		}
		results = append(results, result)
	}
	return results, nil
}
