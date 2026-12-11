package executor

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"time"

	"github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/acme/api"

	"opsview/internal/model"
)

const manualDNSOrders = "manual-dns"

type manualTXTRecord struct {
	Host  string `json:"host"`
	Value string `json:"value"`
}

type manualDNSOrder struct {
	ID             string            `json:"id"`
	SiteID         string            `json:"siteId,omitempty"`
	SiteConfigHash string            `json:"siteConfigHash,omitempty"`
	Domains        []string          `json:"domains"`
	Records        []manualTXTRecord `json:"records"`
	Expires        time.Time         `json:"expires,omitzero"`
	Renewal        bool              `json:"renewal"`
	Closed         bool              `json:"closed"`
	Directory      string            `json:"directory"`
	Account        string            `json:"account"`
	URL            string            `json:"url"`
	Key            []byte            `json:"key"`
	CSR            []byte            `json:"csr"`
	Previous       string            `json:"previous"`
}

func (e *Engine) pendingManualDNSOrders() ([]model.Config, error) {
	ids, err := e.certificateIDs(manualDNSOrders)
	if err != nil {
		return nil, err
	}
	rows := make([]model.Config, 0, len(ids))
	for _, id := range ids {
		var pending manualDNSOrder
		if err := e.readCertificateRecord(manualDNSOrders, id, &pending); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, err
		}
		rows = append(rows, model.Config{"id": id, "domains": pending.Domains, "records": pending.Records, "expires": pending.Expires, "renewal": pending.Renewal, "siteId": pending.SiteID, "closed": pending.terminal()})
	}
	return rows, nil
}

func (p manualDNSOrder) terminal() bool {
	return p.Closed || !p.Expires.IsZero() && !time.Now().Before(p.Expires)
}

// The caller holds dnsOrderMu for the original request or its continuation.
func (e *Engine) manualDNSCertificate(ctx context.Context, op model.Operation, record libraryCertificate, log func(string)) (model.Config, error) {
	id := op.Resource.ID
	if !saasID.MatchString(id) {
		return nil, errors.New("手动 DNS 订单编号无效")
	}
	continuing := op.Name == "ssl.dns-continue"
	var pending manualDNSOrder
	err := e.readCertificateRecord(manualDNSOrders, id, &pending)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if continuing {
		if err != nil || pending.ID != id || pending.terminal() {
			return nil, errors.New("此手动 DNS 订单不存在、已失效或已完成，请重新发起申请")
		}
		if pending.SiteID != "" {
			e.siteMu.Lock()
			defer e.siteMu.Unlock()
			if err := e.verifyCertificateIssueSite(pending.SiteID, pending.SiteConfigHash, pending.Domains); err != nil {
				return nil, err
			}
		}
		if pending.Renewal {
			if err := e.readCertificateRecord("library", id, &record); err != nil || record.ID != id ||
				record.Owner != "" || record.RenewalSource != "panel" || record.Method != "dns-manual" {
				return nil, errors.New("该证书的续期配置已变更")
			}
		} else {
			var saved libraryCertificate
			if err := e.readCertificateRecord("library", id, &saved); err == nil {
				if saved.ID != id || saved.Source != "letsencrypt" || saved.Method != "dns-manual" || saved.Owner != "" {
					return nil, errors.New("已存证书与手动 DNS 订单不符")
				}
				record = saved
			} else if !os.IsNotExist(err) {
				return nil, err
			} else {
				record = libraryCertificate{ID: id, Domains: pending.Domains, Source: "letsencrypt", Method: "dns-manual", RenewalSource: "panel"}
			}
		}
	} else if err == nil && !pending.terminal() {
		return model.Config{"orderId": id, "pendingDNS": true}, nil
	}
	record.ID = id
	account := model.Resource{Config: model.Config{"email": op.Params.String("email"), "acceptACMETerms": true}}
	cfg, _, err := e.certificateClientConfig(ctx, account)
	if err != nil {
		return nil, err
	}
	accountURL := cfg.User.GetRegistration().URI
	core, err := api.New(cfg.HTTPClient, cfg.UserAgent, cfg.CADirURL, accountURL, cfg.User.GetPrivateKey())
	if err != nil {
		return nil, err
	}
	var order acme.ExtendedOrder
	if continuing {
		if pending.Directory != cfg.CADirURL || pending.Account != accountURL ||
			!sameCertificateDomains(pending.Domains, record.Domains) {
			return nil, errors.New("订单的 ACME 服务、账号或域名已变更")
		}
		order, err = core.Orders.Get(pending.URL)
	} else {
		pending, err = newManualDNSOrder(id, record, op.Name == "ssl.renew", cfg.CADirURL, accountURL)
		if err != nil {
			return nil, err
		}
		pending.SiteID, pending.SiteConfigHash = op.Params.String("siteId"), op.Params.String("siteConfigHash")
		order, err = core.Orders.New(record.Domains)
		if err == nil {
			if order.Location == "" {
				return nil, errors.New("ACME 服务未返回订单地址")
			}
			pending.URL = order.Location
			pending.Expires, _ = time.Parse(time.RFC3339, order.Expires)
			err = e.writeCertificateRecord(manualDNSOrders, id, pending)
		}
	}
	if err != nil {
		return nil, err
	}
	if order.Status == acme.StatusInvalid {
		pending.Closed = true
		pending.Key, pending.CSR = nil, nil
		if err := e.writeCertificateRecord(manualDNSOrders, id, pending); err != nil {
			return nil, err
		}
		return nil, errors.New("ACME 订单已失效，请重新发起申请")
	}
	if pending.Renewal && record.Fingerprint != pending.Previous && order.Status != acme.StatusValid {
		return nil, errors.New("续期基准证书已变更")
	}
	if order.Status == acme.StatusPending {
		challenges, records, err := manualOrderChallenges(ctx, core, order, pending.Domains)
		if err != nil {
			return nil, err
		}
		if len(records) > 0 {
			for _, entry := range records {
				if !slices.Contains(pending.Records, entry) {
					pending.Records = append(pending.Records, entry)
				}
			}
			if err := e.writeCertificateRecord(manualDNSOrders, id, pending); err != nil {
				return nil, err
			}
		}
		if !continuing && len(records) > 0 {
			log("订单已保存。添加 SSL 管理中列出的 TXT 记录后，点击继续验证。")
			return model.Config{"orderId": id, "pendingDNS": true}, nil
		}
		for _, record := range records {
			lookup, cancel := context.WithTimeout(ctx, 5*time.Second)
			values, err := net.DefaultResolver.LookupTXT(lookup, record.Host)
			cancel()
			if err != nil || !slices.Contains(values, record.Value) {
				return nil, fmt.Errorf("尚未查到 %s 的本次 TXT 值，可在 DNS 生效后继续同一订单", record.Host)
			}
		}
		for _, challenge := range challenges {
			if _, err = core.Challenges.New(challenge); err != nil {
				return nil, err
			}
		}
	}
	wait, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	for order.Status != acme.StatusValid {
		switch order.Status {
		case acme.StatusReady:
			if _, err := core.Orders.UpdateForCSR(order.Finalize, pending.CSR); err != nil {
				return nil, err
			}
		case acme.StatusPending, acme.StatusProcessing:
		case acme.StatusInvalid:
			pending.Closed = true
			pending.Key, pending.CSR = nil, nil
			if err := e.writeCertificateRecord(manualDNSOrders, id, pending); err != nil {
				return nil, err
			}
			return nil, errors.New("ACME 验证未通过，请重新发起订单")
		default:
			return nil, errors.New("ACME 订单状态无效")
		}
		select {
		case <-wait.Done():
			return nil, errors.New("ACME 验证尚未完成，可继续核对同一订单")
		case <-time.After(2 * time.Second):
		}
		order, err = core.Orders.Get(pending.URL)
		if err != nil {
			return nil, err
		}
	}
	cert, _, err := core.Certificates.Get(order.Certificate, true)
	if err != nil {
		return nil, err
	}
	previous := record
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pending.Key})
	if err := setLibraryMaterial(&record, cert, key); err != nil {
		return nil, err
	}
	if !sameCertificateDomains(record.Domains, pending.Domains) ||
		!record.Expires.After(time.Now()) || record.NotBefore.After(time.Now()) {
		return nil, errors.New("ACME 证书的域名或有效期与申请不符")
	}
	if record.Fingerprint != previous.Fingerprint {
		if !record.Expires.After(previous.Expires) || pending.Renewal && previous.Fingerprint != pending.Previous {
			return nil, errors.New("续期证书的有效期或基准不符")
		}
		if err = e.saveLibraryVersion(record); err != nil {
			return nil, err
		}
	}
	if err := os.Remove(e.certificatePath(manualDNSOrders, id)); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	for _, entry := range pending.Records {
		log("请删除本订单的 DNS TXT 值 " + entry.Host + " = " + entry.Value)
	}
	return model.Config{"certificateId": id, "renewed": pending.Renewal}, nil
}

func newManualDNSOrder(id string, record libraryCertificate, renewal bool, directory, account string) (manualDNSOrder, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return manualDNSOrder{}, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return manualDNSOrder{}, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: record.Domains}, key)
	if err != nil {
		return manualDNSOrder{}, err
	}
	return manualDNSOrder{ID: id, Domains: record.Domains, Renewal: renewal, Previous: record.Fingerprint, Directory: directory, Account: account, Key: der, CSR: csr}, nil
}

func manualOrderChallenges(ctx context.Context, core *api.Core, order acme.ExtendedOrder, domains []string) ([]string, []manualTXTRecord, error) {
	var challenges []string
	var records []manualTXTRecord
	for _, url := range order.Authorizations {
		auth, err := core.Authorizations.Get(url)
		if err != nil {
			return nil, nil, err
		}
		domain := auth.Identifier.Value
		if auth.Wildcard {
			domain = "*." + domain
		}
		if auth.Identifier.Type != "dns" || !slices.Contains(domains, domain) {
			return nil, nil, errors.New("ACME 授权包含未申请的域名")
		}
		if auth.Status == acme.StatusValid {
			continue
		}
		index := slices.IndexFunc(auth.Challenges, func(challenge acme.Challenge) bool { return challenge.Type == "dns-01" })
		if auth.Status != acme.StatusPending || index < 0 {
			return nil, nil, errors.New("ACME 域名授权未提供可用的 DNS 验证")
		}
		challenge := auth.Challenges[index]
		switch challenge.Status {
		case acme.StatusProcessing, acme.StatusValid:
			continue
		case acme.StatusPending:
			keyAuth, err := core.GetKeyAuthorization(challenge.Token)
			if err != nil {
				return nil, nil, err
			}
			host := "_acme-challenge." + auth.Identifier.Value + "."
			lookup, cancel := context.WithTimeout(ctx, 2*time.Second)
			canonical, err := net.DefaultResolver.LookupCNAME(lookup, host)
			cancel()
			if err == nil {
				host = canonical
			}
			value := sha256.Sum256([]byte(keyAuth))
			challenges = append(challenges, challenge.URL)
			records = append(records, manualTXTRecord{Host: host, Value: base64.RawURLEncoding.EncodeToString(value[:])})
		default:
			return nil, nil, errors.New("ACME DNS 验证已失效")
		}
	}
	return challenges, records, nil
}
