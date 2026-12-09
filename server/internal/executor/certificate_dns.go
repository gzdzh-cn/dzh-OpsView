package executor

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	openapi "github.com/alibabacloud-go/darabonba-openapi/v2/client"
	"github.com/alibabacloud-go/tea/dara"
	"github.com/alibabacloud-go/tea/tea"
	alidns "github.com/go-acme/alidns-20150109/v4/client"
	"github.com/go-acme/lego/v4/challenge/dns01"
	dnspod "github.com/go-acme/tencentclouddnspod/v20210323"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	tencenterrors "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/errors"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/profile"

	"opsview/internal/security"
)

const certificateDNSCleanupDir = "dns-cleanup"

type certificateDNSTXT struct {
	ProfileID string
	Zone      string
	RecordID  string
}

type managedCertificateDNS struct {
	ctx       context.Context
	engine    *Engine
	profileID string
	zones     []string
	create    func(context.Context, string, string, string) (string, error)
	remove    func(context.Context, certificateDNSTXT) error
	recordsMu sync.Mutex
	records   map[string]string
}

func (p *managedCertificateDNS) Present(domain, _, keyAuth string) error {
	info := dns01.GetChallengeInfo(domain, keyAuth)
	host := strings.TrimSuffix(strings.ToLower(info.EffectiveFQDN), ".")
	zone := ""
	for _, candidate := range p.zones {
		if strings.HasSuffix(host, "."+candidate) && len(candidate) > len(zone) {
			zone = candidate
		}
	}
	if zone == "" {
		return errors.New("DNS 验证记录超出密钥配置的授权范围")
	}
	recordID, err := p.create(p.ctx, zone, strings.TrimSuffix(host, "."+zone), info.Value)
	if err != nil {
		return errors.New("DNS 服务商创建 TXT 记录失败，请检查访问权限和域名配置")
	}
	record := certificateDNSTXT{ProfileID: p.profileID, Zone: zone, RecordID: recordID}
	id := security.ID()
	if err := p.engine.writeCertificateRecord(certificateDNSCleanupDir, id, record); err != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = p.remove(ctx, record)
		return errors.New("无法保存 DNS 清理记录，已尝试删除本次创建的 TXT 记录")
	}
	p.recordsMu.Lock()
	p.records[keyAuth] = id
	p.recordsMu.Unlock()
	return nil
}
func (p *managedCertificateDNS) CleanUp(_, _, keyAuth string) error {
	p.recordsMu.Lock()
	id, ok := p.records[keyAuth]
	p.recordsMu.Unlock()
	if !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := p.engine.cleanCertificateDNSRecord(ctx, id, p.remove); err != nil {
		return err
	}
	p.recordsMu.Lock()
	delete(p.records, keyAuth)
	p.recordsMu.Unlock()
	return nil
}
func (*managedCertificateDNS) Timeout() (time.Duration, time.Duration) {
	return 5 * time.Minute, 5 * time.Second
}

type aliDNSHTTP struct{ http.RoundTripper }

func (c aliDNSHTTP) Call(r *http.Request, _ *http.Transport) (*http.Response, error) {
	return c.RoundTrip(r)
}

func (e *Engine) newManagedCertificateDNS(ctx context.Context, settings certificateDNSProfile, names []string) (*managedCertificateDNS, error) {
	for _, name := range names {
		host := strings.TrimPrefix(name, "*.")
		if !slices.ContainsFunc(settings.Zones, func(zone string) bool { return host == zone || strings.HasSuffix(host, "."+zone) }) {
			return nil, errors.New("证书域名超出所选 DNS 配置的授权范围")
		}
	}
	p := &managedCertificateDNS{ctx: ctx, engine: e, profileID: settings.ID, zones: settings.Zones, records: map[string]string{}}
	switch settings.Provider {
	case "alidns":
		config := new(openapi.Config).SetAccessKeyId(settings.AccessKey).SetAccessKeySecret(settings.SecretKey).
			SetRegionId("cn-hangzhou").SetConnectTimeout(10000).SetReadTimeout(15000)
		if e.testDNSTransport != nil {
			config.SetHttpClient(aliDNSHTTP{e.testDNSTransport})
		}
		client, err := alidns.NewClient(config)
		if err != nil {
			return nil, errors.New("无法初始化阿里云云解析 DNS")
		}
		p.create = func(ctx context.Context, zone, name, value string) (string, error) {
			request := new(alidns.AddDomainRecordRequest).SetDomainName(zone).SetRR(name).SetType("TXT").SetValue(value).SetTTL(600)
			result, err := alidns.AddDomainRecordWithContext(ctx, client, request, &dara.RuntimeOptions{})
			if err != nil || result == nil || result.Body == nil || result.Body.RecordId == nil {
				return "", errors.New("无法确认 TXT 记录 ID")
			}
			return *result.Body.RecordId, nil
		}
		p.remove = func(ctx context.Context, record certificateDNSTXT) error {
			_, err := alidns.DeleteDomainRecordWithContext(ctx, client, new(alidns.DeleteDomainRecordRequest).SetRecordId(record.RecordID), &dara.RuntimeOptions{})
			var sdkErr *tea.SDKError
			var daraErr dara.BaseError
			if errors.As(err, &sdkErr) && dara.StringValue(sdkErr.Code) == "InvalidRecordId.NotFound" ||
				errors.As(err, &daraErr) && dara.StringValue(daraErr.GetCode()) == "InvalidRecordId.NotFound" {
				return nil
			}
			return err
		}
	case "tencentcloud":
		config := profile.NewClientProfile()
		config.HttpProfile.Endpoint = "dnspod.tencentcloudapi.com"
		config.HttpProfile.ReqTimeout = 15
		client, err := dnspod.NewClient(common.NewCredential(settings.AccessKey, settings.SecretKey), "", config)
		if err != nil {
			return nil, errors.New("无法初始化腾讯云 DNSPod")
		}
		if e.testDNSTransport != nil {
			client.WithHttpTransport(e.testDNSTransport)
		}
		p.create = func(ctx context.Context, zone, name, value string) (string, error) {
			request := dnspod.NewCreateRecordRequest()
			request.Domain, request.SubDomain = common.StringPtr(zone), common.StringPtr(name)
			request.RecordType, request.RecordLine = common.StringPtr("TXT"), common.StringPtr("默认")
			request.Value, request.TTL = common.StringPtr(value), common.Uint64Ptr(600)
			result, err := dnspod.CreateRecordWithContext(ctx, client, request)
			if err != nil || result == nil || result.Response == nil || result.Response.RecordId == nil {
				return "", errors.New("无法确认 TXT 记录 ID")
			}
			return strconv.FormatUint(*result.Response.RecordId, 10), nil
		}
		p.remove = func(ctx context.Context, record certificateDNSTXT) error {
			id, err := strconv.ParseUint(record.RecordID, 10, 64)
			if err != nil || id == 0 {
				return errors.New("无效的 DNSPod TXT 记录编号")
			}
			req := dnspod.NewDeleteRecordRequest()
			req.Domain, req.RecordId = common.StringPtr(record.Zone), common.Uint64Ptr(id)
			_, err = dnspod.DeleteRecordWithContext(ctx, client, req)
			var sdkErr *tencenterrors.TencentCloudSDKError
			if errors.As(err, &sdkErr) && sdkErr.GetCode() == dnspod.RESOURCENOTFOUND_NODATAOFRECORD {
				return nil
			}
			return err
		}
	default:
		return nil, errors.New("未知 DNS 服务商")
	}
	return p, nil
}

// Retry only confirmed provider record IDs. An ambiguous create response gives
// us no ownership evidence and cannot justify deletion by name or value.
func (e *Engine) cleanCertificateDNSRecord(ctx context.Context, id string, remove func(context.Context, certificateDNSTXT) error) error {
	var record certificateDNSTXT
	if err := e.readCertificateRecord(certificateDNSCleanupDir, id, &record); err != nil {
		return errors.New("无法读取待清理的 DNS 记录")
	}
	if record.RecordID == "" || record.Zone == "" || remove(ctx, record) != nil {
		return errors.New("DNS 服务商无法删除本次任务创建的 TXT 记录")
	}
	if err := os.Remove(e.certificatePath(certificateDNSCleanupDir, id)); err != nil {
		return errors.New("无法结清 DNS 清理记录")
	}
	return syncCertificateDNSCleanup(e)
}

func syncCertificateDNSCleanup(e *Engine) error {
	for _, directory := range []string{filepath.Join(e.Root, "certificates", certificateDNSCleanupDir), filepath.Join(e.Root, "certificates"), e.Root} {
		dir, err := os.Open(directory)
		if err != nil {
			return err
		}
		err = dir.Sync()
		_ = dir.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) watchCertificateDNSCleanup(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		if e.dnsOrderMu.TryLock() {
			e.recoverCertificateDNSCleanup(ctx)
			e.dnsOrderMu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (e *Engine) recoverCertificateDNSCleanup(ctx context.Context) {
	ids, err := e.certificateIDs(certificateDNSCleanupDir)
	if err != nil {
		log.Print("无法读取待清理 DNS 验证记录")
		return
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		if err := e.recoverCertificateDNSRecord(ctx, id); err != nil {
			log.Printf("DNS 验证记录清理仍待重试（%s）", id)
		}
	}
}

func (e *Engine) recoverCertificateDNSRecord(ctx context.Context, id string) error {
	var record certificateDNSTXT
	var profile certificateDNSProfile
	if err := e.readCertificateRecord(certificateDNSCleanupDir, id, &record); err != nil {
		return err
	}
	if err := e.readCertificateRecord("dns", record.ProfileID, &profile); err != nil {
		return err
	}
	if profile.ID != record.ProfileID || !slices.Contains(profile.Zones, record.Zone) {
		return errors.New("DNS 清理记录与原配置不匹配")
	}
	deadline, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	provider, err := e.newManagedCertificateDNS(deadline, profile, nil)
	if err != nil {
		return err
	}
	return e.cleanCertificateDNSRecord(deadline, id, provider.remove)
}
