//go:build linux

package executor

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"

	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"opsview/internal/model"
	"opsview/internal/security"
)

func TestManualDNSCertificateResumesSameOrder(t *testing.T) {
	if os.Getenv("OPSVIEW_TEST_LIBRARY_PEBBLE") != "1" {
		t.Skip("set OPSVIEW_TEST_LIBRARY_PEBBLE with the isolated Pebble fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var dnsMu sync.RWMutex
	published := map[string][]string{}
	directory := startCertificateDNSFixture(t, ctx, "127.0.0.1:0", "manual.example.test.", func(name string) []string {
		dnsMu.RLock()
		defer dnsMu.RUnlock()
		return append([]string(nil), published[name]...)
	})
	var data []byte

	root := t.TempDir()
	openExecutor := func() *Engine {
		e := &Engine{Root: root, PanelCertificatePath: filepath.Join(root, "panel.pem"), testACMEDirectory: directory}
		if err := e.Initialize(); err != nil {
			t.Fatal(err)
		}
		return e
	}
	id := security.ID()
	op := model.Operation{Name: "ssl.issue", Resource: model.Resource{ID: id}, Params: model.Config{
		"domains": "manual.example.test *.manual.example.test", "method": "dns-manual", "email": "opsview@example.test", "acceptTerms": true,
	}}
	e := openExecutor()
	log := func(line string) { t.Log(line) }
	first, err := e.Execute(ctx, op, log)
	if err != nil || first.String("orderId") != id || !first.Bool("pendingDNS") {
		t.Fatal("initial certificate request did not persist the order", err)
	}
	var order manualDNSOrder
	if err := e.readCertificateRecord(manualDNSOrders, id, &order); err != nil || len(order.Records) != 2 ||
		order.Records[0].Host != order.Records[1].Host || order.Records[0].Value == order.Records[1].Value {
		t.Fatal("apex and wildcard did not share a DNS name with independent values", err)
	}
	data, err = json.Marshal(func() model.Config {
		list, err := e.Execute(ctx, model.Operation{Name: "ssl.list"}, log)
		if err != nil {
			t.Fatal(err)
		}
		return list
	}())
	if err != nil || strings.Contains(string(data), order.URL) || strings.Contains(string(data), "privateKey") || strings.Contains(string(data), "\"csr\"") {
		t.Fatal("private order fields appeared in the public list", err)
	}
	e = openExecutor()
	op.Name = "ssl.dns-continue"
	if _, err := e.Execute(ctx, op, log); err == nil || !strings.Contains(err.Error(), "本次 TXT 值") {
		t.Fatal("missing TXT did not preserve the order for later verification", err)
	}
	var unchanged manualDNSOrder
	if err := e.readCertificateRecord(manualDNSOrders, id, &unchanged); err != nil || unchanged.URL != order.URL {
		t.Fatal("the retry changed the ACME order", err)
	}
	dnsMu.Lock()
	for _, record := range order.Records {
		published[record.Host] = append(published[record.Host], record.Value)
	}
	dnsMu.Unlock()
	result, err := e.Execute(ctx, op, log)
	if err != nil || result.String("certificateId") != id {
		t.Fatal("the restarted executor did not finish the wildcard order", err)
	}
	var issued libraryCertificate
	if err := e.readCertificateRecord("library", id, &issued); err != nil || issued.Method != "dns-manual" || len(issued.Domains) != 2 {
		t.Fatal("the issued certificate was not archived", err)
	}
	if err := e.readCertificateRecord(manualDNSOrders, id, &order); !os.IsNotExist(err) {
		t.Fatal("the completed order is still pending", err)
	}
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-time.After(time.Second):
	}
	op.Name = "ssl.renew"
	result, err = openExecutor().Execute(ctx, op, log)
	if err != nil {
		t.Fatal("manual DNS renewal could not start", err)
	}
	if result.Bool("pendingDNS") {
		if err := e.readCertificateRecord(manualDNSOrders, id, &order); err != nil {
			t.Fatal(err)
		}
		dnsMu.Lock()
		for _, record := range order.Records {
			published[record.Host] = append(published[record.Host], record.Value)
		}
		dnsMu.Unlock()
		op.Name = "ssl.dns-continue"
		result, err = openExecutor().Execute(ctx, op, log)
	}
	if err != nil || result.String("certificateId") != id || !result.Bool("renewed") {
		t.Fatal("manual DNS renewal did not preserve the certificate identity", err)
	}
	var renewed libraryCertificate
	if err := e.readCertificateRecord("library", id, &renewed); err != nil || issued.Fingerprint == renewed.Fingerprint ||
		!renewed.Expires.After(issued.Expires) {
		t.Fatal("renewal did not archive newer certificate material", err)
	}
}

func startCertificateDNSFixture(t *testing.T, ctx context.Context, address, zone string, txt func(string) []string) string {
	t.Helper()
	packet, err := net.ListenPacket("udp", address)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", packet.LocalAddr().String())
	if err != nil {
		packet.Close()
		t.Fatal(err)
	}
	const nameserver = "ns.opsview-dns.test."
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, request *dns.Msg) {
		reply := new(dns.Msg)
		reply.SetReply(request)
		reply.Authoritative = true
		reply.RecursionAvailable = true
		for _, q := range request.Question {
			header := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET}
			switch q.Qtype {
			case dns.TypeTXT:
				for _, value := range txt(q.Name) {
					reply.Answer = append(reply.Answer, &dns.TXT{Hdr: header, Txt: []string{value}})
				}
			case dns.TypeSOA:
				if q.Name == zone {
					reply.Answer = append(reply.Answer, &dns.SOA{Hdr: header, Ns: nameserver, Mbox: "dns.opsview-dns.test.", Serial: 1})
				}
			case dns.TypeNS:
				if q.Name == zone {
					reply.Answer = append(reply.Answer, &dns.NS{Hdr: header, Ns: nameserver})
				}
			case dns.TypeA:
				if q.Name == nameserver {
					reply.Answer = append(reply.Answer, &dns.A{Hdr: header, A: net.IPv4(127, 0, 0, 1)})
				}
			}
		}
		_ = w.WriteMsg(reply)
	})
	for _, server := range []*dns.Server{{PacketConn: packet, Handler: handler}, {Listener: listener, Handler: handler}} {
		ready := make(chan struct{})
		server.NotifyStartedFunc = func() { close(ready) }
		go func() { _ = server.ActivateAndServe() }()
		<-ready
		t.Cleanup(func() { _ = server.Shutdown() })
	}
	oldResolver := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, packet.LocalAddr().String())
	}}
	t.Cleanup(func() { net.DefaultResolver = oldResolver })
	return startCertificateTestACME(t, ctx, "-dnsserver", packet.LocalAddr().String())
}

func startCertificateTestACME(t *testing.T, ctx context.Context, args ...string) string {
	t.Helper()
	cert, key, ca, roots, _ := saasTLSFixture(t, t.TempDir(), "localhost")
	directory, bundle, stop := startSaaSTestACME(t, ctx, t.TempDir(), cert, key, ca, roots, args...)
	if directory == "" {
		t.Fatal("isolated Pebble binary is missing")
	}
	t.Cleanup(stop)
	data, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := x509.SystemCertPool()
	if err != nil {
		t.Fatal(err)
	}
	if !trust.AppendCertsFromPEM(data) {
		t.Fatal("invalid Pebble trust bundle")
	}
	oldTransport := http.DefaultTransport
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS12}}
	http.DefaultTransport = transport
	t.Cleanup(func() {
		transport.CloseIdleConnections()
		http.DefaultTransport = oldTransport
	})
	return directory
}

func TestManagedDNSCertificateIssuesAndRenewsWithPebble(t *testing.T) {
	if os.Getenv("OPSVIEW_TEST_LIBRARY_PEBBLE_AUTOMATIC_DNS") != "1" {
		t.Skip("run in an isolated Linux test network with the resolver set to 127.0.0.1")
	}
	for _, provider := range []string{"alidns", "tencentcloud"} {
		t.Run(provider, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			const (
				zone         = "example.test."
				host         = "www.example.test"
				name         = "_acme-challenge.www"
				unrelatedID  = "100000"
				unrelatedTXT = "unrelated TXT"
				accessKey    = "automatic-dns-fixture-access"
				secretKey    = "automatic-dns-fixture-secret"
			)
			var dnsMu sync.RWMutex
			records := map[string]string{unrelatedID: unrelatedTXT}
			creates, deletes := 0, 0
			directory := startCertificateDNSFixture(t, ctx, "127.0.0.1:53", zone, func(fqdn string) []string {
				if fqdn != name+"."+zone {
					return nil
				}
				dnsMu.RLock()
				defer dnsMu.RUnlock()
				values := make([]string, 0, len(records))
				for _, value := range records {
					values = append(values, value)
				}
				return values
			})
			root := t.TempDir()
			e := &Engine{Root: root, PanelCertificatePath: filepath.Join(root, "panel.pem"), testACMEDirectory: directory}
			e.testDNSTransport = newCertificateDNSFixtureTransport(t, provider, strings.TrimSuffix(zone, "."), name,
				func(value string) string {
					dnsMu.Lock()
					defer dnsMu.Unlock()
					creates++
					id := strconv.Itoa(100000 + creates)
					records[id] = value
					return id
				},
				func(id string) {
					dnsMu.Lock()
					defer dnsMu.Unlock()
					if records[id] == "" || id == unrelatedID {
						t.Fatalf("attempted to delete unowned DNS record %q", id)
					}
					delete(records, id)
					deletes++
				},
			)
			if err := e.Initialize(); err != nil {
				t.Fatal(err)
			}
			var logs []string
			log := func(line string) { logs = append(logs, line) }
			profile, err := e.Execute(ctx, model.Operation{Name: "ssl.dns-create", Params: model.Config{
				"provider": provider, "name": "isolated test zone", "zones": strings.TrimSuffix(zone, "."),
				"accessKey": accessKey, "secretKey": secretKey,
			}}, log)
			if err != nil || profile.String("id") == "" {
				t.Fatal("could not create DNS profile", err)
			}
			op := model.Operation{Name: "ssl.issue", Params: model.Config{
				"domains": host + " *." + host, "method": "dns-auto", "profileId": profile.String("id"),
				"email": "opsview@example.test", "acceptTerms": true,
			}}
			first, err := e.Execute(ctx, op, log)
			if err != nil || first.String("certificateId") == "" {
				t.Fatal("DNS automation did not issue a wildcard certificate", err)
			}
			id := first.String("certificateId")
			var issued libraryCertificate
			if err := e.readCertificateRecord("library", id, &issued); err != nil || issued.Method != "dns-auto" ||
				issued.RenewalSource != "panel" || issued.ProfileID != profile.String("id") ||
				!sameCertificateDomains(issued.Domains, []string{host, "*." + host}) {
				t.Fatal("automatic DNS certificate archive mismatch", err)
			}
			if creates != 2 || deletes != 2 || len(records) != 1 || records[unrelatedID] != unrelatedTXT {
				t.Fatalf("issue did not clean up only its own challenges (created %d, deleted %d)", creates, deletes)
			}
			time.Sleep(time.Second) // Pebble records expiry at second precision.
			op.Name = "ssl.renew"
			op.Resource.ID = id
			reissued, err := e.Execute(ctx, op, log)
			if err != nil || reissued.String("certificateId") != id {
				t.Fatal("DNS automation did not renew the same certificate", err)
			}
			if creates != deletes || len(records) != 1 || records[unrelatedID] != unrelatedTXT {
				t.Fatalf("renewal left DNS changes behind (created %d, deleted %d)", creates, deletes)
			}
			pending, err := e.certificateIDs(certificateDNSCleanupDir)
			if err != nil || len(pending) != 0 {
				t.Fatal("successful DNS cleanup left unfinished operations", err)
			}
			var renewed libraryCertificate
			if err := e.readCertificateRecord("library", id, &renewed); err != nil ||
				renewed.Fingerprint == issued.Fingerprint || !renewed.Expires.After(issued.Expires) {
				t.Fatal("renewal did not archive a newer leaf", err)
			}
			var previous libraryCertificate
			if err := e.readCertificateRecord("versions/"+id, issued.Fingerprint, &previous); err != nil || previous.Fingerprint != issued.Fingerprint {
				t.Fatal("the previously deployed version stopped being available", err)
			}
			for _, name := range []string{"ssl.dns-list", "ssl.list"} {
				result, err := e.Execute(ctx, model.Operation{Name: name}, log)
				if err != nil {
					t.Fatal(err)
				}
				encoded, err := json.Marshal(result)
				if err != nil || strings.Contains(string(encoded), accessKey) || strings.Contains(string(encoded), secretKey) ||
					strings.Contains(string(encoded), "privateKey") {
					t.Fatal("DNS or certificate list exposed private material", err)
				}
			}
			for _, path := range []string{e.certificatePath("dns", profile.String("id")), e.certificatePath("library", id)} {
				raw, err := os.ReadFile(path)
				if err != nil || strings.Contains(string(raw), accessKey) || strings.Contains(string(raw), secretKey) ||
					strings.Contains(string(raw), "privateKey") {
					t.Fatal("private material was not stored as ciphertext", err)
				}
			}
			output, err := json.Marshal([]any{profile, first, reissued, logs})
			if err != nil || strings.Contains(string(output), accessKey) || strings.Contains(string(output), secretKey) ||
				strings.Contains(string(output), "privateKey") {
				t.Fatal("task result or log exposed private material", err)
			}
		})
	}
}
