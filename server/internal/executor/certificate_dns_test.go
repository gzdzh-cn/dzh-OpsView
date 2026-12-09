package executor

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"opsview/internal/security"
)

type certificateDNSRoundTrip func(*http.Request) (*http.Response, error)

func (f certificateDNSRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestManagedDNSProvidersDeleteOnlyTheCreatedRecord(t *testing.T) {
	const zone, host, id = "example.test", "www.example.test", "1357908642"
	for _, provider := range []string{"alidns", "tencentcloud"} {
		t.Run(provider, func(t *testing.T) {
			root := t.TempDir()
			key, err := security.OpenVault(filepath.Join(root, "executor.key"))
			if err != nil {
				t.Fatal(err)
			}
			var requests []string
			e := &Engine{Root: root, Vault: key, testDNSTransport: newCertificateDNSFixtureTransport(t, provider, zone, "_acme-challenge.www",
				func(_ string) string {
					requests = append(requests, "create")
					return id
				},
				func(recordID string) {
					if recordID != id {
						t.Fatalf("wrong record ID %q", recordID)
					}
					requests = append(requests, "delete")
				},
			)}
			ctx := context.Background()
			profile := certificateDNSProfile{ID: security.ID(), Provider: provider, Zones: []string{zone}, AccessKey: "fixture-key", SecretKey: "fixture-secret"}
			if _, err := e.newManagedCertificateDNS(ctx, profile, []string{"outside.invalid"}); err == nil {
				t.Fatal("accepted a domain outside the authorized zone")
			}
			client, err := e.newManagedCertificateDNS(ctx, profile, []string{"*." + host})
			if err != nil {
				t.Fatal(err)
			}
			if err := client.Present(host, "token", "key-auth"); err != nil {
				t.Fatal(err)
			}
			if err := client.CleanUp(host, "token", "different-key-auth"); err != nil {
				t.Fatal(err)
			}
			if err := client.CleanUp(host, "token", "key-auth"); err != nil {
				t.Fatal(err)
			}
			expected := []string{"create", "delete"}
			if !slices.Equal(requests, expected) {
				t.Fatal("unexpected cloud DNS calls", requests)
			}
		})
	}
}

// This transport exercises the SDK's signed request encoding and response
// decoding while a test controls which records the fixture publishes.
func newCertificateDNSFixtureTransport(t *testing.T, provider, zone, name string, create func(string) string, remove func(string)) http.RoundTripper {
	t.Helper()
	return certificateDNSRoundTrip(func(r *http.Request) (*http.Response, error) {
		var body string
		if provider == "alidns" {
			params := r.URL.Query()
			action := params.Get("Action")
			if values := r.Header["x-acs-action"]; action == "" && len(values) == 1 {
				action = values[0]
			}
			switch action {
			case "AddDomainRecord":
				if params.Get("DomainName") != zone || params.Get("RR") != name || params.Get("Type") != "TXT" || params.Get("Value") == "" {
					t.Fatal("Alibaba Cloud received unexpected TXT parameters", params)
				}
				body = `{"RecordId":` + strconv.Quote(create(params.Get("Value"))) + `}`
			case "DeleteDomainRecord":
				recordID := params.Get("RecordId")
				remove(recordID)
				body = `{"RecordId":` + strconv.Quote(recordID) + `}`
			default:
				t.Fatal("unexpected Alibaba Cloud action", action)
			}
		} else {
			action := r.Header.Get("X-TC-Action")
			params := map[string]any{}
			dec := json.NewDecoder(r.Body)
			dec.UseNumber()
			if err := dec.Decode(&params); err != nil {
				t.Fatal(err)
			}
			if params["Domain"] != zone {
				t.Fatal("DNSPod received the wrong hosted zone")
			}
			switch action {
			case "CreateRecord":
				value, _ := params["Value"].(string)
				if params["SubDomain"] != name || params["RecordType"] != "TXT" || value == "" {
					t.Fatal("DNSPod received unexpected TXT parameters", params)
				}
				body = `{"Response":{"RecordId":` + create(value) + `,"RequestId":"create"}}`
			case "DeleteRecord":
				recordID, ok := params["RecordId"].(json.Number)
				if !ok {
					t.Fatal("DNSPod did not receive a numeric record ID")
				}
				remove(recordID.String())
				body = `{"Response":{"RequestId":"delete"}}`
			default:
				t.Fatal("unexpected DNSPod action", action)
			}
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
}
