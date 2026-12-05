package saasruntime

import (
	"crypto/md5"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLocalCDNMatchesEdgeProtocolAndSite(t *testing.T) {
	now := time.Unix(1796256000, 0)
	site, other := strings.Repeat("a", 32), strings.Repeat("b", 32)
	route := "/uploads/files/20261203/" + strings.Repeat("c", 32) + ".pdf"
	digest := strings.Repeat("d", 64)
	for _, provider := range []string{"oss", "qiniu"} {
		t.Run(provider, func(t *testing.T) {
			cfg := localCDNConfig{Site: site, Provider: provider, Host: "cdn.fixture.invalid", Key: "testkey0123456789"}
			// A site that ends in 16 seconds gets no more than 15 seconds
			// of edge access, even with a 60-second edge policy.
			raw, err := cfg.signed(route, digest, now, now.Add(16*time.Second))
			if err != nil {
				t.Fatal(err)
			}
			target, err := url.Parse(raw)
			if err != nil || target.Host != cfg.Host {
				t.Fatal("signed URL host mismatch")
			}
			query := target.Query()
			if provider == "oss" {
				parts := strings.Split(query.Get("auth_key"), "-")
				if len(parts) != 4 {
					t.Fatal("OSS edge token is malformed")
				}
				ts := strconv.FormatInt(now.Unix()-45, 10)
				proof := md5.Sum([]byte(target.EscapedPath() + "-" + ts + "-" + parts[1] + "-0-" + cfg.Key))
				want := fmt.Sprintf("%s-%s-0-%x", ts, parts[1], proof)
				if query.Get("auth_key") != want {
					t.Fatal("OSS edge token or expiration did not match Type A")
				}
			} else {
				ts := strconv.FormatInt(now.Unix()+15, 16)
				proof := md5.Sum([]byte(cfg.Key + target.EscapedPath() + ts))
				if query.Get("t") != ts || query.Get("sign") != fmt.Sprintf("%x", proof) {
					t.Fatal("Qiniu edge token or expiration mismatch")
				}
			}
			resp := &http.Response{StatusCode: http.StatusFound, Header: make(http.Header)}
			resp.Header.Set("Location", raw)
			resp.Header.Set("Cache-Control", "no-store")
			resp.Header.Set("X-OpsView-Asset-SHA256", digest)
			if !verifiedCDNRedirectAt(resp, site, route, digest, now) ||
				verifiedCDNRedirectAt(resp, other, route, digest, now) ||
				verifiedCDNRedirectAt(resp, site, route, digest, now.Add(15*time.Second)) {
				t.Fatal("live probe accepted a wrong site or expired link")
			}
			target.RawQuery = ""
			resp.Header.Set("Location", target.String())
			if verifiedCDNRedirectAt(resp, site, route, digest, now) {
				t.Fatal("live probe accepted an unsigned redirect")
			}
		})
	}
}
