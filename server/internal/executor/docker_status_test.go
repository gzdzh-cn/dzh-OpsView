package executor

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type dockerRoundTrip func(*http.Request) (*http.Response, error)

func (f dockerRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func dockerResponse(code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}
}

func TestDockerOfflineStatusChecksServiceAndEngine(t *testing.T) {
	for _, tc := range []struct {
		name, load, active, want string
		cli, daemon              bool
		err                      error
	}{
		{"clean server", "not-found", "inactive", "not_installed", false, false, syscall.ENOENT},
		{"only a stale socket", "not-found", "inactive", "not_installed", false, false, syscall.ECONNREFUSED},
		{"only the client", "not-found", "inactive", "error", true, false, syscall.ENOENT},
		{"engine without a unit", "not-found", "inactive", "error", true, true, syscall.ECONNREFUSED},
		{"unit without the engine", "loaded", "inactive", "error", false, false, syscall.ENOENT},
		{"installed but stopped", "loaded", "inactive", "stopped", true, true, syscall.ECONNREFUSED},
		{"running but socket unavailable", "loaded", "active", "error", true, true, syscall.ENOENT},
		{"systemd unavailable", "", "", "error", false, false, syscall.ENOENT},
		{"socket access denied", "loaded", "inactive", "error", true, true, syscall.EACCES},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin := t.TempDir()
			t.Setenv("PATH", bin)
			write := func(name, body string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if tc.load != "" {
				write("systemctl", fmt.Sprintf("printf 'LoadState=%%s\\nActiveState=%%s\\n' %s %s\n", tc.load, tc.active))
			}
			if tc.daemon {
				write("dockerd", "exit 0\n")
			}
			if tc.cli {
				write("docker", "exit 0\n")
			}
			g := &dockerGateway{http: &http.Client{Transport: dockerRoundTrip(func(*http.Request) (*http.Response, error) {
				return nil, &os.PathError{Op: "connect", Path: "/run/docker.sock", Err: tc.err}
			})}}
			if got := g.status(context.Background()); got.String("status") != tc.want {
				t.Fatalf("status = %v, want %s", got, tc.want)
			}
		})
	}
}
func TestDockerNegotiatesHighestIntersectionAndCaches(t *testing.T) {
	for _, tc := range []struct {
		max, min, want string
		bad            bool
	}{{"1.41", "1.12", "1.41", false}, {"1.51", "1.44", "1.47", false}, {"1.40", "1.12", "", true}, {"1.50", "1.48", "", true}, {"garbage", "", "", true}} {
		t.Run(tc.max+tc.min, func(t *testing.T) {
			probes := 0
			g := &dockerGateway{http: &http.Client{Transport: dockerRoundTrip(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path != "/version" {
					t.Fatalf("version probe path %s", r.URL.Path)
				}
				probes++
				return dockerResponse(200, fmt.Sprintf(`{"Version":"20.10.24","ApiVersion":%q,"MinAPIVersion":%q}`, tc.max, tc.min)), nil
			})}}
			got, _, err := g.negotiate(context.Background())
			if (err != nil) != tc.bad || got != tc.want {
				t.Fatalf("got %q %v", got, err)
			}
			if tc.bad {
				return
			}
			_, _, _ = g.negotiate(context.Background())
			if probes != 1 {
				t.Fatal("cache missed")
			}
			g.expires = time.Now().Add(-time.Second)
			_, _, _ = g.negotiate(context.Background())
			if probes != 2 {
				t.Fatal("expired cache reused")
			}
		})
	}
}
func TestDockerOnlyReadRequestsRetry(t *testing.T) {
	for _, method := range []string{"GET", "POST", "DELETE"} {
		t.Run(method, func(t *testing.T) {
			probes, calls := 0, 0
			g := &dockerGateway{http: &http.Client{Transport: dockerRoundTrip(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/version" {
					probes++
					return dockerResponse(200, `{"Version":"20.10.24","ApiVersion":"1.41"}`), nil
				}
				if !strings.HasPrefix(r.URL.Path, "/v1.41/") {
					t.Fatalf("wrong negotiated URL %s", r.URL.Path)
				}
				calls++
				if calls == 1 {
					return dockerResponse(400, `{"message":"client version is too new"}`), nil
				}
				return dockerResponse(200, `[]`), nil
			})}}
			_, err := g.request(context.Background(), method, "/containers/json", nil)
			if method == "GET" {
				if err != nil || calls != 2 || probes != 2 {
					t.Fatal(calls, probes, err)
				}
			} else if err == nil || calls != 1 {
				t.Fatal("mutation replayed", calls, err)
			}
		})
	}
}
