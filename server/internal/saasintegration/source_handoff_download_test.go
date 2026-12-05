package saasintegration

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"opsview/internal/saasruntime"
)

type sourceHandoffDownloadFixture func(func(SourceHandoffStreamInfo) io.Writer) error

func (f sourceHandoffDownloadFixture) FetchSourceHandoff(_ context.Context, _ ActivationKey, _ string, _ LifecycleAuthorization, output func(SourceHandoffStreamInfo) io.Writer) error {
	return f(output)
}

func TestSourceHandoffDownloadDoesNotCompleteAnUnverifiedStream(t *testing.T) {
	// Write enough data to flush the HTTP server buffer before the last-byte check.
	body := bytes.Repeat([]byte("sqlite-fixture"), 640)
	desc := saasruntime.PortableSQLiteState{Bytes: int64(len(body)), SHA256: strings.Repeat("a", 64)}
	for _, tc := range []struct {
		name     string
		good     bool
		revoke   bool
		failure  error
		tooShort bool
	}{
		{name: "verified", good: true},
		{name: "source-revoked-before-final-byte", revoke: true},
		{name: "executor-digest-mismatch", failure: ErrActivationConflict},
		{name: "short-executor-stream", tooShort: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var allowed atomic.Bool
			allowed.Store(true)
			backend := sourceHandoffDownloadFixture(func(output func(SourceHandoffStreamInfo) io.Writer) error {
				p := body
				if tc.tooShort {
					p = p[:len(p)-1]
				}
				if _, err := output(SourceHandoffStreamInfo{Payload: desc}).Write(p); err != nil {
					return err
				}
				if tc.revoke {
					allowed.Store(false)
				}
				return tc.failure
			})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				serveSourceHandoffDownload(r.Context(), backend, w, ActivationKey{}, "", func(SiteLifecycleSpec) bool { return allowed.Load() }, time.Second)
			}))
			defer server.Close()
			resp, err := server.Client().Get(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			actual, err := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusOK || resp.ContentLength != desc.Bytes ||
				resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-SaaS-State-SHA256") != desc.SHA256 {
				t.Fatalf("unexpected stream headers: %v", resp.Header)
			}
			if tc.good {
				if err != nil || !bytes.Equal(actual, body) {
					t.Fatalf("verified stream returned %d bytes: %v", len(actual), err)
				}
			} else if !errors.Is(err, io.ErrUnexpectedEOF) || len(actual) >= len(body) {
				t.Fatalf("unverified stream returned %d bytes as complete: %v", len(actual), err)
			}
		})
	}
}
