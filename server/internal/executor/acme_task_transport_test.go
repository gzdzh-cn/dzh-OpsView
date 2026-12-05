package executor

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestACMETaskContextStopsOutstandingRequest(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ready" {
			_, _ = io.WriteString(w, "certificate response")
			return
		}
		close(started)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	client := &http.Client{Transport: acmeTaskTransport{task: ctx, base: srv.Client().Transport}, Timeout: 3 * time.Second}
	res, err := client.Get(srv.URL + "/ready")
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil || string(data) != "certificate response" {
		t.Fatalf("response context closed before reading: %q (%v)", data, err)
	}
	done := make(chan error, 1)
	go func() {
		res, err := client.Get(srv.URL + "/pending")
		if res != nil {
			res.Body.Close()
		}
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("request never reached the CA fixture")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal("request did not stop with the owning task", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled certificate task kept waiting for the CA")
	}
}
