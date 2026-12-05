package executor

import (
	"context"
	"io"
	"net/http"
)

// Lego creates its own requests. Bind them to the owning task so an
// interrupted or revoked operation cannot continue issuing a certificate.
// Preserve the per-request timeout and allow successful responses to be read
// before releasing the cancellation listener.
type acmeTaskTransport struct {
	task context.Context
	base http.RoundTripper
}

func (t acmeTaskTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := t.task.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(req.Context())
	stop := context.AfterFunc(t.task, cancel)
	release := func() {
		stop()
		cancel()
	}
	res, err := t.base.RoundTrip(req.WithContext(ctx))
	if err != nil {
		release()
		return nil, err
	}
	res.Body = acmeTaskBody{ReadCloser: res.Body, release: release}
	return res, nil
}

type acmeTaskBody struct {
	io.ReadCloser
	release func()
}

func (b acmeTaskBody) Close() error {
	defer b.release()
	return b.ReadCloser.Close()
}
