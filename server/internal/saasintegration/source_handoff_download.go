package saasintegration

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"time"
)

// Do not send the final byte until the Unix transport has checked the
// entire digest and authorization has been rechecked. HTTP clients must
// not receive a complete Content-Length response if verification fails.
type sourceHandoffStream struct {
	http.ResponseWriter
	nextCheck time.Time
	authorize LifecycleAuthorization
	info      SourceHandoffStreamInfo
	size      int64
	written   int64
	last      byte
	started   bool
}

func (s *sourceHandoffStream) write(p []byte) (int, error) {
	if !s.started {
		h := s.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Type", "application/octet-stream")
		h.Set("Content-Length", strconv.FormatInt(s.size, 10))
		h.Set("X-SaaS-State-SHA256", s.info.Payload.SHA256)
		if s.info.MySQL != nil {
			h.Set("X-SaaS-SQLite-State-Bytes", strconv.FormatInt(s.info.Payload.Bytes, 10))
			h.Set("X-SaaS-MySQL-State-SHA256", s.info.MySQL.Database.DumpSHA256)
		}
		s.started = true
	}
	return s.ResponseWriter.Write(p)
}

func (s *sourceHandoffStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	now := time.Now()
	if !now.Before(s.nextCheck) {
		if !s.authorize(s.info.Spec) {
			return 0, ErrActivationDenied
		}
		s.nextCheck = now.Add(250 * time.Millisecond)
	}
	n := int64(len(p))
	if n > s.size-s.written {
		return 0, ErrActivationConflict
	}
	if n == s.size-s.written {
		s.last = p[len(p)-1]
		p = p[:len(p)-1]
	}
	if len(p) != 0 {
		written, err := s.write(p)
		if err != nil || written != len(p) {
			if err == nil {
				err = io.ErrShortWrite
			}
			return written, err
		}
	}
	s.written += n
	return int(n), nil
}

func serveSourceHandoffDownload(ctx context.Context, backend SiteSourceHandoffBackend, w http.ResponseWriter, key ActivationKey, resource string, authorize LifecycleAuthorization, timeout time.Duration) {
	// The node's normal short write deadline remains in effect on other APIs.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(timeout))
	stream := &sourceHandoffStream{ResponseWriter: w, authorize: authorize}
	err := backend.FetchSourceHandoff(ctx, key, resource, authorize, func(info SourceHandoffStreamInfo) io.Writer {
		stream.info, stream.size = info, info.Bytes()
		return stream
	})
	if err == nil && !authorize(stream.info.Spec) {
		err = ErrActivationDenied
	}
	if err == nil && (stream.size <= 0 || stream.written != stream.size) {
		err = ErrActivationConflict
	}
	if err == nil {
		n, err := stream.write([]byte{stream.last})
		if err == nil && n == 1 {
			return
		}
		panic(http.ErrAbortHandler)
	}
	if stream.started {
		panic(http.ErrAbortHandler)
	}
	writeActivationError(w, err)
}
