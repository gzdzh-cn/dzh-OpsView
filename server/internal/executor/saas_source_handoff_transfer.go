package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	api "opsview/internal/saasintegration"
)

const saasSourceHandoffDownloadPath = "/saas-source-handoff/download"

// This binding is supplied by the panel after lookup of an authorized,
// persisted handoff. The Unix endpoint never accepts paths.
type SaaSSourceHandoffDownload = api.SaaSSourceHandoffDownload

// FetchSaaSSourceHandoff streams into a private staging writer. The caller
// must not mark the copy ready until this returns nil; partial output on a
// disconnected stream cannot be installed.
func (c *Client) FetchSaaSSourceHandoff(ctx context.Context, q SaaSSourceHandoffDownload, out io.Writer) error {
	if !q.Valid() || out == nil {
		return errors.New("invalid source handoff binding")
	}
	data, err := json.Marshal(q)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://executor"+saasSourceHandoffDownloadPath, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	size := q.Payload.Bytes
	mysqlDigest := ""
	if q.MySQL != nil {
		size += q.MySQL.Database.DumpBytes
		mysqlDigest = q.MySQL.Database.DumpSHA256
	}
	if resp.StatusCode != http.StatusOK || resp.ContentLength != size || resp.Header.Get("X-SaaS-MySQL-State-SHA256") != mysqlDigest ||
		resp.Header.Get("Content-Type") != "application/octet-stream" || resp.Header.Get("X-SaaS-State-SHA256") != q.Payload.SHA256 {
		return errors.New("source handoff receipt or file unavailable")
	}
	check := func(size int64, sum string) bool {
		h := sha256.New()
		n, err := io.CopyN(io.MultiWriter(out, h), resp.Body, size)
		return err == nil && n == size && hex.EncodeToString(h.Sum(nil)) == sum
	}
	if !check(q.Payload.Bytes, q.Payload.SHA256) || q.MySQL != nil && !check(q.MySQL.Database.DumpBytes, mysqlDigest) {
		return errors.New("source handoff transfer is incomplete or changed")
	}
	var trailing [1]byte
	if n, err := io.ReadFull(resp.Body, trailing[:]); n != 0 || !errors.Is(err, io.EOF) {
		return errors.New("source handoff transfer did not end at the declared size")
	}
	return ctx.Err()
}
