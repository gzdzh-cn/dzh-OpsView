package executor

import (
	"context"
	"errors"
	"io"
	"net/http"

	"opsview/internal/saasintegration"
)

const saasSiteBuildPath = "/saas-site-build"

func (c *Client) OpenSiteBuild(ctx context.Context, site, task, domain string, body io.Reader) (io.ReadCloser, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://executor"+saasSiteBuildPath, body)
	if err != nil {
		return nil, err
	}
	r.Header.Set("Content-Type", saasintegration.SiteBuildMedia)
	r.Header.Set("SaaS-Site-ID", site)
	r.Header.Set("SaaS-Task-ID", task)
	r.Header.Set("SaaS-Site-Domain", domain)
	resp, err := c.HTTP.Do(r)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != saasintegration.SiteBuildMedia {
		resp.Body.Close()
		return nil, errors.New("executor rejected site build")
	}
	return resp.Body, nil
}
