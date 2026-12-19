package saasintegration

import (
	"context"
	"io"
	"net/http"
	"regexp"
	"slices"
	"time"
)

const SiteBuildMedia = "application/vnd.opsview.site-build.v1"

type SiteBuildTransport interface {
	OpenSiteBuild(context.Context, string, string, string, io.Reader) (io.ReadCloser, error)
}

var siteBuildRoute = regexp.MustCompile("^" + prefix + "sites/([a-f0-9]{32})/static-builds/([a-f0-9]{32})$")

var siteBuildSlots = make(chan struct{}, 1)

func serveSiteBuild(cfg Config, node string, w http.ResponseWriter, r *http.Request, site, task string) {
	if r.Method != http.MethodPost {
		methodFailure(w, http.MethodPost)
		return
	}
	domain := r.Header.Get("SaaS-Site-Domain")
	if len(r.Header.Values("SaaS-Site-Domain")) != 1 || !validPreflightDomain(domain) ||
		r.Header.Get("Content-Type") != SiteBuildMedia || r.Header.Get("Content-Encoding") != "" {
		writeReleaseError(w, errInput)
		return
	}
	if !requireReleaseNode(node, w, r) {
		return
	}
	client, err := machineAccess(cfg, node, r)
	if err != nil {
		writeReleaseError(w, err)
		return
	}
	authorize := func() bool {
		p, policy, err := machineAccessWithPolicy(cfg, node, r)
		if err != nil || p.Principal != client.Principal || !slices.Contains(p.Scopes, "release.write") {
			return false
		}
		if cfg.IsSiteDetached != nil {
			detached, err := cfg.IsSiteDetached(r.Context(), node, site, p.ManagedSites[site])
			if err != nil || detached {
				return false
			}
		}
		if p.ManagedSites[site] != "" && slices.Contains(p.ReleaseSites, site) {
			return true
		}
		if cfg.Provision == nil || !p.ReleaseOwnedSites {
			return false
		}
		if provisionAllowed(policy, p, site, &ProvisionSpec{Domain: domain}) {
			return true
		}
		owned, err := cfg.Provision.OwnsPrepared(r.Context(), ProvisionKey{Node: node, Principal: p.Principal, Site: site})
		return err == nil && owned && provisionDomainAllowed(p, domain)
	}
	if !authorize() {
		writeReleaseError(w, errRevoked)
		return
	}
	select {
	case siteBuildSlots <- struct{}{}:
		defer func() { <-siteBuildSlots }()
	default:
		writeReleaseError(w, errInboxBusy)
		return
	}
	_ = streamSiteBuild(w, r, func(ctx context.Context) (io.ReadCloser, error) {
		return cfg.SiteBuild.OpenSiteBuild(ctx, site, task, domain, r.Body)
	}, authorize)
}

// The private transport can work over HTTP/1.1 or HTTP/2 without buffering
// rendered pages or persisting the client's build stream in the panel.
func streamSiteBuild(w http.ResponseWriter, r *http.Request, open func(context.Context) (io.ReadCloser, error), allowed func() bool) error {
	control := http.NewResponseController(w)
	if r.ProtoMajor == 1 {
		if err := control.EnableFullDuplex(); err != nil {
			writeReleaseError(w, errNode)
			return err
		}
	}
	deadline := time.Now().Add(20 * time.Minute)
	_ = control.SetReadDeadline(deadline)
	_ = control.SetWriteDeadline(deadline)
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	var results io.ReadCloser
	defer func() {
		_ = control.SetReadDeadline(time.Now())
		if results != nil {
			_ = results.Close()
		}
	}()
	w.Header().Set("Content-Type", SiteBuildMedia)
	w.WriteHeader(http.StatusOK)
	if err := control.Flush(); err != nil {
		return err
	}
	var err error
	results, err = open(ctx)
	if err != nil {
		return err
	}
	buf := make([]byte, 64<<10)
	for {
		n, err := results.Read(buf)
		if n != 0 {
			if !allowed() {
				return errRevoked
			}
			if _, e := w.Write(buf[:n]); e != nil {
				return e
			}
			if e := control.Flush(); e != nil {
				return e
			}
		}
		if err != nil {
			return err
		}
	}
}
