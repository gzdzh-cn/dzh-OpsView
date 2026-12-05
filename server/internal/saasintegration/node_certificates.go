package saasintegration

import (
	"context"
	"time"
)

const nodeCertificateReadLimit = 128

// NodeCertificateSummary is a bounded projection of site registrations, not
// a probe of certificates currently presented to visitors.
type NodeCertificateSummary struct {
	State   string `json:"state"`
	Later   int    `json:"later"`
	DueSoon int    `json:"due_soon"`
	Expired int    `json:"expired"`
	Missing int    `json:"missing"`
	Unknown int    `json:"unknown"`
}

func nodeCertificateSummary(ctx context.Context, cfg Config, node string, client access, now time.Time) *NodeCertificateSummary {
	sites, err := managedSiteIDs(ctx, cfg, node, client, "", nodeCertificateReadLimit)
	if err != nil {
		return &NodeCertificateSummary{State: "unavailable"}
	}
	out := &NodeCertificateSummary{State: "complete"}
	if len(sites) > nodeCertificateReadLimit {
		out.State = "limited"
		sites = sites[:nodeCertificateReadLimit]
	}
	seen := make(map[string]bool, len(sites))
	for _, site := range sites {
		id, err := resolveManagedSite(ctx, cfg, node, client, site)
		if err != nil || ctx.Err() != nil {
			return &NodeCertificateSummary{State: "unavailable"}
		}
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		item, err := cfg.ReadManagedSite(ctx, id)
		if err != nil || ctx.Err() != nil {
			return &NodeCertificateSummary{State: "unavailable"}
		}
		if item == nil || item.Lifecycle != "" && item.Lifecycle != "restore_pending" {
			continue // Recycled or retired sites do not need certificate action.
		}
		if !item.TLS {
			out.Missing++
			continue
		}
		expiry, err := time.Parse(time.RFC3339, item.TLSNotAfter)
		switch {
		case err != nil:
			out.Unknown++
		case !expiry.After(now):
			out.Expired++
		case !expiry.After(now.Add(30 * 24 * time.Hour)):
			out.DueSoon++
		default:
			out.Later++
		}
	}
	return out
}
