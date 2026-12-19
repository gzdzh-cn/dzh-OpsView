package controller

import (
	"net/http"
	"path/filepath"
	"strings"

	"opsview/internal/model"
	"opsview/internal/saasruntime"
)

// Only server-owned registration fields establish ownership. Ordinary managed
// applications can use the same executable and directory naming conventions.
func protectedProject(site model.Resource) bool {
	return site.Kind == "site" && site.Config.String("saasReplica") != "" && saasruntime.ValidSiteProjectRoot(site.Config.String("saasProjectRoot"))
}

func (c *Controller) denyProjectWrite(w http.ResponseWriter, r *http.Request, site model.Resource) bool {
	if !protectedProject(site) {
		return false
	}
	c.App.Store.Audit("project.write.denied", site.ID, clientIP(r))
	fail(w, http.StatusForbidden, "此项目由 SaaS 平台托管，仅支持查看和重启")
	return true
}

func (c *Controller) denyProjectDeletion(w http.ResponseWriter, r *http.Request, items []model.SiteDeleteItem) bool {
	for _, item := range items {
		site, err := c.App.Store.Resource(item.ID)
		if err == nil && c.denyProjectWrite(w, r, site) {
			return true
		}
	}
	return false
}

func projectPathOverlap(path, root string) bool {
	if !filepath.IsAbs(path) {
		return false
	}
	path = filepath.Clean(path)
	return path == root || strings.HasPrefix(path, root+"/") || strings.HasPrefix(root, strings.TrimSuffix(path, "/")+"/")
}

func (c *Controller) denyProjectFiles(w http.ResponseWriter, r *http.Request, p model.Config) bool {
	switch p.String("action") {
	case "list", "read", "stat", "size", "search", "metadata", "identities", "favorite", "upload-status", "upload-cancel":
		return false
	}
	sites, err := c.App.Store.Resources("site")
	if err != nil {
		fail(w, 503, "无法核对站点归属")
		return true
	}
	var paths []string
	for _, key := range []string{"path", "source", "target", "destination", "dest", "directory", "targetPath", "destinationPath", "parent", "to", "from"} {
		if path := p.String(key); path != "" {
			paths = append(paths, path)
		}
	}
	if batch, ok := p["paths"].([]any); ok {
		for _, v := range batch {
			if path, ok := v.(string); ok {
				paths = append(paths, path)
			}
		}
	}
	for _, site := range sites {
		if !protectedProject(site) {
			continue
		}
		if p.String("resourceId") == site.ID {
			return c.denyProjectWrite(w, r, site)
		}
		for _, path := range paths {
			if projectPathOverlap(path, site.Config.String("saasProjectRoot")) {
				c.auditFileOperation(p.String("action"), "denied", model.Config{"path": path}, r)
				return c.denyProjectWrite(w, r, site)
			}
		}
	}
	return false
}
