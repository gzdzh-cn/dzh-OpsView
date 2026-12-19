package executor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"opsview/internal/model"
)

// The panel supplies only a registered instance ID. Resolve every path from
// the executor's own encrypted instance record, under the website lock.
type projectWeb struct {
	engine         *Engine
	instance       model.Resource
	sites          string
	httpsListening bool
}

func (e *Engine) projectWeb(ctx context.Context, id string) (projectWeb, error) {
	if !saasID.MatchString(id) {
		return projectWeb{}, errSaaSConflict
	}
	inst, err := e.load(id)
	if err != nil || inst.ID != id || inst.Kind != "instance" || !inst.Installed() || inst.Config.String("software") != "nginx" || inst.Config.String("mode") != "native" || inst.Config.Int("port") != 80 {
		return projectWeb{}, errors.New("managed Nginx instance unavailable")
	}
	base := filepath.Join(e.Root, "instances", id)
	dir := filepath.Join(base, "conf/sites")
	if real, err := filepath.EvalSymlinks(dir); err != nil || real != dir {
		return projectWeb{}, errSaaSConflict
	}
	config, err := os.ReadFile(filepath.Join(base, "conf/nginx.conf"))
	if err != nil || !strings.Contains(string(config), "include "+dir+"/*.conf;") {
		return projectWeb{}, errors.New("managed site include missing")
	}
	if blocker := e.saasNginxRuntimeBlocker(ctx, inst); blocker != "" {
		return projectWeb{}, errors.New(blocker)
	}
	if _, err := saasNginxProcesses(ctx, base); err != nil {
		return projectWeb{}, fmt.Errorf("managed Nginx process: %w", err)
	}
	var httpsListening bool
	for _, port := range []int{80, 443} {
		state, err := saasEnvironmentPort(ctx, port, serviceName(inst))
		if err != nil || state != "managed" && !(port == 443 && state == "free") {
			return projectWeb{}, fmt.Errorf("unverified Nginx listener %d", port)
		}
		if port == 443 {
			httpsListening = state == "managed"
		}
	}
	return projectWeb{engine: e, instance: inst, sites: dir, httpsListening: httpsListening}, nil
}

func (web projectWeb) config(code string) string {
	return filepath.Join(web.sites, "saas-"+code+".conf")
}

func (web projectWeb) apply(ctx context.Context, p projectRecord) error {
	// The installation request is stable across retries and unique per restore.
	if !saasID.MatchString(p.Request) && p.Principal != "" {
		return errSaaSConflict
	}
	revision := saasHash([]byte(p.Request + ":" + p.Site))
	cert, _, err := web.engine.projectTLS(p)
	if err != nil {
		return err
	}
	logs := filepath.Join(web.engine.Root, "sites", "project-"+filepath.Base(p.Root), "logs")
	next := []byte(fmt.Sprintf(`server {
 listen 443 ssl;
 server_name %s;
 ssl_certificate %s/fullchain.pem;
 ssl_certificate_key %s/key.pem;
 access_log %s/access.log;
 error_log %s/error.log;
 location = /.opsview-health-%s { add_header X-OpsView-Revision %s; return 204; }
 location ~* ^/(%s)(/|$) {return 404;}
 location / {
  proxy_set_header Host $http_host;
  proxy_set_header X-Real-IP $remote_addr;
  proxy_pass http://unix:%s:;
 }
}
`, p.Domain, cert, cert, logs, logs, revision, revision, p.blockedPaths(), p.socket()))
	path := web.config(filepath.Base(p.Root))
	if _, err := os.Lstat(path); err == nil {
		prior, err := os.ReadFile(path)
		if err != nil || !saasProtectedFile(path, false) || !strings.Contains(string(prior), "server_name "+p.Domain+";") || !strings.Contains(string(prior), "proxy_pass http://unix:"+p.socket()+":;") {
			return errSaaSConflict
		}
		if string(prior) != string(next) {
			return web.engine.applyNginx(ctx, web.instance, path, next, prior, func(string) {})
		}
		if err := web.engine.webConfig(ctx, web.instance, func(string) {}, true); err != nil {
			return err
		}
		return probeNginx(ctx, web.instance, next)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return web.engine.applyNginx(ctx, web.instance, path, next, nil, func(string) {})
}
