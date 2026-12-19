package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"opsview/internal/logic"
	"time"

	"path/filepath"
	"regexp"

	"opsview/internal/dao"
	"opsview/internal/model"
	"opsview/internal/saasruntime"
)

func projectNginxID(store *dao.Store) (string, error) {
	instances, err := store.Resources("instance")
	if err != nil {
		return "", err
	}
	var id string
	for _, inst := range instances {
		if !model.IsWebServer(inst.Config.String("software")) {
			continue
		}
		if id != "" || inst.Config.String("software") != "nginx" || inst.Config.String("mode") != "native" || inst.Config.Int("port") != 80 || !inst.Installed() {
			return "", errors.New("expected one managed native Nginx on port 80")
		}
		id = inst.ID
	}
	if id == "" {
		return "", errors.New("managed Nginx missing")
	}
	return id, nil
}

// The private executor returns this receipt only after verifying the running project.
func registerSiteProject(store *dao.Store, code string, raw []byte) error {
	var project struct {
		Root, Domain, Site, Principal, Node, Request string
		PublicPort                                   int
		Program, Visitor                             string
		Arguments                                    []string
	}
	valid := regexp.MustCompile(`^[0-9a-f]{32}$`)
	if json.Unmarshal(raw, &project) != nil || !saasruntime.ValidSiteProjectRoot(project.Root) || filepath.Base(project.Root) != code || !valid.MatchString(project.Site) || !valid.MatchString(project.Principal) || !valid.MatchString(project.Node) || !valid.MatchString(project.Request) || !regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)+$`).MatchString(project.Domain) {
		return errors.New("invalid project registration")
	}
	if project.Program == "" && project.Visitor == "" {
		project.Program, project.Visitor, project.Arguments = "cms-site", "site.sock", []string{"serve"}
	}
	component := regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,47}$`)
	if !component.MatchString(project.Program) || !component.MatchString(project.Visitor) {
		return errors.New("invalid project application")
	}
	arguments, _ := json.Marshal(project.Arguments)
	executable := project.Root + "/site-state/bin/current/" + project.Program
	socket := project.Root + "/site-state/socket/" + project.Visitor
	instance, err := projectNginxID(store)
	if err != nil {
		return err
	}
	resources, err := store.Resources("site")
	if err != nil {
		return err
	}
	for _, r := range resources {
		if r.Config.String("saasProjectRoot") == project.Root && r.Config.String("saasReplica") == project.Site && r.Name == project.Domain {
			changed := false
			for key, value := range map[string]string{"instanceId": instance, "projectOwner": project.Principal, "projectRequest": project.Request, "projectNode": project.Node} {
				if current := r.Config.String(key); current != "" && current != value {
					return errors.New("project registration conflict")
				} else if current == "" {
					r.Config[key] = value
					changed = true
				}
			}
			for key, value := range map[string]string{"executable": executable, "socketPath": socket, "arguments": string(arguments)} {
				if r.Config.String(key) != value {
					r.Config[key] = value
					changed = true
				}
			}
			if project.PublicPort > 0 && project.PublicPort <= 65535 && r.Config.Int("publicHTTPSPort") != project.PublicPort {
				r.Config["publicHTTPSPort"] = project.PublicPort
				changed = true
			}
			if !changed {
				return nil
			}
			return store.Update(&r)
		}
		if r.Config.String("saasProjectRoot") == project.Root || r.Name == project.Domain || r.Config.String("saasReplica") == project.Site {
			return fmt.Errorf("conflicting managed project %s", code)
		}
	}
	return store.Create(&model.Resource{Kind: "site", Name: project.Domain, Status: "ready", Config: model.Config{
		"instanceId": instance, "type": "proxy", "saasProjectRoot": project.Root, "saasReplica": project.Site, "projectOwner": project.Principal, "projectNode": project.Node, "projectRequest": project.Request, "domains": project.Domain, "runtimeStatus": "ready", "tls": true, "publicHTTPSPort": project.PublicPort,
		"executable": executable, "socketPath": socket, "arguments": string(arguments),
	}})
}

// Older panel rows only carry a site ID and root. Only adopt the immutable
// owner returned by the authenticated executor for that exact registration.
func reconcileProjectOwners(app *logic.App) {
	sites, err := app.Store.Resources("site")
	if err != nil {
		log.Print(err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, site := range sites {
		root := site.Config.String("saasProjectRoot")
		if !saasruntime.ValidSiteProjectRoot(root) || site.Config.String("saasReplica") == "" {
			continue
		}
		response, err := app.Executor.Execute(ctx, model.Operation{Name: "site.project-registration", Resource: site}, func(string) {})
		if err == nil {
			err = registerSiteProject(app.Store, filepath.Base(root), []byte(response.String("registration")))
		}
		if err != nil {
			log.Printf("project registration %s: %v", site.ID, err)
			continue
		}
		app.Store.Audit("project.owner.import", site.ID, "local")
	}
}
