package controller

import (
	"net/http/httptest"
	"opsview/internal/model"
	"reflect"
	"testing"
)

func TestProjectRuntimeForm(t *testing.T) {
	site := model.Resource{Kind: "site", Config: model.Config{"type": "managed", "saasProjectRoot": "/www/wwwroot/za5sbj/tsz6sp", "saasReplica": "spoofed", "projectOwner": "spoofed", "projectPID": 123, "argumentText": `serve "a b" ""`, "port": 3000, "socketPath": "/www/wwwroot/app/app.sock"}}
	c := &Controller{}
	if !c.prepareSiteRuntime(httptest.NewRecorder(), httptest.NewRequest("POST", "/", nil), &site, nil) {
		t.Fatal("valid project rejected")
	}
	if protectedProject(site) || site.Config.String("projectOwner") != "" || site.Config["projectPID"] != nil || site.Config["port"] != nil || site.Config.String("arguments") != `["serve","a b",""]` {
		t.Fatal(site.Config)
	}
	for _, bad := range []string{`"unfinished`, `"one"two`, `abc\\`} {
		if _, ok := projectArguments(bad); ok {
			t.Fatal(bad)
		}
	}
	args, ok := projectArguments(`"$PATH" "a\\b"`)
	if !ok || !reflect.DeepEqual(args, []string{"$PATH", `a\b`}) {
		t.Fatal(args)
	}
}
func TestProjectFileScope(t *testing.T) {
	root := "/www/wwwroot/za5sbj/tsz6sp"
	for path, want := range map[string]bool{root: true, root + "/public": true, root + "/../tsz6sp/template": true, "/www/wwwroot/za5sbj": true, root + "2": false, "/www/wwwroot/other": false} {
		if projectPathOverlap(path, root) != want {
			t.Fatal(path)
		}
	}
}
