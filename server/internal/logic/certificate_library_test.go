package logic

import (
	"context"
	"errors"
	"slices"
	"testing"

	"opsview/internal/dao"
	"opsview/internal/model"
	"opsview/internal/security"
)

type certificateExecutor func(model.Operation) (model.Config, error)

func (f certificateExecutor) Execute(_ context.Context, op model.Operation, _ func(string)) (model.Config, error) {
	return f(op)
}

func TestCertificateEmailMigrationRequiresUniqueKnownContact(t *testing.T) {
	const email = "opsview@example.test"
	for _, tc := range []struct {
		name, panelEmail, want string
		known                  bool
	}{
		{name: "one verified contact", panelEmail: email, known: true, want: email},
		{name: "no historical panel contact", known: true, want: email},
		{name: "conflicting contacts", panelEmail: "another@example.test", known: true},
		{name: "unreadable panel contact"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, err := dao.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { store.DB.Close() })
			site := model.Resource{Kind: "site", Name: "legacy.example.test", Config: model.Config{"certificateProvider": "acme", "email": email}}
			if err := store.Create(&site); err != nil {
				t.Fatal(err)
			}
			app := &App{Store: store, PanelConfigPath: "configured", Executor: certificateExecutor(func(op model.Operation) (model.Config, error) {
				if op.Name != "ssl.scan" {
					t.Fatalf("unexpected operation %s", op.Name)
				}
				return model.Config{"panelCertificateEmail": tc.panelEmail, "panelCertificateEmailKnown": tc.known}, nil
			})}
			app.initializeCertificateLibrary(context.Background())
			panel := model.Config{}
			if _, err := store.SettingRevision("panel", &panel); err != nil || panel.String("certificateEmail") != tc.want {
				t.Fatalf("unexpected migrated contact %q: %v", panel.String("certificateEmail"), err)
			}
		})
	}
}

func TestLibraryRenewalKeepsFailedDeploymentAvailableForRetry(t *testing.T) {
	ctx := context.Background()
	store, err := dao.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.DB.Close()
	if err := store.Set("panel", model.Config{"certificateEmail": "opsview@example.test"}); err != nil {
		t.Fatal(err)
	}
	const previous, renewed = "previous-fingerprint", "renewed-fingerprint"
	certificateID := security.ID()
	entry := model.Resource{Kind: "instance", Name: "Nginx", Status: "ready", Config: model.Config{"software": "nginx"}}
	if err := store.Create(&entry); err != nil {
		t.Fatal(err)
	}
	var sites []model.Resource
	for _, name := range []string{"one.example.test", "two.example.test"} {
		site := model.Resource{Kind: "site", Name: name, Status: "ready", Config: model.Config{
			"domains": name, "instanceId": entry.ID, "tls": true, "certificateId": certificateID, "certificateFingerprint": previous,
		}}
		if err := store.Create(&site); err != nil {
			t.Fatal(err)
		}
		sites = append(sites, site)
	}
	var calls []string
	fail := true
	app := &App{Store: store, Executor: certificateExecutor(func(op model.Operation) (model.Config, error) {
		switch op.Name {
		case "ssl.renew":
			if op.Resource.ID != certificateID || op.Params.String("email") != "opsview@example.test" {
				t.Fatalf("unexpected renewal target or contact: %v", op)
			}
			return model.Config{"certificateId": certificateID}, nil
		case "site.certificate":
			calls = append(calls, op.Resource.ID)
			if op.Params.String("certificateId") != certificateID {
				t.Fatalf("unexpected deployment certificate: %v", op.Params)
			}
			if fail && op.Resource.ID == sites[1].ID {
				return nil, errors.New("HTTPS probe failed and the previous configuration was restored")
			}
			return model.Config{"certificateId": certificateID, "certificateFingerprint": renewed, "tls": true}, nil
		default:
			t.Fatalf("unexpected operation %s", op.Name)
			return nil, nil
		}
	})}
	task, err := app.QueueLibraryCertificate("ssl.renew", certificateID, model.Config{"acceptTerms": true})
	if err != nil {
		t.Fatal(err)
	}
	app.runNext(ctx)
	finished, err := store.Task(task.ID)
	if err != nil || finished.State != "succeeded" {
		t.Fatalf("renewal task did not succeed: %v %v", finished, err)
	}
	result, err := store.TaskResult(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	for field, id := range map[string]string{"deployments": sites[0].ID, "deploymentFailures": sites[1].ID} {
		rows, ok := result[field].([]any)
		if !ok || len(rows) != 1 {
			t.Fatalf("%s has unexpected targets: %v", field, result[field])
		}
		row, ok := rows[0].(map[string]any)
		if !ok || row["id"] != id {
			t.Fatalf("%s has unexpected targets: %v", field, result[field])
		}
	}
	for i, expected := range []string{renewed, previous} {
		site, err := store.Resource(sites[i].ID)
		if err != nil || site.Config.String("certificateFingerprint") != expected {
			t.Fatalf("site %d has unexpected fingerprint: %v %v", i, site.Config, err)
		}
		sites[i] = site
	}
	calls = nil
	fail = false
	retry, err := app.QueueLibraryDeployment(ctx, certificateID, sites[1].ID, sites[1].Revision)
	if err != nil {
		t.Fatal(err)
	}
	app.runNext(ctx)
	finished, err = store.Task(retry.ID)
	if err != nil || finished.State != "succeeded" || !slices.Equal(calls, []string{sites[1].ID}) {
		t.Fatalf("retry did not update only the failed site: %v %v %v", finished, calls, err)
	}
	site, err := store.Resource(sites[1].ID)
	if err != nil || site.Config.String("certificateFingerprint") != renewed {
		t.Fatalf("retry did not record the renewed leaf: %v %v", site.Config, err)
	}
}
