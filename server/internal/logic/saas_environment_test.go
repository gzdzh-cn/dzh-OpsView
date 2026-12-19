package logic

import (
	"errors"
	"opsview/internal/catalog"
	"opsview/internal/dao"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
	"testing"
	"time"
)

func TestSaaSEnvironmentQueueCheckpointAndAuthorization(t *testing.T) {
	store, err := dao.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.DB.Close()
	app := &App{Store: store, Executor: &testExecutor{}}
	env := &SaaSEnvironment{App: app}
	id := saasintegration.EnvironmentIdentity{Binding: "binding", Principal: "principal", Fingerprint: "fingerprint"}
	job := environmentJob{Identity: id, EnvironmentReceipt: saasintegration.EnvironmentReceipt{Request: "request", State: "running", Phase: "web"}}
	if err := store.SaveSaaSEnvironmentJob(job.key(), job, job.latest(), job.key(), "saas.environment.queue", id.Binding); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveSaaSEnvironmentJob(job.key()+"-other", job, job.latest(), job.key()+"-other", "saas.environment.queue", id.Binding); !errors.Is(err, saasintegration.ErrEnvironmentConflict) {
		t.Fatalf("second request acquired the active slot: %v", err)
	}
	first := model.Resource{Kind: "instance", Name: "nginx", Config: model.Config{"software": "nginx", "version": "1.28.0", "mode": "native", "port": 80}}
	task, err := store.QueueSaaSEnvironmentInstall(&first, "", 0, job.key(), func(t model.Task) any {
		job.Child = t.ID
		return job
	})
	if err != nil {
		t.Fatal(err)
	}
	var checkpoint environmentJob
	if err := store.Setting(job.key(), &checkpoint); err != nil || checkpoint.Child != task.ID {
		t.Fatalf("task checkpoint mismatch: %+v %v", checkpoint, err)
	}
	second := model.Resource{Kind: "instance", Name: "caddy", Config: model.Config{"software": "caddy", "version": "2.11.9", "mode": "native", "port": 80}}
	if _, err := store.QueueSaaSEnvironmentInstall(&second, "", 0, job.key(), func(model.Task) any { return nil }); err == nil {
		t.Fatal("expected web engine exclusion")
	}
	if err := store.Setting(job.key(), &checkpoint); err != nil || checkpoint.Child != task.ID {
		t.Fatalf("failed queue changed original checkpoint: %+v %v", checkpoint, err)
	}
	if _, err := store.Enqueue(model.Operation{Name: "instance.start", Resource: first, Params: model.Config{"saasEnvironmentJob": job.key()}}); err == nil {
		t.Fatal("public enqueue accepted reserved marker")
	}
	app.runNext(t.Context())
	task, err = store.Task(task.ID)
	if err != nil || task.State != "cancelled" || app.Executor.(*testExecutor).calls != 0 {
		t.Fatalf("unauthorized child task was not fenced: %+v %v", task, err)
	}
	if err := env.advance(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := store.Setting(job.key(), &checkpoint); err != nil || checkpoint.State != "failed" || checkpoint.Code != "ENVIRONMENT_TASK_CANCELLED" {
		t.Fatalf("failure receipt missing: %+v %v", checkpoint, err)
	}
	if _, err := store.Resource(first.ID); err != nil {
		t.Fatalf("resource must remain available for retry: %v", err)
	}
	var active string
	if err := store.Setting(dao.SaaSEnvironmentActive, &active); err != nil || active != "" {
		t.Fatalf("active slot was not released: %q %v", active, err)
	}
}

func TestSaaSEnvironmentCertificateRejectsConcurrentReplacement(t *testing.T) {
	store, err := dao.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.DB.Close()
	if err := store.Set("panel", model.Config{"certificateEmail": "legacy-invalid", "refreshSeconds": 20}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveSaaSEnvironmentCertificate("fixture@example.com", SaaSACMETermsSetting, true, "binding"); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveSaaSEnvironmentCertificate("other@example.com", SaaSACMETermsSetting, true, "binding"); !errors.Is(err, dao.ErrRevision) {
		t.Fatalf("concurrent email change was accepted: %v", err)
	}
	var panel model.Config
	var accepted bool
	if err := store.Setting("panel", &panel); err != nil || panel.String("certificateEmail") != "fixture@example.com" || panel.Int("refreshSeconds") != 20 {
		t.Fatalf("incorrect preferences after configuration: %v, %v", panel, err)
	}
	if err := store.Setting(SaaSACMETermsSetting, &accepted); err != nil || !accepted {
		t.Fatalf("missing explicit certificate authorization: %v", err)
	}
}

func TestSaaSEnvironmentWebInstallMethods(t *testing.T) {
	for _, system := range []string{"debian:12", "debian:13", "ubuntu:22.04", "ubuntu:24.04"} {
		t.Run(system, func(t *testing.T) {
			for _, tc := range []struct{ id, method string }{
				{"nginx-1.30.6", "source"},
				{"caddy-2.11.9", "binary"},
			} {
				entry, ok := catalog.Find(tc.id)
				if !ok {
					t.Fatalf("missing catalog entry %s", tc.id)
				}
				if got := environmentMethodForSystem(entry, system); got != tc.method {
					t.Errorf("%s: got %q, want %q", tc.id, got, tc.method)
				}
			}
		})
	}
}

func TestSaaSEnvironmentRetryVerificationAfterRecovery(t *testing.T) {
	status := saasintegration.EnvironmentStatus{
		Allowed: true, Ready: true, WebServer: "nginx",
		HasEmail: true, TermsAccepted: true,
		Receipt: &saasintegration.EnvironmentReceipt{State: "failed"},
	}
	if !validEnvironmentInput(status, saasintegration.EnvironmentInput{}) {
		t.Fatal("ready environment could not retry a failed verification")
	}
	for _, in := range []saasintegration.EnvironmentInput{
		{WebServer: "caddy"},
		{Email: "other@example.com"},
		{AcceptTerms: true},
	} {
		if validEnvironmentInput(status, in) {
			t.Fatalf("verification accepted a settings change: %+v", in)
		}
	}
	status.Receipt.State = "succeeded"
	if validEnvironmentInput(status, saasintegration.EnvironmentInput{}) {
		t.Fatal("already verified environment accepted another request")
	}
	status.Receipt.State, status.Allowed = "failed", false
	if validEnvironmentInput(status, saasintegration.EnvironmentInput{}) {
		t.Fatal("verification accepted a revoked configuration grant")
	}
}

func TestSaaSEnvironmentDefersVerificationWhileExecutorBusy(t *testing.T) {
	job := environmentJob{EnvironmentReceipt: saasintegration.EnvironmentReceipt{State: "running", Phase: "verify"}}
	now := time.Now()
	status := saasintegration.EnvironmentStatus{
		Allowed: true, WebServer: "nginx", HasEmail: true, TermsAccepted: true,
		Checks: []saasintegration.EnvironmentCheck{{Item: "web", State: "pending", Code: environmentProbeBusy}},
	}
	if validEnvironmentInput(status, saasintegration.EnvironmentInput{}) {
		t.Fatal("busy node accepted a new configuration request")
	}
	for _, elapsed := range []time.Duration{0, 4 * time.Second, 89 * time.Second} {
		if waiting, failure := job.waitForIdleProbes(status, now.Add(elapsed)); !waiting || failure != "" {
			t.Fatalf("after %s: waiting=%v, failure=%q", elapsed, waiting, failure)
		}
	}
	if waiting, failure := job.waitForIdleProbes(status, now.Add(90*time.Second)); !waiting || failure != "ENVIRONMENT_PROBE_BUSY_TIMEOUT" {
		t.Fatalf("contention deadline: waiting=%v, failure=%q", waiting, failure)
	}
	status.Checks[0] = saasintegration.EnvironmentCheck{Item: "web", State: "ready"}
	if waiting, failure := job.waitForIdleProbes(status, now.Add(91*time.Second)); waiting || failure != "" || job.ProbeBusySince != nil || job.Phase != "verify" {
		t.Fatalf("recovered probe did not preserve the original phase: %+v", job)
	}
}
