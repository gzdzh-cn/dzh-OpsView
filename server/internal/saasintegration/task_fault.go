package saasintegration

import (
	"strings"
	"time"
)

// TaskFault is the machine-safe projection of a persisted task failure.
type TaskFault struct {
	ID       string    `json:"id"`
	Stage    string    `json:"stage"`
	Code     string    `json:"code"`
	Occurred time.Time `json:"occurred_at"`
}

func NewTaskFault(task, state, stage, fallback, blocker, updated string) *TaskFault {
	if state != "failed" && state != "interrupted" && state != "reconcile" {
		return nil
	}
	at, err := time.Parse(time.RFC3339Nano, updated)
	if err != nil || !idPattern.MatchString(task) {
		return nil
	}
	code := fallback
	switch {
	case blocker != "" && ValidCertificateBlocker(blocker),
		blocker == "DOMAIN_CONFLICT", blocker == "ACME_EMAIL_REQUIRED", blocker == "ACME_TERMS_REQUIRED":
		code = blocker
	case state == "interrupted":
		code = "TASK_INTERRUPTED"
	case state == "reconcile":
		code = "TASK_RECONCILIATION_REQUIRED"
	}
	at = at.UTC()
	id := hashBytes([]byte(strings.Join([]string{task, stage, code, at.Format(time.RFC3339Nano)}, ":")))
	return &TaskFault{ID: id, Stage: stage, Code: code, Occurred: at}
}
