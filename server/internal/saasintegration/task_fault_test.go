package saasintegration

import (
	"strings"
	"testing"
)

func TestTaskFaultOnlyReturnsSafePersistedDetails(t *testing.T) {
	task := strings.Repeat("a", 32)
	at := "2026-12-12T00:00:00Z"
	out := NewTaskFault(task, "failed", "certificate", "CERTIFICATE_FAILED", "DNS_NOT_READY", at)
	if out == nil || out.Code != "DNS_NOT_READY" || len(out.ID) != 64 {
		t.Fatalf("unexpected fault: %#v", out)
	}
	same := NewTaskFault(task, "failed", "certificate", "CERTIFICATE_FAILED", "DNS_NOT_READY", at)
	if same == nil || same.ID != out.ID {
		t.Fatal("polling changed the event ID")
	}
	private := NewTaskFault(task, "failed", "certificate", "CERTIFICATE_FAILED", "/root/private-file", at)
	if private == nil || private.Code != "CERTIFICATE_FAILED" {
		t.Fatalf("unexpected private fault: %#v", private)
	}
	for _, state := range []string{"queued", "running", "cancelled", "ready"} {
		if NewTaskFault(task, state, "certificate", "CERTIFICATE_FAILED", "", at) != nil {
			t.Fatalf("unexpected event for state %s", state)
		}
	}
}
