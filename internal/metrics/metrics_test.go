package metrics

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestCollectorSnapshotAndPrometheus(t *testing.T) {
	c := NewCollector()
	c.RecordWebhook("pull_request", "accepted")
	c.RecordWebhook("issue_comment", "ignored")
	c.RecordWebhook("pull_request", "queue_full")
	c.RecordWebhook("pull_request", "queue_storage_error")
	c.RecordRun("pr_review", "success", 4, 1200, 3, 250*time.Millisecond)
	c.RecordReconcile(true)

	snap := c.Snapshot(1, 2, 8, 5)
	if snap.ActiveJobs != 1 || snap.QueueDepth != 2 || snap.QueueCapacity != 8 || snap.ReviewedPRs != 5 {
		t.Fatalf("unexpected gauges: %+v", snap)
	}
	if snap.RunsSuccess != 1 || snap.TotalSteps != 4 || snap.TotalTokens != 1200 || snap.TotalInlineComments != 3 ||
		snap.WebhooksAccepted != 1 || snap.WebhooksDeferred != 2 || snap.WebhooksRejected != 0 || snap.ReconcileRuns != 1 {
		t.Fatalf("unexpected counters: %+v", snap)
	}

	var buf bytes.Buffer
	c.WritePrometheus(&buf, 1, 2, 8, 5)
	text := buf.String()
	for _, want := range []string{
		"codespider_active_jobs 1",
		"codespider_queue_capacity 8\n",
		"codespider_agent_tokens_total 1200",
		`codespider_webhooks_total{event="pull_request",outcome="accepted"} 1`,
		`codespider_webhooks_total{event="pull_request",outcome="queue_full"} 1`,
		`codespider_webhooks_total{event="pull_request",outcome="queue_storage_error"} 1`,
		`codespider_runs_total{kind="pr_review",status="success"} 1`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("prometheus output missing %q:\n%s", want, text)
		}
	}
}

func TestRecordWebhookBoundsUnknownEventCardinality(t *testing.T) {
	c := NewCollector()
	for i := 0; i < 50; i++ {
		c.RecordWebhook("untrusted-event-"+strings.Repeat("x", i+1), "rejected")
	}
	c.RecordWebhook("", "rejected")

	if len(c.webhookByLabel) != 2 {
		t.Fatalf("expected 2 bounded label keys (other, unknown), got %d: %+v", len(c.webhookByLabel), c.webhookByLabel)
	}
	var buf bytes.Buffer
	c.WritePrometheus(&buf, 0, 0, 1, 0)
	text := buf.String()
	if !strings.Contains(text, `codespider_webhooks_total{event="other",outcome="rejected"} 50`) {
		t.Fatalf("expected unrecognized events to collapse into other:\n%s", text)
	}
	if !strings.Contains(text, `codespider_webhooks_total{event="unknown",outcome="rejected"} 1`) {
		t.Fatalf("expected empty event to map to unknown:\n%s", text)
	}
}
