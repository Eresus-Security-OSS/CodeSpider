package worker

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestUpdateOpsAlertCooldownAndRecovery(t *testing.T) {
	var messages []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]string
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode webhook payload: %v", err)
			return
		}
		messages = append(messages, payload["text"])
	}))
	defer server.Close()

	p := &Pool{}
	states := map[string]opsAlertState{}
	p.updateOpsAlert(context.Background(), server.URL, states, "queue_age", true)
	p.updateOpsAlert(context.Background(), server.URL, states, "queue_age", true)
	p.updateOpsAlert(context.Background(), server.URL, states, "queue_age", false)
	if len(messages) != 2 || !strings.HasSuffix(messages[0], "queue_age active") || !strings.HasSuffix(messages[1], "queue_age recovered") {
		t.Fatalf("unexpected transition messages: %#v", messages)
	}
}

func TestUpdateOpsAlertCooldownResendsActiveSignal(t *testing.T) {
	var messages []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]string
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode webhook payload: %v", err)
			return
		}
		messages = append(messages, payload["text"])
	}))
	defer server.Close()

	p := &Pool{}
	states := map[string]opsAlertState{"upstream_failure": {active: true, lastSent: time.Now().Add(-opsAlertCooldown)}}
	p.updateOpsAlert(context.Background(), server.URL, states, "upstream_failure", true)
	if len(messages) != 1 {
		t.Fatalf("expected one cooldown reminder, got %d", len(messages))
	}
}

func TestUpdateOpsAlertRetriesFailedActivationAndRecovery(t *testing.T) {
	p := &Pool{logger: slog.Default()}
	states := map[string]opsAlertState{}
	now := time.Date(2026, time.December, 24, 12, 0, 0, 0, time.UTC)
	var statuses []string
	fail := true
	send := func(status string) error {
		statuses = append(statuses, status)
		if fail {
			return errOpsAlertStatus
		}
		return nil
	}

	p.updateOpsAlertAt(states, "queue_age", true, now, send)
	if states["queue_age"].active || states["queue_age"].lastSent != (time.Time{}) {
		t.Fatalf("failed activation changed delivered state: %#v", states["queue_age"])
	}
	p.updateOpsAlertAt(states, "queue_age", true, now.Add(opsAlertRetryDelay-time.Nanosecond), send)
	if len(statuses) != 1 {
		t.Fatalf("activation retried before delay: %#v", statuses)
	}
	fail = false
	p.updateOpsAlertAt(states, "queue_age", true, now.Add(opsAlertRetryDelay), send)
	if !states["queue_age"].active || states["queue_age"].lastSent != now.Add(opsAlertRetryDelay) {
		t.Fatalf("successful activation did not update delivered state: %#v", states["queue_age"])
	}

	fail = true
	recoveryAt := now.Add(opsAlertRetryDelay + time.Second)
	p.updateOpsAlertAt(states, "queue_age", false, recoveryAt, send)
	if !states["queue_age"].active {
		t.Fatalf("failed recovery cleared delivered active state: %#v", states["queue_age"])
	}
	p.updateOpsAlertAt(states, "queue_age", false, recoveryAt.Add(opsAlertRetryDelay-time.Nanosecond), send)
	if len(statuses) != 3 {
		t.Fatalf("recovery retried before delay: %#v", statuses)
	}
	fail = false
	p.updateOpsAlertAt(states, "queue_age", false, recoveryAt.Add(opsAlertRetryDelay), send)
	if states["queue_age"].active || !states["queue_age"].lastSent.IsZero() {
		t.Fatalf("successful recovery did not clear delivered state: %#v", states["queue_age"])
	}
	if want := []string{"active", "active", "recovered", "recovered"}; !reflect.DeepEqual(statuses, want) {
		t.Fatalf("unexpected send attempts: got %#v, want %#v", statuses, want)
	}
}

func TestSendOpsAlertDoesNotExposeWebhookResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "private repo https://example.test/acme/api secret", http.StatusInternalServerError)
	}))
	defer server.Close()

	err := sendOpsAlert(context.Background(), server.URL, "queue_age", "active")
	if err == nil || strings.Contains(err.Error(), "private repo") || strings.Contains(err.Error(), "acme/api") {
		t.Fatalf("unsafe or missing webhook error: %v", err)
	}
}
