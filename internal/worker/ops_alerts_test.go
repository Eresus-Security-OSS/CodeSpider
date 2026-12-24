package worker

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
