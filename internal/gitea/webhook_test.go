package gitea

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func signPayload(secret string, payload []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}

func TestWebhookPullRequestTrigger(t *testing.T) {
	secret := "top-secret"
	payload := []byte(`{
		"action": "opened",
		"number": 42,
		"repository": {"full_name": "acme/api", "clone_url": "https://gitea.local/acme/api.git"},
		"pull_request": {
			"number": 42,
			"title": "Fix auth",
			"base": {"ref": "main"},
			"head": {"ref": "fix-auth", "sha": "deadbeef"}
		}
	}`)

	var got *ReviewTrigger
	h := &WebhookHandler{
		Secret:      secret,
		BotUsername: "codespider",
		OnTrigger: func(tr ReviewTrigger) error {
			got = &tr
			return nil
		},
	}

	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(payload))
	req.Header.Set("X-Gitea-Event", "pull_request")
	req.Header.Set("X-Gitea-Signature", signPayload(secret, payload))
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", rec.Code, rec.Body.String())
	}
	if got == nil || got.PRNumber != 42 || got.HeadSHA != "deadbeef" || got.Kind != "pr_review" {
		t.Fatalf("unexpected trigger: %+v", got)
	}
}

func TestWebhookReportsTemporaryAdmissionFailures(t *testing.T) {
	const secret = "signed-fixture"
	payload := []byte(`{"action":"opened","repository":{"full_name":"acme/api"},"pull_request":{"number":42,"title":"Update","head":{"sha":"deadbeef"}}}`)
	for _, tc := range []struct {
		name       string
		err        error
		status     int
		retryAfter string
	}{
		{"queue_full", ErrReviewQueueFull, http.StatusServiceUnavailable, "30"},
		{"queue_storage_error", ErrReviewQueueStorage, http.StatusServiceUnavailable, "30"},
		{"error", fmt.Errorf("unexpected"), http.StatusInternalServerError, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var event, outcome string
			h := &WebhookHandler{
				Secret: secret,
				OnTrigger: func(ReviewTrigger) error {
					return fmt.Errorf("internal detail: %w", tc.err)
				},
				OnEvent: func(e, o string) { event, outcome = e, o },
			}
			req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(payload))
			req.Header.Set("X-Gitea-Event", "pull_request")
			req.Header.Set("X-Gitea-Signature", signPayload(secret, payload))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.status || rec.Header().Get("Retry-After") != tc.retryAfter ||
				event != "pull_request" || outcome != tc.name || strings.Contains(rec.Body.String(), "internal detail") {
				t.Fatalf("status=%d retry=%q event=%q outcome=%q body=%q",
					rec.Code, rec.Header().Get("Retry-After"), event, outcome, rec.Body.String())
			}
		})
	}
}

func TestWebhookBodySizeLimit(t *testing.T) {
	const secret = "webhook-fixture"
	prefix := []byte(`{"action":"opened","repository":{"full_name":"acme/api"},"pull_request":{"number":42,"head":{"sha":"deadbeef"}},"padding":"`)
	suffix := []byte(`"}`)
	exact := append(append([]byte(nil), prefix...), bytes.Repeat([]byte("x"), maxWebhookBody-len(prefix)-len(suffix))...)
	exact = append(exact, suffix...)
	if len(exact) != maxWebhookBody {
		t.Fatalf("exact payload size = %d, want %d", len(exact), maxWebhookBody)
	}

	var events []string
	h := &WebhookHandler{
		Secret: secret,
		OnTrigger: func(ReviewTrigger) error { return nil },
		OnEvent: func(_, outcome string) { events = append(events, outcome) },
	}
	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(exact))
	req.Header.Set("X-Gitea-Event", "pull_request")
	req.Header.Set("X-Gitea-Signature", signPayload(secret, exact))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted || len(events) != 1 || events[0] != "accepted" {
		t.Fatalf("exact-limit status=%d events=%v body=%q", rec.Code, events, rec.Body.String())
	}

	oversized := append(append([]byte(nil), exact...), ' ')
	events = nil
	req = httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(oversized))
	req.Header.Set("X-Gitea-Event", "pull_request")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge || len(events) != 1 || events[0] != "rejected" {
		t.Fatalf("over-limit status=%d events=%v body=%q", rec.Code, events, rec.Body.String())
	}
}

func TestWebhookRejectsBadSignature(t *testing.T) {
	h := &WebhookHandler{Secret: "top-secret"}
	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader([]byte(`{}`)))
	req.Header.Set("X-Gitea-Event", "pull_request")
	req.Header.Set("X-Gitea-Signature", "0000")
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
}

func TestWebhookIgnoresBotSelfComment(t *testing.T) {
	payload := []byte(`{
		"action": "created",
		"is_pull": true,
		"repository": {"full_name": "acme/api"},
		"issue": {"number": 7, "title": "PR"},
		"comment": {"id": 99, "body": "@codespider hello", "user": {"username": "codespider"}},
		"sender": {"username": "codespider"}
	}`)

	triggered := false
	h := &WebhookHandler{
		BotUsername: "codespider",
		OnTrigger: func(tr ReviewTrigger) error {
			triggered = true
			return nil
		},
	}

	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(payload))
	req.Header.Set("X-Gitea-Event", "issue_comment")
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 ignored, got %d", rec.Code)
	}
	if triggered {
		t.Fatal("expected bot self-comment to be ignored")
	}
}

func TestWebhookSkipsDraftAndBotPRs(t *testing.T) {
	cases := []struct {
		name    string
		payload string
	}{
		{
			name: "draft flag",
			payload: `{
				"action": "opened",
				"repository": {"full_name": "acme/api"},
				"pull_request": {"number": 10, "title": "Add feature", "draft": true, "head": {"sha": "abc"}}
			}`,
		},
		{
			name: "wip title",
			payload: `{
				"action": "opened",
				"repository": {"full_name": "acme/api"},
				"pull_request": {"number": 11, "title": "[WIP] Refactor", "head": {"sha": "abc"}}
			}`,
		},
		{
			name: "bot user type",
			payload: `{
				"action": "opened",
				"repository": {"full_name": "acme/api"},
				"pull_request": {"number": 12, "title": "Bump deps", "user": {"username": "renovate", "type": "Bot"}, "head": {"sha": "abc"}}
			}`,
		},
		{
			name: "bot suffix",
			payload: `{
				"action": "opened",
				"repository": {"full_name": "acme/api"},
				"pull_request": {"number": 13, "title": "Bump deps", "user": {"username": "dependabot[bot]"}, "head": {"sha": "abc"}}
			}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			triggered := false
			skipped := ""
			h := &WebhookHandler{
				Secret:      "webhook-fixture",
				BotUsername: "codespider",
				SkipDrafts:  true,
				IgnoreBots:  true,
				OnTrigger: func(tr ReviewTrigger) error {
					triggered = true
					return nil
				},
				OnSkipped: func(owner, repo string, number int64, sha, reason string) {
					if owner != "acme" || repo != "api" || number < 10 || sha != "abc" {
						t.Fatalf("unexpected skipped PR: %s/%s#%d %s", owner, repo, number, sha)
					}
					skipped = reason
				},
			}
			req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader([]byte(tc.payload)))
			req.Header.Set("X-Gitea-Event", "pull_request")
			req.Header.Set("X-Gitea-Signature", signPayload(h.Secret, []byte(tc.payload)))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200 ignored, got %d", rec.Code)
			}
			if triggered {
				t.Fatalf("expected %s PR to be skipped", tc.name)
			}
			expected := "draft"
			if strings.HasPrefix(tc.name, "bot") {
				expected = "bot"
			}
			if skipped != expected {
				t.Fatalf("skip reason = %q, want %q", skipped, expected)
			}
		})
	}
}

func TestWebhookBotCommandsAndReadyForReview(t *testing.T) {
	cases := []struct {
		name        string
		body        string
		wantKind    string
		wantCommand string
	}{
		{name: "force review", body: "@codespider /review", wantKind: "pr_review", wantCommand: "force_review"},
		{name: "summary", body: "@codespider /summary", wantKind: "comment_reply", wantCommand: "summary"},
		{name: "fix", body: "@codespider /fix nil check", wantKind: "comment_reply", wantCommand: "fix"},
		{name: "help", body: "@codespider /help", wantKind: "comment_reply", wantCommand: "help"},
		{name: "ask", body: "@codespider why is this safe?", wantKind: "comment_reply", wantCommand: "ask"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got *ReviewTrigger
			h := &WebhookHandler{
				BotUsername: "codespider",
				IgnoreBots:  true,
				OnTrigger: func(tr ReviewTrigger) error {
					got = &tr
					return nil
				},
			}
			payload := []byte(`{
				"action": "created",
				"is_pull": true,
				"repository": {"full_name": "acme/api"},
				"issue": {"number": 5, "title": "PR"},
				"comment": {"id": 10, "body": "` + tc.body + `", "user": {"username": "alice"}},
				"sender": {"username": "alice"}
			}`)
			req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(payload))
			req.Header.Set("X-Gitea-Event", "issue_comment")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusAccepted {
				t.Fatalf("expected 202, got %d", rec.Code)
			}
			if got == nil || got.Kind != tc.wantKind || got.Command != tc.wantCommand {
				t.Fatalf("got %+v, want kind=%q command=%q", got, tc.wantKind, tc.wantCommand)
			}
		})
	}

	// Verify ready_for_review triggers PR review
	var readyTrigger *ReviewTrigger
	h := &WebhookHandler{
		BotUsername: "codespider",
		OnTrigger: func(tr ReviewTrigger) error {
			readyTrigger = &tr
			return nil
		},
	}
	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader([]byte(`{
		"action": "ready_for_review",
		"repository": {"full_name": "acme/api"},
		"pull_request": {"number": 8, "title": "Ready", "head": {"sha": "cafebabe"}}
	}`)))
	req.Header.Set("X-Gitea-Event", "pull_request")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted || readyTrigger == nil || readyTrigger.PRNumber != 8 {
		t.Fatalf("expected ready_for_review to trigger, code=%d trigger=%+v", rec.Code, readyTrigger)
	}

	// Verify pull_request_review_comment captures file path, line, and /ci command
	var reviewCommentTrigger *ReviewTrigger
	h2 := &WebhookHandler{
		BotUsername: "codespider",
		OnTrigger: func(tr ReviewTrigger) error {
			reviewCommentTrigger = &tr
			return nil
		},
	}
	rcReq := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader([]byte(`{
		"action": "created",
		"repository": {"full_name": "acme/api"},
		"pull_request": {"number": 12, "title": "Fix bug", "head": {"sha": "abc1234"}},
		"comment": {"id": 44, "body": "@codespider /ci", "path": "pkg/auth.go", "new_position": 27, "diff_hunk": "@@ -25,3 +25,4 @@", "user": {"username": "alice"}},
		"sender": {"username": "alice"}
	}`)))
	rcReq.Header.Set("X-Gitea-Event", "pull_request_review_comment")
	rcRec := httptest.NewRecorder()
	h2.ServeHTTP(rcRec, rcReq)
	if rcRec.Code != http.StatusAccepted || reviewCommentTrigger == nil {
		t.Fatalf("expected pull_request_review_comment to trigger, code=%d", rcRec.Code)
	}
	if reviewCommentTrigger.Command != "ci" || reviewCommentTrigger.ReviewPath != "pkg/auth.go" || reviewCommentTrigger.ReviewLine != 27 {
		t.Fatalf("unexpected review comment trigger: %+v", reviewCommentTrigger)
	}
}
