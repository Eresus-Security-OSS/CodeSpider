package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/audit"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/config"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/events"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/memory"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/metrics"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/orggraph"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/store"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/worker"
)

func TestMemoryRequestBodyLimits(t *testing.T) {
	const (
		memoryLimit   = 256 * 1024
		simulateLimit = 512 * 1024
	)
	store, err := memory.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		limit   int
		handler func(http.ResponseWriter, *http.Request)
		valid   []byte
	}{
		{
			name:  "memory",
			limit: memoryLimit,
			handler: func(w http.ResponseWriter, r *http.Request) {
				handleMemoryAPI(w, r, store)
			},
			valid: []byte(`{"kind":"rule","rule":{"id":"limit-rule","instruction":"x"}}`),
		},
		{
			name:    "simulate",
			limit:   simulateLimit,
			handler: handleMemorySimulate,
			valid:   []byte(`{"rule":{"pattern":"x"}}`),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			oversized := append(bytes.Repeat([]byte(" "), tt.limit), tt.valid...)
			req := httptest.NewRequest(http.MethodPost, "/api/memory", bytes.NewReader(oversized))
			rec := httptest.NewRecorder()
			tt.handler(rec, req)
			if rec.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("oversized body status = %d, want %d", rec.Code, http.StatusRequestEntityTooLarge)
			}

			withinLimit := append(bytes.Repeat([]byte(" "), tt.limit-len(tt.valid)), tt.valid...)
			req = httptest.NewRequest(http.MethodPost, "/api/memory", bytes.NewReader(withinLimit))
			rec = httptest.NewRecorder()
			tt.handler(rec, req)
			want := http.StatusOK
			if tt.name == "memory" {
				want = http.StatusCreated
			}
			if rec.Code != want {
				t.Fatalf("within-limit body status = %d, want %d (%s)", rec.Code, want, rec.Body.String())
			}
		})
	}
}

func TestHTTPEndpoints(t *testing.T) {
	cfg := config.Default()
	cfg.LLMModel = "gpt-5"
	cfg.Workers = 2

	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mem, err := memory.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mc := metrics.NewCollector()
	broker := events.NewBroker(10)
	broker.Publish(events.Event{Type: "run_started", PRKey: "acme/api#1", Message: "boot"})

	pool := worker.NewPool(worker.Config{Workers: 1, QueueSize: 31, Store: st, Metrics: mc, Events: broker, Memory: mem})
	auditLog := audit.NewLogger(t.TempDir())
	og, _ := orggraph.Open("")
	lifecycle := &daemonLifecycle{}
	lifecycle.setReady(true)
	handler := buildHTTPHandler(cfg, pool, st, mc, broker, mem, auditLog, og, nil, nil, lifecycle, nil)

	// /healthz
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
		t.Fatalf("unexpected /healthz: %d %q", rec.Code, rec.Body.String())
	}

	// /status
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected /status code: %d", rec.Code)
	}
	var statusPayload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &statusPayload); err != nil {
		t.Fatalf("invalid /status JSON: %v", err)
	}
	if statusPayload["model"] != "gpt-5" {
		t.Fatalf("unexpected model in /status: %v", statusPayload["model"])
	}
	if statusPayload["queue_capacity"] != float64(31) {
		t.Fatalf("unexpected queue capacity in /status: %v", statusPayload["queue_capacity"])
	}

	// /metrics
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "codespider_active_jobs") ||
		!strings.Contains(rec.Body.String(), "codespider_queue_capacity 31\n") {
		t.Fatalf("unexpected /metrics response: %d %s", rec.Code, rec.Body.String())
	}

	// /events?once=1 replays buffered SSE events
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/events?once=1", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "data: ") || !strings.Contains(rec.Body.String(), "acme/api#1") {
		t.Fatalf("unexpected /events response: %d %s", rec.Code, rec.Body.String())
	}

	// /webhook fails closed when RequireSecret=true and secret is empty
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader([]byte(`{}`))))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected fail-closed 401 on /webhook without secret, got %d", rec.Code)
	}

	// Unknown path returns 404
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/does-not-exist", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown path, got %d", rec.Code)
	}
}

func TestBuildHTTPHandlerRoutesGitHubWebhook(t *testing.T) {
	cfg := config.Default()
	cfg.ForgeProvider = "github"
	cfg.GitHubWebhookSecret = "hook-secret"
	cfg.GitHubBotUsername = "codespider[bot]"
	cfg.DataDir = t.TempDir()
	st, err := store.Open(cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	mem, err := memory.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mc := metrics.NewCollector()
	forge, _, err := newForgeProvider(cfg)
	if err != nil {
		t.Fatal(err)
	}
	poolCfg := worker.Config{Workers: 1, QueueSize: 1, Store: st, Metrics: mc, Memory: mem, Forge: forge}
	pool := worker.NewPool(poolCfg)
	if n, err := pool.RestoreReviewQueue(cfg.DataDir, forgeAPIURL(cfg)); n != 0 || err != nil {
		t.Fatalf("restore of empty queue: count=%d err=%v", n, err)
	}
	lifecycle := &daemonLifecycle{}
	lifecycle.setReady(true)
	handler := buildHTTPHandler(cfg, pool, st, mc, events.NewBroker(10), mem, audit.NewLogger(t.TempDir()), nil, nil, nil, lifecycle, nil)
	payload := []byte(`{"action":"opened","number":4,"repository":{"id":1,"full_name":"acme/api","clone_url":"https://github.com/acme/api.git"},"sender":{"login":"alice","type":"User"},"pull_request":{"number":4,"title":"Change","user":{"login":"alice","type":"User"},"base":{"ref":"main","repo":{"id":1,"full_name":"acme/api","clone_url":"https://github.com/acme/api.git"}},"head":{"ref":"topic","sha":"deadbeef","repo":{"id":1,"full_name":"acme/api","clone_url":"https://github.com/acme/api.git"}}}}`)
	mac := hmac.New(sha256.New, []byte(cfg.GitHubWebhookSecret))
	deliver := func(body []byte) *httptest.ResponseRecorder {
		mac.Reset()
		_, _ = mac.Write(body)
		req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(body))
		req.Header.Set("X-GitHub-Event", "pull_request")
		req.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	queueDir := filepath.Join(cfg.DataDir, "review-queue")
	if err := os.Rename(queueDir, queueDir+"-unavailable"); err != nil {
		t.Fatal(err)
	}
	rec := deliver(payload)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "30" ||
		pool.QueueDepth() != 0 || !strings.Contains(rec.Body.String(), "review queue storage unavailable") {
		t.Fatalf("webhook acknowledged an unsaved review: status=%d depth=%d body=%s", rec.Code, pool.QueueDepth(), rec.Body.String())
	}
	if err := os.Rename(queueDir+"-unavailable", queueDir); err != nil {
		t.Fatal(err)
	}
	for _, delivery := range []string{"first", "repeat"} {
		rec := deliver(payload)
		if rec.Code != http.StatusAccepted || rec.Header().Get("Retry-After") != "" || pool.QueueDepth() != 1 {
			t.Fatalf("%s delivery: status=%d depth=%d body=%s", delivery, rec.Code, pool.QueueDepth(), rec.Body.String())
		}
	}
	newHead := bytes.Replace(payload, []byte("deadbeef"), []byte("feedface"), 1)
	rec = deliver(newHead)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "30" ||
		pool.QueueDepth() != 1 || !strings.Contains(rec.Body.String(), "worker queue is full") {
		t.Fatalf("expected overload response: status=%d depth=%d body=%s", rec.Code, pool.QueueDepth(), rec.Body.String())
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rec.Body.String(), "codespider_queue_disk_errors_total 1\n") ||
		!strings.Contains(rec.Body.String(), "codespider_queue_oldest_age_seconds ") ||
		!strings.Contains(rec.Body.String(), `codespider_webhooks_total{event="pull_request",outcome="queue_full"} 1`) ||
		!strings.Contains(rec.Body.String(), `codespider_webhooks_total{event="pull_request",outcome="queue_storage_error"} 1`) {
		t.Fatalf("missing queue telemetry: %s", rec.Body.String())
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status", nil))
	var status struct {
		QueueOldestAge float64         `json:"queue_oldest_age_seconds"`
		QueueDisk      uint64          `json:"queue_disk_errors"`
		Metrics        metrics.Summary `json:"metrics"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil || rec.Code != http.StatusOK ||
		status.QueueOldestAge <= 0 || status.QueueDisk != 1 || status.Metrics.WebhooksDeferred != 2 {
		t.Fatalf("unexpected status telemetry: status=%d body=%s (err: %v)", rec.Code, rec.Body.String(), err)
	}
	restarted := worker.NewPool(poolCfg)
	if n, err := restarted.RestoreReviewQueue(cfg.DataDir, forgeAPIURL(cfg)); n != 1 || err != nil {
		t.Fatalf("accepted webhook should restore one review: count=%d err=%v", n, err)
	}

	draft := []byte(`{"action":"opened","number":5,"repository":{"full_name":"acme/api"},"pull_request":{"number":5,"draft":true,"head":{"sha":"feedface"}}}`)
	mac.Reset()
	_, _ = mac.Write(draft)
	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(draft))
	req.Header.Set("X-GitHub-Event", "pull_request")
	req.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || pool.QueueDepth() != 1 {
		t.Fatalf("draft should be recorded without queueing: status=%d depth=%d", rec.Code, pool.QueueDepth())
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/reviews?repo=acme/api&status=skipped", nil))
	var history struct {
		Items []store.RunRecord `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &history); err != nil || len(history.Items) != 1 ||
		history.Items[0].HeadSHA != "feedface" || history.Items[0].Stage != "webhook" || history.Items[0].Reason == "" {
		t.Fatalf("draft reason missing from review history: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestSessionLoginBodyLimit(t *testing.T) {
	const adminToken = "top-admin-secret"
	const maxBody = 4096

	makeBody := func(size int) string {
		body := `{"token":"top-admin-secret"}`
		return body + strings.Repeat(" ", size-len(body))
	}

	for _, tt := range []struct {
		name       string
		size       int
		wantStatus int
	}{
		{name: "exact limit", size: maxBody, wantStatus: http.StatusOK},
		{name: "over limit", size: maxBody + 1, wantStatus: http.StatusRequestEntityTooLarge},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/session", strings.NewReader(makeBody(tt.size)))
			rec := httptest.NewRecorder()
			handleSessionLogin(rec, req, adminToken)
			if rec.Code != tt.wantStatus {
				t.Fatalf("login status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if tt.wantStatus == http.StatusOK && len(rec.Result().Cookies()) == 0 {
				t.Fatal("expected successful login to set a session cookie")
			}
		})
	}
}

func TestSessionCookieAdminAuthAndMemoryAPI(t *testing.T) {
	cfg := config.Default()
	cfg.AdminToken = "top-admin-secret"
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mem, err := memory.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mc := metrics.NewCollector()
	pool := worker.NewPool(worker.Config{Workers: 1, Store: st, Metrics: mc, Memory: mem})
	lifecycle := &daemonLifecycle{}
	lifecycle.setReady(true)
	handler := buildHTTPHandler(cfg, pool, st, mc, events.NewBroker(10), mem, audit.NewLogger(t.TempDir()), nil, nil, nil, lifecycle, nil)

	// /status requires admin token (query string ?token= must NOT work)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status?token=top-admin-secret", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected query-string token to be rejected, got %d", rec.Code)
	}

	// Login via POST /api/session sets HttpOnly cookie and returns CSRF token
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, httptest.NewRequest(http.MethodPost, "/api/session", strings.NewReader(`{"token":"top-admin-secret"}`)))
	if loginRec.Code != http.StatusOK || len(loginRec.Result().Cookies()) == 0 {
		t.Fatalf("expected session cookie on login, code=%d", loginRec.Code)
	}
	var sessionResp struct {
		Authenticated bool   `json:"authenticated"`
		CSRFToken     string `json:"csrf_token"`
	}
	if err := json.Unmarshal(loginRec.Body.Bytes(), &sessionResp); err != nil || !sessionResp.Authenticated || sessionResp.CSRFToken == "" {
		t.Fatalf("expected csrf_token in session response, got %s (err=%v)", loginRec.Body.String(), err)
	}
	cookie := loginRec.Result().Cookies()[0]

	// /status succeeds with session cookie
	req := httptest.NewRequest(http.MethodGet, "/status", nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with session cookie, got %d", rec.Code)
	}

	// Cookie-authenticated POST without X-CSRF-Token must fail with 403
	csrfFailReq := httptest.NewRequest(http.MethodPost, "/api/memory", strings.NewReader(`{"kind":"rule","rule":{"id":"r1","instruction":"x"}}`))
	csrfFailReq.AddCookie(cookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, csrfFailReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when CSRF token missing on cookie POST, got %d", rec.Code)
	}

	// Cookie-authenticated POST with malformed Origin must fail closed with 403
	badOriginReq := httptest.NewRequest(http.MethodPost, "/api/memory", strings.NewReader(`{"kind":"rule","rule":{"id":"r2","instruction":"y"}}`))
	badOriginReq.AddCookie(cookie)
	badOriginReq.Header.Set("X-CSRF-Token", sessionResp.CSRFToken)
	badOriginReq.Header.Set("Origin", "://malformed-origin")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, badOriginReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when Origin header is malformed, got %d", rec.Code)
	}

	// Cookie-authenticated POST with valid X-CSRF-Token succeeds
	csrfOKReq := httptest.NewRequest(http.MethodPost, "/api/memory", strings.NewReader(`{"kind":"rule","rule":{"id":"r1","instruction":"x"}}`))
	csrfOKReq.AddCookie(cookie)
	csrfOKReq.Header.Set("X-CSRF-Token", sessionResp.CSRFToken)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, csrfOKReq)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 with valid CSRF token, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Operations APIs (/api/languages, /api/reviews, /api/audit) require auth and return JSON
	for _, ep := range []string{"/api/languages", "/api/reviews", "/api/audit"} {
		unauthRec := httptest.NewRecorder()
		handler.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, ep, nil))
		if unauthRec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 on %s without auth, got %d", ep, unauthRec.Code)
		}
		authReq := httptest.NewRequest(http.MethodGet, ep, nil)
		authReq.AddCookie(cookie)
		authRec := httptest.NewRecorder()
		handler.ServeHTTP(authRec, authReq)
		if authRec.Code != http.StatusOK {
			t.Fatalf("expected 200 on %s with cookie, got %d", ep, authRec.Code)
		}
	}

	o, r, pr, err := parseReviewTarget("", 0, []string{"acme/api#42"})
	if err != nil || o != "acme" || r != "api" || pr != 42 {
		t.Fatalf("unexpected parseReviewTarget: %s/%s#%d err=%v", o, r, pr, err)
	}
}
