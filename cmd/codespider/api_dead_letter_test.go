package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/gitea"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/worker"
)

func TestDeadLetterOperatorAuthorization(t *testing.T) {
	pool := worker.NewPool(worker.Config{})
	for _, tc := range []struct {
		configured, auth, method, path string
		want                           int
	}{
		{"", "", http.MethodGet, "/api/dead-letters", http.StatusNotFound},
		{"test-token", "", http.MethodGet, "/api/dead-letters", http.StatusUnauthorized},
		{"test-token", "", http.MethodPost, "/api/dead-letters/requeue", http.StatusUnauthorized},
		{"test-token", "Bearer test-token", http.MethodGet, "/api/dead-letters", http.StatusOK},
	} {
		mux := http.NewServeMux()
		RegisterDeadLetterAPI(mux, tc.configured, pool)
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Header.Set("Authorization", tc.auth)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != tc.want || (tc.want == http.StatusOK && !strings.Contains(rec.Body.String(), `"items":[]`)) {
			t.Fatalf("%s %s: status=%d want=%d body=%q", tc.method, tc.path, rec.Code, tc.want, rec.Body.String())
		}
	}
}

func TestDeadLetterRequeueJSONBoundary(t *testing.T) {
	const forgeURL = "http://127.0.0.1:0"
	pool := worker.NewPool(worker.Config{Gitea: gitea.NewClient(forgeURL, "")})
	if _, err := pool.RestoreReviewQueue(t.TempDir(), forgeURL); err != nil {
		t.Fatal(err)
	}
	if err := pool.OpenReviewOperations(0, 0); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	RegisterDeadLetterAPI(mux, "test-token", pool)

	valid := `{"owner":"acme","repo":"api","pr_number":7,"head_sha":"deadbeef"}`
	for _, tc := range []struct {
		name        string
		contentType string
		body        string
		want        int
	}{
		{"valid object reaches replay", "application/json", valid, http.StatusNotFound},
		{"malformed", "application/json", `{"owner":`, http.StatusBadRequest},
		{"trailing object", "application/json", valid + ` {}`, http.StatusBadRequest},
		{"trailing text", "application/json", valid + ` private-payload`, http.StatusBadRequest},
		{"oversized", "application/json", valid + strings.Repeat(" ", 4096), http.StatusRequestEntityTooLarge},
		{"unsupported media type", "application/jsonish", valid, http.StatusUnsupportedMediaType},
		{"media type parameters", "Application/JSON; charset=utf-8", valid, http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/dead-letters/requeue", strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer test-token")
			req.Header.Set("Content-Type", tc.contentType)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status=%d want=%d body=%q", rec.Code, tc.want, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "private-payload") {
				t.Fatalf("response leaked request payload: %q", rec.Body.String())
			}
		})
	}
}
