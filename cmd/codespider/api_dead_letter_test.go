package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/worker"
)

func TestDeadLetterPagination(t *testing.T) {
	pool := worker.NewPool(worker.Config{})
	mux := http.NewServeMux()
	RegisterDeadLetterAPI(mux, "test-token", pool)
	req := httptest.NewRequest(http.MethodGet, "/api/dead-letters?offset=1&limit=1", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	var response struct {
		Total  int                 `json:"total"`
		Offset int                 `json:"offset"`
		Limit  int                 `json:"limit"`
		Items  []worker.DeadLetter `json:"items"`
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
	}
	if err := json.NewDecoder(rec.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.Total != 0 || response.Offset != 1 || response.Limit != 1 || len(response.Items) != 0 {
		t.Fatalf("unexpected page response: %+v", response)
	}

	for _, query := range []string{"?offset=-1", "?offset=not-a-number", "?limit=0", "?limit=1001"} {
		req := httptest.NewRequest(http.MethodGet, "/api/dead-letters"+query, nil)
		req.Header.Set("Authorization", "Bearer test-token")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status=%d, want %d", query, rec.Code, http.StatusBadRequest)
		}
	}
}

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
