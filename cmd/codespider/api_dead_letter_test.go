package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
