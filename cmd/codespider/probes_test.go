package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDaemonLifecycleProbes(t *testing.T) {
	lifecycle := &daemonLifecycle{}
	check := func(path string, wantCode int, wantBody string) {
		t.Helper()
		rec := httptest.NewRecorder()
		mux := http.NewServeMux()
		mux.HandleFunc("/healthz", lifecycle.healthz)
		mux.HandleFunc("/readyz", lifecycle.readyz)
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != wantCode || rec.Body.String() != wantBody || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: status=%d body=%q cache=%q", path, rec.Code, rec.Body.String(), rec.Header().Get("Cache-Control"))
		}
	}
	check("/readyz", http.StatusServiceUnavailable, `{"ready":false,"state":"starting_or_draining"}`)
	check("/healthz", http.StatusOK, "ok")
	lifecycle.setReady(true)
	check("/readyz", http.StatusOK, `{"ready":true,"state":"ready"}`)
	lifecycle.setReady(false)
	check("/readyz", http.StatusServiceUnavailable, `{"ready":false,"state":"starting_or_draining"}`)
}
