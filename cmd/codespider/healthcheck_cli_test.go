package main

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestRunHealthcheckCLIStatusAndRedirectHandling(t *testing.T) {
	var redirectTargetReached atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/healthy", func(w http.ResponseWriter, _ *http.Request) {
		redirectTargetReached.Store(true)
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("case") {
		case "healthy":
			w.WriteHeader(http.StatusNoContent)
		case "redirect":
			http.Redirect(w, r, "/healthy", http.StatusFound)
		case "error":
			http.Error(w, "unavailable", http.StatusInternalServerError)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	for _, tc := range []struct {
		name string
		caseName string
		want int
	}{
		{name: "direct healthy response", caseName: "healthy", want: 0},
		{name: "redirect to healthy response", caseName: "redirect", want: 1},
		{name: "server error", caseName: "error", want: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			redirectTargetReached.Store(false)
			code := runHealthcheckCLI([]string{"-addr", srv.URL + "/healthz?case=" + tc.caseName})
			if code != tc.want {
				t.Fatalf("exit=%d, want %d", code, tc.want)
			}
			if tc.caseName == "redirect" && redirectTargetReached.Load() {
				t.Fatal("healthcheck followed redirect to healthy endpoint")
			}
		})
	}
}
