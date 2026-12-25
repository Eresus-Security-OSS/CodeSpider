package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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
		name     string
		caseName string
		want     int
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
func TestHealthcheckDefaultOutputIsQuiet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	var stdout, stderr strings.Builder
	if code := runHealthcheckCLIWithWriters([]string{"-addr", srv.URL}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit=%d, want 0", code)
	}
	if stdout.Len() != 0 || stderr.Len() != 0 {
		t.Fatalf("default output: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}

func TestHealthcheckOutputModes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "token=secret-detail", http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	var stdout, stderr strings.Builder
	code := runHealthcheckCLIWithWriters([]string{"-addr", srv.URL, "-verbose"}, &stdout, &stderr)
	if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "HTTP 503") ||
		strings.Contains(stderr.String(), "secret-detail") {
		t.Fatalf("verbose result: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	code = runHealthcheckCLIWithWriters([]string{"-addr", srv.URL, "-json"}, &stdout, &stderr)
	if code != 1 || stderr.Len() != 0 || !strings.Contains(stdout.String(), `"status":503`) ||
		!strings.Contains(stdout.String(), `"error":"unhealthy HTTP status"`) {
		t.Fatalf("JSON result: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	code = runHealthcheckCLIWithWriters([]string{"-addr", "http://127.0.0.1:1", "-json"}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stdout.String(), `"error":"transport error"`) ||
		strings.Contains(stdout.String(), "127.0.0.1") {
		t.Fatalf("transport result leaked details: code=%d stdout=%q", code, stdout.String())
	}
}

func TestRunHealthcheckCLIRejectsPositionalArgsWithoutRequest(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	code := runHealthcheckCLI([]string{"-addr", srv.URL, "unexpected"})
	if code != 2 {
		t.Fatalf("exit=%d, want 2", code)
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("requests=%d, want 0", got)
	}
}
func TestHealthcheckTimeoutBoundsRequest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(40 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	var stdout, stderr strings.Builder
	code := runHealthcheckCLIWithWriters([]string{"-addr", srv.URL, "-timeout", "5ms", "-json"}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stdout.String(), `"error":"transport error"`) {
		t.Fatalf("timeout result: code=%d stdout=%q", code, stdout.String())
	}
}

func TestHealthcheckTimeoutValidation(t *testing.T) {
	for _, timeout := range []string{"0s", "-1s", "5m1s"} {
		if code := runHealthcheckCLI([]string{"-timeout", timeout}); code != 2 {
			t.Errorf("timeout %s: exit=%d, want 2", timeout, code)
		}
	}
}
