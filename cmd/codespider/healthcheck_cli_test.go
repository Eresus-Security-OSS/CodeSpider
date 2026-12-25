package main

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestHealthcheckUsageExitAndDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"help", []string{"-h"}, 0, "Usage of healthcheck:"},
		{"positional", []string{"ignored"}, 2, "use -addr"},
		{"invalid timeout", []string{"-timeout", "0s"}, 2, "-timeout must be greater than zero"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			got := runHealthcheckCLIWithWriters(tc.args, &stdout, &stderr)
			if got != tc.code || stdout.Len() != 0 || !strings.Contains(stderr.String(), tc.want) {
				t.Fatalf("exit=%d stdout=%q stderr=%q", got, stdout.String(), stderr.String())
			}
		})
	}
}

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
	if code != 1 || stdout.Len() != 0 || stderr.String() != "healthcheck: unhealthy (HTTP 503)\n" ||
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

func TestHealthcheckVerboseOutputUsesNewline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()

	var stdout, stderr strings.Builder
	code := runHealthcheckCLIWithWriters([]string{"-addr", srv.URL, "-verbose"}, &stdout, &stderr)
	if code != 0 || stdout.Len() != 0 || stderr.String() != "healthcheck: healthy (HTTP 200)\n" {
		t.Fatalf("verbose result: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

type healthcheckFailingWriter struct{}

func (healthcheckFailingWriter) Write([]byte) (int, error) {
	return 0, errors.New("broken pipe")
}

func TestHealthcheckJSONWriteFailureReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()

	var stderr strings.Builder
	code := runHealthcheckCLIWithWriters([]string{"-addr", srv.URL, "-json"}, healthcheckFailingWriter{}, &stderr)
	if code != 1 || stderr.String() != "healthcheck: could not write JSON result\n" {
		t.Fatalf("write failure: code=%d stderr=%q", code, stderr.String())
	}
}

func TestHealthcheckProductionEntrypointOutputModes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()

	for _, tc := range []struct {
		name string
		args []string
		want int
	}{
		{name: "default is quiet", args: []string{"-addr", srv.URL}},
		{name: "verbose prints", args: []string{"-addr", srv.URL, "-verbose"}},
		{name: "json prints", args: []string{"-addr", srv.URL, "-json"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestHealthcheckProductionEntrypointHelper$", "--", "healthcheck"}, tc.args...)...)
			cmd.Env = append(os.Environ(), "CODESPIDER_HEALTHCHECK_HELPER=1")
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			err := cmd.Run()
			code := 0
			if err != nil {
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) {
					t.Fatalf("run helper: %v", err)
				}
				code = exitErr.ExitCode()
			}
			if code != tc.want {
				t.Fatalf("exit=%d, want %d (stdout=%q stderr=%q)", code, tc.want, stdout.String(), stderr.String())
			}
			switch tc.name {
			case "default is quiet":
				if stdout.Len() != 0 || stderr.Len() != 0 {
					t.Fatalf("default output: stdout=%q stderr=%q", stdout.String(), stderr.String())
				}
			case "verbose prints":
				if stdout.Len() != 0 || stderr.String() != "healthcheck: healthy (HTTP 200)\n" {
					t.Fatalf("verbose output: stdout=%q stderr=%q", stdout.String(), stderr.String())
				}
			case "json prints":
				if stderr.Len() != 0 || !strings.Contains(stdout.String(), `"ok":true`) || !strings.HasSuffix(stdout.String(), "\n") {
					t.Fatalf("JSON output: stdout=%q stderr=%q", stdout.String(), stderr.String())
				}
			}
		})
	}
}

func TestHealthcheckProductionEntrypointHelper(t *testing.T) {
	if os.Getenv("CODESPIDER_HEALTHCHECK_HELPER") != "1" {
		return
	}
	for i, arg := range os.Args {
		if arg == "--" {
			os.Exit(runHealthcheckCLI(os.Args[i+2:]))
		}
	}
	os.Exit(2)
}

func TestRunHealthcheckCLIRejectsPositionalArgsWithoutRequest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	code := runHealthcheckCLI([]string{"-addr", srv.URL, "unexpected"})
	if code != 2 {
		t.Fatalf("exit=%d, want 2", code)
	}
}

func TestHealthcheckTimeoutBoundsRequest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(50 * time.Millisecond)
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
