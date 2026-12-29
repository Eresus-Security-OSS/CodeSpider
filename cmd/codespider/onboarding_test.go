package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/config"
)

func TestDoctorStrictConfigMatchesDaemonPreflight(t *testing.T) {
	const valid = "gitea:\n  base_url: https://git.example.com\n  token: fixture-forge\n"
	for _, tc := range []struct {
		name, content string
		strict        bool
		wantExit      int
	}{
		{"valid strict configuration", valid, true, 0},
		{"legacy lenient configuration", valid + "daemon:\n  wokers: 2\n", false, 0},
		{"unknown key hides raw values", valid + "daemon:\n  wokers: fixture-sensitive-value\n", true, 1},
		{"duplicate key", valid + "daemon:\n  workers: 1\n  workers: 2\n", true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "codespider.yaml")
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			args := []string{"-f", path, "-config-only", "-json"}
			if tc.strict {
				args = append(args, "-strict-config")
			}
			var out, stderr bytes.Buffer
			if got := runDoctorCLI(args, &out, &stderr); got != tc.wantExit {
				t.Fatalf("exit status = %d, want %d", got, tc.wantExit)
			}
			if tc.wantExit == 0 {
				return
			}
			var report doctorReport
			if err := json.Unmarshal(out.Bytes(), &report); err != nil || report.Status != "failed" ||
				len(report.Checks) != 1 || report.Checks[0].Name != "config" {
				t.Fatalf("expected one failed config check: %s (%v)", out.String(), err)
			}
			for _, private := range []string{"fixture-forge", "fixture-sensitive-value", path} {
				if strings.Contains(out.String()+stderr.String(), private) {
					t.Fatal("doctor exposed private configuration details")
				}
			}
		})
	}
}

func TestDoctorChecksEndpointsWithoutPosting(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/repos/team/invoices", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "token fixture-forge" {
			t.Error("missing forge authorization")
		}
		fmt.Fprint(w, `{"full_name":"team/invoices","permissions":{"push":false}}`)
	})
	mux.HandleFunc("GET /v1/models", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture-model" {
			t.Error("missing model authorization")
		}
		fmt.Fprint(w, `{"data":[{"id":"invoice-review"}]}`)
	})
	mux.HandleFunc("GET /redirect/models", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/v1/models", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	for _, tc := range []struct {
		path  string
		model string
		code  int
		want  string
	}{
		{"v1", "invoice-review", 0, "OK model:"},
		{"v1", "absent", 1, "configured model not listed"},
		{"redirect", "invoice-review", 1, "HTTP 302"},
	} {
		t.Run(tc.path+"/"+tc.model, func(t *testing.T) {
			cfg := filepath.Join(t.TempDir(), "codespider.yaml")
			data := fmt.Sprintf("gitea:\n  base_url: %s\n  token: fixture-forge\n  repos: [team/invoices]\nllm:\n  base_url: %s/%s\n  api_key: fixture-model\n  model: %s\n", srv.URL, srv.URL, tc.path, tc.model)
			if err := os.WriteFile(cfg, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			code := runDoctorCLI([]string{"-f", cfg}, &out, &out)
			text := out.String()
			if code != tc.code || !strings.Contains(text, tc.want) || !strings.Contains(text, "push permission reported as false") || strings.Contains(text, "fixture-") {
				t.Fatalf("exit=%d output=%s", code, text)
			}
		})
	}
}

func TestDoctorModelOnlyDoesNotNeedForgeSelection(t *testing.T) {
	modelCalls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/models", func(w http.ResponseWriter, _ *http.Request) {
		modelCalls++
		fmt.Fprint(w, `{"data":[{"id":"reviewer"}]}`)
	})
	mux.HandleFunc("/api/v1/repos/", func(w http.ResponseWriter, _ *http.Request) {
		t.Error("model-only made a forge request")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	cfg := filepath.Join(t.TempDir(), "codespider.yaml")
	data := fmt.Sprintf("gitea:\n  base_url: %s\n  token: unused\nllm:\n  base_url: %s/v1\n  model: reviewer\n", srv.URL, srv.URL)
	if err := os.WriteFile(cfg, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	if code := runDoctorCLI([]string{"-f", cfg, "-model-only"}, &out, &stderr); code != 0 || modelCalls != 1 || !strings.Contains(out.String(), "OK model:") {
		t.Fatalf("exit=%d calls=%d out=%s err=%s", code, modelCalls, out.String(), stderr.String())
	}
}

func TestDoctorPermissionIsExplicitlyDeniedOrUnknown(t *testing.T) {
	for _, tc := range []struct {
		name, response, wantPermission, wantStatus string
		code                                       int
	}{
		{"denied", `{"full_name":"team/invoices","permissions":{"push":false}}`, "denied", "ok", 0},
		{"unknown", `{"full_name":"team/invoices","permissions":{}}`, "unknown", "ok", 0},
		{"lookup-failed", "", "unknown", "failed", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("GET /api/v1/repos/team/invoices", func(w http.ResponseWriter, _ *http.Request) {
				if tc.name == "lookup-failed" {
					http.Error(w, "denied", http.StatusForbidden)
					return
				}
				fmt.Fprint(w, tc.response)
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()
			cfg := filepath.Join(t.TempDir(), "codespider.yaml")
			data := fmt.Sprintf("gitea:\n  base_url: %s\n  token: fixture-secret\n  repos: [team/invoices]\n", srv.URL)
			if err := os.WriteFile(cfg, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			var out, stderr bytes.Buffer
			if code := runDoctorCLI([]string{"-f", cfg, "-forge-only", "-json"}, &out, &stderr); code != tc.code {
				t.Fatalf("exit=%d want=%d output=%s stderr=%s", code, tc.code, out.String(), stderr.String())
			}
			var report doctorReport
			if err := json.Unmarshal(out.Bytes(), &report); err != nil || len(report.Checks) < 2 || report.Checks[1].Permission != tc.wantPermission || report.Status != tc.wantStatus || strings.Contains(out.String(), "fixture-secret") {
				t.Fatalf("unexpected report %s (%v)", out.String(), err)
			}
		})
	}
}

func TestDoctorLocalOnlyChecksDataAndSkillsOffline(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "state")
	skillsDir := filepath.Join(root, "skills")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(skillsDir, "security"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillsDir, "security", "SKILL.md"), []byte("# Security\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(root, "codespider.yaml")
	content := fmt.Sprintf("gitea:\n  base_url: https://forge.invalid\n  token: unused\nllm:\n  base_url: https://model.invalid/v1\nagent:\n  skills_dir: %s\n  default_skills: [security]\ndata_dir: %s\n", skillsDir, dataDir)
	if err := os.WriteFile(cfg, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	if code := runDoctorCLI([]string{"-f", cfg, "-local-only", "-json"}, &out, &stderr); code != 0 {
		t.Fatalf("exit=%d report=%s stderr=%s", code, out.String(), stderr.String())
	}
	var report doctorReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || report.Status != "ok" {
		t.Fatalf("unexpected report %s (%v)", out.String(), err)
	}
	if !strings.Contains(out.String(), "directory exists and can be read") || !strings.Contains(out.String(), "1 configured skills available") {
		t.Fatalf("missing local readiness results: %s", out.String())
	}
}

func TestDoctorLocalOnlyRedactsUnavailablePaths(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = filepath.Join(t.TempDir(), "private-data")
	cfg.AgentSkillsDir = filepath.Join(t.TempDir(), "private-skills")
	var out, stderr bytes.Buffer
	if code := runDoctorLocal(cfg, &out, &stderr); code != 1 || strings.Contains(out.String(), cfg.DataDir) || strings.Contains(out.String(), cfg.AgentSkillsDir) {
		t.Fatalf("exit=%d out=%s err=%s", code, out.String(), stderr.String())
	}
}

func TestDoctorForgeOnlySkipsModelAndModelURL(t *testing.T) {
	modelCalls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/repos/team/invoices", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"full_name":"team/invoices","permissions":{"push":true}}`)
	})
	mux.HandleFunc("GET /v1/models", func(w http.ResponseWriter, _ *http.Request) {
		modelCalls++
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	cfg := filepath.Join(t.TempDir(), "codespider.yaml")
	data := fmt.Sprintf("gitea:\n  base_url: %s\n  token: unused\n  repos: [team/invoices]\nllm:\n  base_url: invalid://model-url\n  model: reviewer\n", srv.URL)
	if err := os.WriteFile(cfg, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	if code := runDoctorCLI([]string{"-f", cfg, "-forge-only", "-json"}, &out, &stderr); code != 0 || modelCalls != 0 {
		t.Fatalf("exit=%d model calls=%d out=%s err=%s", code, modelCalls, out.String(), stderr.String())
	}
	var report doctorReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || len(report.Checks) != 2 || report.Checks[1].Name != "forge" {
		t.Fatalf("unexpected report %s (%v)", out.String(), err)
	}
}

func TestDoctorJSONConfigOnlyReport(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "codespider.yaml")
	data := "gitea:\n  base_url: http://127.0.0.1:3000\n  token: fixture-secret\n  repos: [team/invoices]\nllm:\n  base_url: http://127.0.0.1:4000/v1\n  api_key: fixture-key\n  model: reviewer\n"
	if err := os.WriteFile(cfg, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	if code := runDoctorCLI([]string{"-f", cfg, "-config-only", "-json"}, &out, &stderr); code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, stderr.String())
	}
	var report doctorReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("invalid JSON %q: %v", out.String(), err)
	}
	if report.Status != "ok" || len(report.Checks) != 1 || report.Checks[0].Name != "config" || strings.Contains(out.String(), "fixture-") {
		t.Fatalf("unexpected report: %s", out.String())
	}
}

func TestExampleReportsActualGoContractFinding(t *testing.T) {
	var out bytes.Buffer
	if code := runExampleCLI(nil, &out, &out); code != 0 {
		t.Fatalf("exit=%d output=%s", code, out.String())
	}
	for _, want := range []string{"Callers that pass only cents no longer compile.", "invoice.go:4 [CS-API-002", "statically_supported"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in %s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "diff --git") {
		t.Fatalf("raw diff unexpectedly printed by default: %s", out.String())
	}
	out.Reset()
	if code := runExampleCLI([]string{"-diff"}, &out, &out); code != 0 ||
		!strings.Contains(out.String(), "+func Total(cents int, quantity int)") {
		t.Fatalf("expected example patch, exit=%d output=%s", code, out.String())
	}
}
