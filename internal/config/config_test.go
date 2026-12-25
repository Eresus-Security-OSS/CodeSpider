package config

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLoadFromFileSizeLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "codespider.yaml")

	for _, size := range []int{maxConfigFileSize, maxConfigFileSize + 1} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			content := make([]byte, size)
			if err := os.WriteFile(path, content, 0o600); err != nil {
				t.Fatal(err)
			}

			_, err := LoadFromFile(path)
			if size == maxConfigFileSize {
				if err == nil || strings.Contains(err.Error(), "maximum size") {
					t.Fatalf("expected in-limit config to reach YAML parsing, got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "maximum size") {
				t.Fatalf("expected oversized config error, got %v", err)
			}
		})
	}
}

func TestLoadFromFile(t *testing.T) {
	t.Setenv("TEST_LLM_KEY", "sk-env-secret")

	yamlContent := `
server:
  listen_addr: ":9090"
  admin_token: "adm-secret"

gitea:
  base_url: "https://gitea.internal/"
  token: "gt-token-123"
  webhook_secret: "wh-sec"
  bot_username: "spiderbot"
  repos:
    - acme/api
    - acme/web
  skip_draft_prs: false
  ignore_bot_prs: true
  sticky_summary: false
  require_collaborator_for_fix: true

llm:
  base_url: "https://litellm.internal/v1/"
  api_key: "${TEST_LLM_KEY}"
  model: "claude-sonnet"
  fast_model: "gpt-4o-mini"
  timeout_seconds: 60
  max_retries: 4

agent:
  max_steps: 20
  max_tokens_per_run: 64000
  skills_dir: "/etc/codespider/skills"
  default_skills:
    - security
    - testing
  enable_write: true
  adversarial_security: false
  enable_proof_of_bug: true

alert:
  webhook_url: "https://hooks.slack.com/services/T/B/X"

daemon:
  data_dir: "/var/lib/codespider"
  workers: 4
  queue_size: 256
  reconcile_interval_seconds: 120
  log_level: "DEBUG"
`
	cfgPath := filepath.Join(t.TempDir(), "codespider.yaml")
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadFromFile(cfgPath)
	if err != nil {
		t.Fatalf("LoadFromFile failed: %v", err)
	}

	if cfg.ListenAddr != ":9090" || cfg.AdminToken != "adm-secret" {
		t.Fatalf("unexpected server config: %q %q", cfg.ListenAddr, cfg.AdminToken)
	}
	if cfg.GiteaBaseURL != "https://gitea.internal" || cfg.GiteaToken != "gt-token-123" || cfg.SkipDraftPRs || cfg.StickySummary || !cfg.RequireCollaboratorForFix {
		t.Fatalf("unexpected gitea config: %+v", cfg)
	}
	if len(cfg.GiteaRepos) != 2 || cfg.GiteaRepos[0] != "acme/api" || cfg.GiteaRepos[1] != "acme/web" {
		t.Fatalf("unexpected gitea.repos: %#v", cfg.GiteaRepos)
	}
	if cfg.LLMBaseURL != "https://litellm.internal/v1" || cfg.LLMAPIKey != "sk-env-secret" || cfg.LLMModel != "claude-sonnet" || cfg.LLMFastModel != "gpt-4o-mini" || cfg.LLMTimeout != 60*time.Second || cfg.LLMMaxRetries != 4 {
		t.Fatalf("unexpected llm config: %+v", cfg)
	}
	if cfg.AgentMaxSteps != 20 || cfg.AgentMaxTokens != 64000 || !cfg.AgentEnableWrite || cfg.AgentAdversarialSecurity || !cfg.AgentEnableProofOfBug || cfg.AlertWebhookURL == "" {
		t.Fatalf("unexpected agent/alert config: %+v", cfg)
	}
	if len(cfg.AgentDefaultSkills) != 2 || cfg.AgentDefaultSkills[0] != "security" || cfg.AgentDefaultSkills[1] != "testing" {
		t.Fatalf("unexpected default skills: %#v", cfg.AgentDefaultSkills)
	}
	if cfg.Workers != 4 || cfg.QueueSize != 256 || cfg.LogLevel != "debug" || cfg.ReconcileInterval != 120*time.Second {
		t.Fatalf("unexpected daemon config: %+v", cfg)
	}
}

func TestLLMTimeoutConfig(t *testing.T) {
	tests := []struct {
		name      string
		value     string
		want      time.Duration
		wantError bool
	}{
		{name: "zero rejected", value: "0", wantError: true},
		{name: "negative rejected", value: "-1", wantError: true},
		{name: "ordinary timeout", value: "120", want: 120 * time.Second},
		{name: "maximum representable timeout", value: "9223372036", want: 9223372036 * time.Second},
		{name: "duration overflow rejected", value: "9223372037", wantError: true},
		{name: "integer overflow rejected", value: "9223372036854775808", wantError: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			err := parseYAML("llm:\n  timeout_seconds: "+tc.value+"\n", &cfg)
			if tc.wantError {
				if err == nil || !strings.Contains(err.Error(), "llm.timeout_seconds") {
					t.Fatalf("expected llm.timeout_seconds error, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("parse timeout: %v", err)
			}
			if cfg.LLMTimeout != tc.want {
				t.Fatalf("LLMTimeout = %s, want %s", cfg.LLMTimeout, tc.want)
			}
		})
	}
}

func TestReconcileIntervalConfig(t *testing.T) {
	tests := []struct {
		name      string
		value     string
		want      time.Duration
		wantError bool
	}{
		{name: "negative rejected", value: "-1", wantError: true},
		{name: "zero disables", value: "0", want: 0},
		{name: "ordinary interval", value: "120", want: 120 * time.Second},
		{name: "maximum representable interval", value: "9223372036", want: 9223372036 * time.Second},
		{name: "duration overflow rejected", value: "9223372037", wantError: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			err := parseYAML("daemon:\n  reconcile_interval_seconds: "+tc.value+"\n", &cfg)
			if tc.wantError {
				if err == nil {
					t.Fatalf("accepted reconcile interval %s seconds", tc.value)
				}
				return
			}
			if err != nil {
				t.Fatalf("parse reconcile interval %s seconds: %v", tc.value, err)
			}
			if cfg.ReconcileInterval != tc.want {
				t.Fatalf("ReconcileInterval = %s, want %s", cfg.ReconcileInterval, tc.want)
			}
		})
	}
}

func TestReviewOperationsConfig(t *testing.T) {
	cfg := Default()
	if err := parseYAML(`
daemon:
  repo_concurrency: 3
  daily_review_tokens: 5000
  daily_review_seconds: 90
alert:
  webhook_url: "https://alerts.example.com/hook"
  ops_interval_seconds: 15
  ops_queue_age_seconds: 120
  ops_upstream_streak: 4
`, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.RepoConcurrency != 3 || cfg.DailyReviewTokens != 5000 || cfg.DailyReviewTime != 90*time.Second ||
		cfg.OpsAlertInterval != 15*time.Second || cfg.OpsAlertQueueAge != 120*time.Second || cfg.OpsAlertUpstreamStreak != 4 {
		t.Fatalf("operations settings were not applied: %+v", cfg)
	}
	for _, value := range []string{"-1", "10001"} {
		cfg := Default()
		if err := parseYAML("daemon:\n  repo_concurrency: "+value, &cfg); err == nil {
			t.Fatalf("accepted invalid repo concurrency %s", value)
		}
	}
	cfg.AlertWebhookURL = ""
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "alert.webhook_url") {
		t.Fatalf("expected missing operations webhook error, got %v", err)
	}
}

func TestQueueSizeConfig(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  int
	}{
		{"", 128},
		{"1", 1},
		{"10000", 10000},
		{"0", 0},
		{"-1", 0},
		{"10001", 0},
		{"128.5", 0},
	} {
		t.Run(tc.value, func(t *testing.T) {
			content := "gitea:\n  base_url: https://gitea.example.com\n  token: token\n"
			if tc.value != "" {
				content += "daemon:\n  queue_size: " + tc.value + "\n"
			}
			path := filepath.Join(t.TempDir(), "codespider.yaml")
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadFromFile(path)
			if tc.want == 0 {
				if err == nil || !strings.Contains(err.Error(), "daemon.queue_size") {
					t.Fatalf("expected queue size error, got %v", err)
				}
				return
			}
			if err != nil || cfg.QueueSize != tc.want {
				t.Fatalf("queue size = %d, want %d (err: %v)", cfg.QueueSize, tc.want, err)
			}
		})
	}
}

func TestLoadGitHubProviderConfig(t *testing.T) {
	content := `
forge:
  provider: github
github:
  api_url: "https://api.github.com"
  token: "${CODESPIDER_GITHUB_TOKEN}"
  webhook_secret: "github-hook-secret"
  bot_username: codespider[bot]
  repos:
    - acme/api
`
	t.Setenv("CODESPIDER_GITHUB_TOKEN", "gh-token")
	path := filepath.Join(t.TempDir(), "codespider.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ForgeProvider != "github" || cfg.GitHubToken != "gh-token" || cfg.GitHubWebhookSecret != "github-hook-secret" || cfg.GitHubBotUsername != "codespider[bot]" || len(cfg.GitHubRepos) != 1 || cfg.GitHubRepos[0] != "acme/api" {
		t.Fatalf("unexpected GitHub config: %+v", cfg)
	}
}

func TestGitHubAppConfig(t *testing.T) {
	content := "forge:\n  provider: github\ngithub:\n  app_id: 1234\n  installation_id: 5678\n  app_private_key_path: /run/secrets/app.pem\n  webhook_secret: hook\n"
	cfg := Default()
	if err := parseYAML(content, &cfg); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.GitHubAppID != 1234 || cfg.GitHubInstallationID != 5678 || cfg.GitHubAppPrivateKeyPath != "/run/secrets/app.pem" {
		t.Fatalf("GitHub App settings not parsed: %+v", cfg)
	}
	cfg.GitHubInstallationID = 0
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "must all be set together") {
		t.Fatalf("expected incomplete App credentials to fail, got %v", err)
	}
	cfg.GitHubInstallationID = 5678
	cfg.GitHubToken = "static-token"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "either github.token") {
		t.Fatalf("expected mixed credential modes to fail, got %v", err)
	}
}

func TestGitHubProviderRequiresSecureAPIURL(t *testing.T) {
	cfg := Default()
	cfg.ForgeProvider = "github"
	cfg.GitHubToken = "token"
	cfg.GitHubWebhookSecret = "secret"
	cfg.GitHubBaseURL = "http://api.github.com"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "github.api_url must be an HTTPS URL") {
		t.Fatalf("expected HTTPS URL validation error, got %v", err)
	}
}

func TestResolvePathPrecedence(t *testing.T) {
	t.Setenv("CODESPIDER_CONFIG_PATH", "/env/codespider.yaml")
	if got := ResolvePath("/flag/codespider.yaml"); got != "/flag/codespider.yaml" {
		t.Fatalf("expected flag to win, got %q", got)
	}
	if got := ResolvePath(""); got != "/env/codespider.yaml" {
		t.Fatalf("expected env to win, got %q", got)
	}
	t.Setenv("CODESPIDER_CONFIG_PATH", "")
	if got := ResolvePath(""); got != "codespider.yaml" {
		t.Fatalf("expected default codespider.yaml, got %q", got)
	}
}

func TestStrictConfigUnknownKeyDiagnostics(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unknown.yaml")
	content := "gitea:\n  base_url: https://gitea.example.com\n  token: token\n  webhook_secert: do-not-print-this-secret\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFromFile(path); err != nil {
		t.Fatalf("default loader changed compatibility: %v", err)
	}
	_, err := LoadStrictFromFile(path)
	if err == nil || !strings.Contains(err.Error(), "line 4 (gitea.webhook_secert)") {
		t.Fatalf("strict loader missing field location: %v", err)
	}
	if strings.Contains(err.Error(), "do-not-print-this-secret") {
		t.Fatalf("strict error exposed config value: %v", err)
	}
}

func TestStrictConfigQuotedScalarValidation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value string
		want  string
	}{
		{"trailing content", `"https://gitea.example.com" unexpected`, "trailing content"},
		{"unterminated double quote", `"https://gitea.example.com`, "unterminated quoted scalar"},
		{"unterminated single quote", `'https://gitea.example.com`, "unterminated quoted scalar"},
		{"list trailing content", `[acme/api] junk`, "expected a list"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			content := "gitea:\n  base_url: " + tc.value + "\n  token: token\n"
			if tc.name == "list trailing content" {
				content = "gitea:\n  base_url: https://gitea.example.com\n  token: token\n  repos: " + tc.value + "\n"
			}
			path := filepath.Join(t.TempDir(), "quoted.yaml")
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadStrictFromFile(path)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("strict loader accepted malformed scalar: %v", err)
			}
		})
	}
	path := filepath.Join(t.TempDir(), "compat.yaml")
	if err := os.WriteFile(path, []byte("gitea:\n  base_url: \"https://gitea.example.com\" unexpected\n  token: token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFromFile(path); err != nil {
		t.Fatalf("default loader compatibility changed: %v", err)
	}
}

func TestStrictConfigScalarAndListTypes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
		want    string
	}{
		{"empty scalar", "gitea:\n  base_url:\n", "gitea.base_url"},
		{"quoted empty scalar", "gitea:\n  base_url: \"\"\n", "gitea.base_url"},
		{"list as scalar", "gitea:\n  base_url: https://gitea.example.com\n  token: token\n  repos: acme/api\n", "gitea.repos"},
		{"scalar as list", "gitea:\n  base_url: [https://gitea.example.com]\n  token: token\n", "gitea.base_url"},
		{"known empty key", "gitea:\n  base_url: https://gitea.example.com\n  token: token\n  webhook_secret:\n", "gitea.webhook_secret"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			err := parseYAMLMode(tc.content, &cfg, true)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "line ") {
				t.Fatalf("strict parser did not reject invalid type: %v", err)
			}
		})
	}
	for _, content := range []string{
		"gitea:\n  base_url: https://gitea.example.com\n  token: token\n  repos: [acme/api, acme/web]\n",
		"gitea:\n  base_url: https://gitea.example.com\n  token: token\n  repos:\n    - acme/api\n    - acme/web\n",
	} {
		cfg := Default()
		if err := parseYAMLMode(content, &cfg, true); err != nil {
			t.Fatalf("strict parser rejected valid list form: %v", err)
		}
	}
}

func TestStrictConfigDuplicateKeys(t *testing.T) {
	for _, content := range []string{
		"gitea:\n  base_url: https://gitea.example.com\n  token: alpha-secret\n  token: omega-secret\n",
		"gitea:\n  base_url: https://gitea.example.com\n  token: token\n  skip_draft_prs: false\nforge:\n  skip_draft_prs: true\n",
		"server:\n  listen_addr: :8080\nlisten_addr: :9090\ngitea:\n  base_url: https://gitea.example.com\n  token: token\n",
	} {
		path := filepath.Join(t.TempDir(), "duplicate.yaml")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadFromFile(path); err != nil {
			t.Fatalf("default load rejected duplicate for compatibility: %v", err)
		}
		_, err := LoadStrictFromFile(path)
		if err == nil || !strings.Contains(err.Error(), "duplicate configuration key") || !strings.Contains(err.Error(), "line ") {
			t.Fatalf("strict load did not reject duplicate: %v", err)
		}
		if strings.Contains(err.Error(), "alpha-secret") || strings.Contains(err.Error(), "omega-secret") {
			t.Fatalf("duplicate diagnostic exposed values: %v", err)
		}
	}
}

func TestStrictConfigUnknownSection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unknown-section.yaml")
	content := "gitea:\n  base_url: https://gitea.example.com\n  token: token\nobservability:\n  endpoint: https://telemetry.example.com\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadStrictFromFile(path)
	if err == nil || !strings.Contains(err.Error(), "line 4 (observability): unknown configuration section") {
		t.Fatalf("strict loader did not identify unknown section: %v", err)
	}
}

func TestLoadStrictFromFileValidConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "strict.yaml")
	content := "gitea:\n  base_url: https://gitea.example.com\n  token: ${TEST_STRICT_TOKEN}\n"
	t.Setenv("TEST_STRICT_TOKEN", "strict-secret")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadStrictFromFile(path)
	if err != nil {
		t.Fatalf("strict load rejected valid config: %v", err)
	}
	if cfg.GiteaToken != "strict-secret" {
		t.Fatalf("strict load did not preserve env expansion")
	}
}

func TestLoadFromFileValidationError(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(cfgPath, []byte("server:\n  listen_addr: \":8080\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := LoadFromFile(cfgPath)
	if err == nil || !strings.Contains(err.Error(), "gitea.base_url is required") || !strings.Contains(err.Error(), "gitea.token is required") {
		t.Fatalf("expected validation error, got: %v", err)
	}
}
