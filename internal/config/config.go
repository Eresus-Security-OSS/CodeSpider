// Package config loads and validates YAML runtime configuration for CodeSpider.
package config

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	maxReconcileIntervalSeconds int64 = (1<<63 - 1) / int64(time.Second)
	maxConfigFileSize                 = 1 << 20
)

// Config holds all configuration for the 24/7 CodeSpider daemon.
type Config struct {
	ListenAddr    string
	AdminToken    string
	ForgeProvider string
	ForgeRepos    []string

	GiteaBaseURL              string
	GiteaToken                string
	GiteaWebhookSecret        string
	GiteaBotUsername          string
	GiteaRepos                []string
	AllowUnsignedWebhooks     bool
	AllowSameOwnerCrossRepo   bool
	CrossRepoAllowlist        []string
	SkipDraftPRs              bool
	IgnoreBotPRs              bool
	StickySummary             bool
	RequireCollaboratorForFix bool
	GitHubBaseURL             string
	GitHubToken               string
	GitHubAppID               int64
	GitHubInstallationID      int64
	GitHubAppPrivateKeyPath   string
	GitHubWebhookSecret       string
	GitHubBotUsername         string
	GitHubRepos               []string

	LLMProvider        string
	LLMBaseURL         string
	LLMAPIKey          string
	LLMModel           string
	LLMFastModel       string
	LLMTimeout         time.Duration
	LLMMaxRetries      int
	LLMStream          bool
	LLMMaxOutputTokens int
	infistarKeyFile    string
	LLMReasoningEffort string

	AgentMaxSteps             int
	AgentMaxTokens            int
	AgentJobTimeout           time.Duration // wall-clock budget for one PR review job
	AgentSkillsDir            string
	AgentDefaultSkills        []string
	AgentEnableWrite          bool
	AgentAdversarialSecurity  bool
	AgentEnableProofOfBug     bool
	SandboxMode               string
	SandboxRuntime            string
	SandboxImage              string
	SandboxRequireImageDigest bool
	OpsTelemetryPath          string
	AllowLLMTelemetrySharing  bool
	AlertWebhookURL           string
	DataDir                   string
	Workers                   int
	QueueSize                 int
	RepoConcurrency           int
	DailyReviewTokens         int64
	DailyReviewTime           time.Duration
	OpsAlertInterval          time.Duration
	OpsAlertQueueAge          time.Duration
	OpsAlertUpstreamStreak    int64
	ReconcileInterval         time.Duration
	UpdateCheckInterval       time.Duration // 0 disables the outbound release check
	LogLevel                  string
}

// Default returns a Config populated with default values.
func Default() Config {
	return Config{
		ListenAddr:                ":8080",
		ForgeProvider:             "gitea",
		GiteaBotUsername:          "codespider",
		GitHubBaseURL:             "https://api.github.com",
		GitHubBotUsername:         "codespider",
		AllowUnsignedWebhooks:     false,
		AllowSameOwnerCrossRepo:   false,
		SkipDraftPRs:              true,
		IgnoreBotPRs:              true,
		StickySummary:             true,
		RequireCollaboratorForFix: true,
		LLMProvider:               LLMProviderCompatible,
		LLMBaseURL:                "https://api.openai.com/v1",
		LLMModel:                  "gpt-5",
		LLMTimeout:                120 * time.Second,
		LLMMaxRetries:             2,
		AgentMaxSteps:             12,
		AgentJobTimeout:           5 * time.Minute,
		AgentMaxTokens:            32000,
		AgentSkillsDir:            "./skills",
		AgentDefaultSkills:        []string{"security", "code-quality", "testing"},
		AgentEnableWrite:          false,
		AgentAdversarialSecurity:  true,
		AgentEnableProofOfBug:     false,
		SandboxMode:               "disabled",
		SandboxRuntime:            "docker",
		SandboxImage:              "golang:1.26-trixie",
		DataDir:                   "./data",
		Workers:                   2,
		QueueSize:                 128,
		ReconcileInterval:         300 * time.Second,
		LogLevel:                  "info",
	}
}

// ResolvePath determines which YAML config file to load based on -f flag,
// CODESPIDER_CONFIG_PATH environment variable, or default filenames.
func ResolvePath(flagPath string) string {
	if p := strings.TrimSpace(flagPath); p != "" {
		return p
	}
	if p := strings.TrimSpace(os.Getenv("CODESPIDER_CONFIG_PATH")); p != "" {
		return p
	}
	for _, candidate := range []string{"codespider.yaml", "codespider.yml"} {
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	return "codespider.yaml"
}

// LoadFromFile reads YAML configuration from path and validates required fields.
func LoadFromFile(path string) (Config, error) {
	return loadFromFile(path, false)
}

// LoadStrictFromFile reads and validates YAML configuration, rejecting unknown or malformed entries.
func LoadStrictFromFile(path string) (Config, error) {
	return loadFromFile(path, true)
}

func loadFromFile(path string, strict bool) (Config, error) {
	cfg, err := readConfigFile(path, strict)
	if err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// LoadLLMFromFile validates the model setup without requiring a forge account.
func LoadLLMFromFile(path string) (Config, error) {
	cfg, err := readConfigFile(path, false)
	if err != nil {
		return Config{}, err
	}
	if err := cfg.validateLLM(false); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func readConfigFile(path string, strict bool) (Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config %s: %w", path, err)
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxConfigFileSize+1))
	if err != nil {
		return Config{}, fmt.Errorf("read config %s: %w", path, err)
	}
	if len(raw) > maxConfigFileSize {
		return Config{}, fmt.Errorf("parse config %s: config file exceeds maximum size of %d bytes", path, maxConfigFileSize)
	}

	cfg := Default()
	if err := parseYAMLMode(string(raw), &cfg, strict); err != nil {
		return Config{}, fmt.Errorf("parse config %s: %w", path, err)
	}

	cfg.GiteaBaseURL = strings.TrimRight(cfg.GiteaBaseURL, "/")
	cfg.GitHubBaseURL = strings.TrimRight(cfg.GitHubBaseURL, "/")
	cfg.ForgeProvider = strings.ToLower(strings.TrimSpace(cfg.ForgeProvider))
	cfg.LLMBaseURL = strings.TrimRight(cfg.LLMBaseURL, "/")
	cfg.LogLevel = strings.ToLower(strings.TrimSpace(cfg.LogLevel))
	if err := cfg.loadLLMCredential(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks that required configuration fields are present and sane.
func (c Config) Validate() error {
	var errs []error
	switch c.ForgeProvider {
	case "gitea":
		if c.GiteaBaseURL == "" {
			errs = append(errs, errors.New("gitea.base_url is required"))
		}
		if c.GiteaToken == "" {
			errs = append(errs, errors.New("gitea.token is required"))
		}
	case "github":
		appConfigured := c.GitHubAppID != 0 || c.GitHubInstallationID != 0 || c.GitHubAppPrivateKeyPath != ""
		if appConfigured && (c.GitHubAppID <= 0 || c.GitHubInstallationID <= 0 || c.GitHubAppPrivateKeyPath == "") {
			errs = append(errs, errors.New("github.app_id, github.installation_id, and github.app_private_key_path must all be set together"))
		}
		if appConfigured && c.GitHubToken != "" {
			errs = append(errs, errors.New("configure either github.token or GitHub App credentials, not both"))
		}
		if !appConfigured && c.GitHubToken == "" {
			errs = append(errs, errors.New("github.token is required when forge.provider is github"))
		}
		if c.GitHubWebhookSecret == "" {
			errs = append(errs, errors.New("github.webhook_secret is required when forge.provider is github"))
		}
		u, err := url.Parse(c.GitHubBaseURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			errs = append(errs, errors.New("github.api_url must be an HTTPS URL without user info, query, or fragment"))
		}
	default:
		errs = append(errs, fmt.Errorf("forge.provider must be gitea or github, got %q", c.ForgeProvider))
	}
	errs = append(errs, c.validateLLM(true))
	if c.Workers < 1 {
		errs = append(errs, fmt.Errorf("daemon.workers must be >= 1, got %d", c.Workers))
	}
	if c.OpsAlertInterval > 0 && c.AlertWebhookURL == "" {
		errs = append(errs, errors.New("alert.webhook_url is required when operations alerts are enabled"))
	}
	if c.QueueSize < 1 || c.QueueSize > 10000 {
		errs = append(errs, fmt.Errorf("daemon.queue_size must be between 1 and 10000, got %d", c.QueueSize))
	}
	if c.AgentMaxSteps < 1 {
		errs = append(errs, fmt.Errorf("agent.max_steps must be >= 1, got %d", c.AgentMaxSteps))
	}
	if c.AgentJobTimeout < 30*time.Second || c.AgentJobTimeout > 2*time.Hour {
		errs = append(errs, fmt.Errorf("agent.job_timeout_seconds must be between 30 and 7200, got %s", c.AgentJobTimeout))
	}
	if c.UpdateCheckInterval < 0 {
		errs = append(errs, fmt.Errorf("daemon.update_check_hours must be >= 0, got %s", c.UpdateCheckInterval))
	}
	return errors.Join(errs...)
}

func parseYAML(content string, cfg *Config) error {
	return parseYAMLMode(content, cfg, false)
}

func parseYAMLMode(content string, cfg *Config, strict bool) error {
	lines := strings.Split(content, "\n")
	section := ""
	inListKey := ""
	defaultSkillsCleared := false
	giteaReposCleared := false
	githubReposCleared := false
	crossRepoCleared := false
	var seenFields map[string]int
	if strict {
		seenFields = make(map[string]int)
	}
	llmBaseSet, llmModelSet := false, false

	for lineNo, rawLine := range lines {
		cleaned := stripComment(rawLine)
		trimmed := strings.TrimSpace(cleaned)
		if trimmed == "" || trimmed == "---" {
			continue
		}

		indent := countLeadingSpaces(cleaned)

		// List item under current section/key (e.g. "    - security")
		if strings.HasPrefix(trimmed, "- ") {
			switch inListKey {
			case "agent.default_skills":
				if !defaultSkillsCleared {
					cfg.AgentDefaultSkills = nil
					defaultSkillsCleared = true
				}
				item := unquoteAndExpand(strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")))
				if item != "" {
					cfg.AgentDefaultSkills = append(cfg.AgentDefaultSkills, item)
				}
				continue
			case "gitea.repos":
				if !giteaReposCleared {
					cfg.GiteaRepos = nil
					giteaReposCleared = true
				}
				item := unquoteAndExpand(strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")))
				if item != "" {
					cfg.GiteaRepos = append(cfg.GiteaRepos, item)
				}
				continue
			case "github.repos":
				if !githubReposCleared {
					cfg.GitHubRepos = nil
					githubReposCleared = true
				}
				item := unquoteAndExpand(strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")))
				if item != "" {
					cfg.GitHubRepos = append(cfg.GitHubRepos, item)
				}
				continue
			case "forge.repos":
				item := unquoteAndExpand(strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")))
				if item != "" {
					cfg.ForgeRepos = append(cfg.ForgeRepos, item)
				}
				continue
			case "gitea.cross_repo_allowlist":
				if !crossRepoCleared {
					cfg.CrossRepoAllowlist = nil
					crossRepoCleared = true
				}
				item := unquoteAndExpand(strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")))
				if item != "" {
					cfg.CrossRepoAllowlist = append(cfg.CrossRepoAllowlist, item)
				}
				continue
			}
			return fmt.Errorf("line %d: unexpected list item %q", lineNo+1, trimmed)
		}

		key, val, ok := strings.Cut(trimmed, ":")
		if !ok {
			return fmt.Errorf("line %d: expected key: value, got %q", lineNo+1, trimmed)
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		inListKey = ""

		// Top-level section header (indent == 0, empty value)
		if indent == 0 && val == "" {
			if strict && !knownConfigSection(key) {
				return fmt.Errorf("line %d (%s): unknown configuration section", lineNo+1, key)
			}
			section = key
			continue
		}
		if indent == 0 {
			section = ""
		}

		fullKey := key
		if section != "" {
			fullKey = section + "." + key
		}
		if strict && !knownConfigField(fullKey) {
			return fmt.Errorf("line %d (%s): unknown configuration key", lineNo+1, fullKey)
		}
		if strict {
			canonical := canonicalConfigField(fullKey)
			if firstLine, exists := seenFields[canonical]; exists {
				return fmt.Errorf("line %d (%s): duplicate configuration key (first set on line %d)", lineNo+1, fullKey, firstLine)
			}
			seenFields[canonical] = lineNo + 1
		}

		if val == "" {
			if strict && !isListConfigField(fullKey) {
				return fmt.Errorf("line %d (%s): empty scalar is not allowed", lineNo+1, fullKey)
			}
			switch fullKey {
			case "agent.default_skills":
				inListKey = fullKey
				if !defaultSkillsCleared {
					cfg.AgentDefaultSkills = nil
					defaultSkillsCleared = true
				}
			case "gitea.repos":
				inListKey = fullKey
				if !giteaReposCleared {
					cfg.GiteaRepos = nil
					giteaReposCleared = true
				}
			case "github.repos":
				inListKey = fullKey
				if !githubReposCleared {
					cfg.GitHubRepos = nil
					githubReposCleared = true
				}
			case "forge.repos":
				inListKey = fullKey
				cfg.ForgeRepos = nil
			case "gitea.cross_repo_allowlist":
				inListKey = fullKey
				if !crossRepoCleared {
					cfg.CrossRepoAllowlist = nil
					crossRepoCleared = true
				}
			}
			continue
		}

		if strict && isListConfigField(fullKey) {
			if len(val) < 2 || val[0] != '[' || val[len(val)-1] != ']' {
				return fmt.Errorf("line %d (%s): expected a list, use inline brackets or block items", lineNo+1, fullKey)
			}
			if unquoteAndExpand(val) == "" {
				return fmt.Errorf("line %d (%s): empty scalar is not allowed", lineNo+1, fullKey)
			}
		} else if strict && strings.HasPrefix(val, "[") {
			return fmt.Errorf("line %d (%s): expected a scalar", lineNo+1, fullKey)
		}
		if strict && unquoteAndExpand(val) == "" {
			return fmt.Errorf("line %d (%s): empty scalar is not allowed", lineNo+1, fullKey)
		}
		if strict {
			if err := validateStrictScalar(val); err != nil {
				return fmt.Errorf("line %d (%s): %w", lineNo+1, fullKey, err)
			}
		}
		if err := applyField(fullKey, val, cfg); err != nil {
			return fmt.Errorf("line %d (%s): %w", lineNo+1, fullKey, err)
		}
		llmBaseSet = llmBaseSet || fullKey == "llm.base_url"
		llmModelSet = llmModelSet || fullKey == "llm.model"
	}
	cfg.applyLLMDefaults(llmBaseSet, llmModelSet)
	return nil
}

func knownConfigSection(section string) bool {
	switch section {
	case "server", "forge", "gitea", "github", "llm", "agent", "sandbox", "ops", "alert", "daemon":
		return true
	default:
		return false
	}
}

func knownConfigField(key string) bool {
	switch key {
	case "forge.provider", "forge.repos", "forge.skip_draft_prs", "forge.ignore_bot_prs", "forge.sticky_summary", "forge.require_collaborator_for_fix",
		"server.listen_addr", "listen_addr", "server.admin_token", "admin_token",
		"gitea.base_url", "gitea.token", "gitea.webhook_secret", "gitea.bot_username", "gitea.repos", "gitea.allow_unsigned_webhooks", "gitea.allow_same_owner_cross_repo", "gitea.cross_repo_allowlist", "gitea.skip_draft_prs", "gitea.ignore_bot_prs", "gitea.sticky_summary", "gitea.require_collaborator_for_fix",
		"github.api_url", "github.base_url", "github.token", "github.app_id", "github.installation_id", "github.app_private_key_path", "github.webhook_secret", "github.bot_username", "github.repos",
		"llm.provider", "llm.base_url", "llm.api_key", "llm.infistar_api_key_file", "llm.stream", "llm.max_output_tokens", "llm.model", "llm.fast_model", "llm.timeout_seconds", "llm.max_retries", "llm.reasoning_effort",
		"agent.job_timeout_seconds", "agent.max_steps", "agent.max_tokens_per_run", "agent.skills_dir", "agent.default_skills", "agent.enable_write", "agent.adversarial_security", "agent.enable_proof_of_bug",
		"sandbox.mode", "sandbox.runtime", "sandbox.image", "sandbox.require_image_digest",
		"ops.telemetry_file", "ops.allow_llm_telemetry_sharing", "alert.webhook_url", "alert.ops_interval_seconds", "alert.ops_queue_age_seconds", "alert.ops_upstream_streak",
		"daemon.data_dir", "daemon.workers", "workers", "daemon.repo_concurrency", "daemon.daily_review_tokens", "daemon.daily_review_seconds", "daemon.queue_size", "daemon.reconcile_interval_seconds", "daemon.update_check_hours", "daemon.log_level", "log_level":
		return true
	default:
		return false
	}
}

func validateStrictScalar(raw string) error {
	value := strings.TrimSpace(raw)
	if strings.HasPrefix(value, "[") {
		if len(value) < 2 || value[len(value)-1] != ']' {
			return errors.New("invalid inline list")
		}
		for _, item := range strings.Split(value[1:len(value)-1], ",") {
			if err := validateQuotedScalar(strings.TrimSpace(item)); err != nil {
				return err
			}
		}
		return nil
	}
	return validateQuotedScalar(value)
}

func validateQuotedScalar(value string) error {
	if value == "" || (value[0] != '"' && value[0] != '\'') {
		return nil
	}
	quote := value[0]
	escaped := false
	for i := 1; i < len(value); i++ {
		if quote == '"' && value[i] == '\\' && !escaped {
			escaped = true
			continue
		}
		if value[i] == quote && !escaped {
			if quote == '\'' && i+1 < len(value) && value[i+1] == '\'' {
				i++
				continue
			}
			if i != len(value)-1 {
				return errors.New("trailing content after quoted scalar")
			}
			return nil
		}
		escaped = false
	}
	return errors.New("unterminated quoted scalar")
}

func isListConfigField(key string) bool {
	switch key {
	case "forge.repos", "gitea.repos", "github.repos", "gitea.cross_repo_allowlist", "agent.default_skills":
		return true
	default:
		return false
	}
}

func canonicalConfigField(key string) string {
	switch key {
	case "listen_addr":
		return "server.listen_addr"
	case "admin_token":
		return "server.admin_token"
	case "data_dir":
		return "daemon.data_dir"
	case "workers":
		return "daemon.workers"
	case "log_level":
		return "daemon.log_level"
	case "github.base_url":
		return "github.api_url"
	case "forge.skip_draft_prs", "gitea.skip_draft_prs":
		return "skip_draft_prs"
	case "forge.ignore_bot_prs", "gitea.ignore_bot_prs":
		return "ignore_bot_prs"
	case "forge.sticky_summary", "gitea.sticky_summary":
		return "sticky_summary"
	case "forge.require_collaborator_for_fix", "gitea.require_collaborator_for_fix":
		return "require_collaborator_for_fix"
	default:
		return key
	}
}

func applyField(fullKey, rawVal string, cfg *Config) error {
	val := unquoteAndExpand(rawVal)
	switch fullKey {
	case "forge.provider":
		cfg.ForgeProvider = val
	case "forge.repos":
		cfg.ForgeRepos = parseInlineList(rawVal)
	case "forge.skip_draft_prs":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return err
		}
		cfg.SkipDraftPRs = b
	case "forge.ignore_bot_prs":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return err
		}
		cfg.IgnoreBotPRs = b
	case "forge.sticky_summary":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return err
		}
		cfg.StickySummary = b
	case "forge.require_collaborator_for_fix":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return err
		}
		cfg.RequireCollaboratorForFix = b
	case "server.listen_addr", "listen_addr":
		cfg.ListenAddr = val
	case "server.admin_token", "admin_token":
		cfg.AdminToken = val
	case "gitea.base_url":
		cfg.GiteaBaseURL = val
	case "gitea.token":
		cfg.GiteaToken = val
	case "gitea.webhook_secret":
		cfg.GiteaWebhookSecret = val
	case "gitea.bot_username":
		cfg.GiteaBotUsername = val
	case "gitea.repos":
		cfg.GiteaRepos = parseInlineList(rawVal)
	case "gitea.allow_unsigned_webhooks":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return err
		}
		cfg.AllowUnsignedWebhooks = b
	case "gitea.allow_same_owner_cross_repo":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return err
		}
		cfg.AllowSameOwnerCrossRepo = b
	case "gitea.cross_repo_allowlist":
		cfg.CrossRepoAllowlist = parseInlineList(rawVal)
	case "gitea.skip_draft_prs":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return err
		}
		cfg.SkipDraftPRs = b
	case "gitea.ignore_bot_prs":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return err
		}
		cfg.IgnoreBotPRs = b
	case "gitea.sticky_summary":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return err
		}
		cfg.StickySummary = b
	case "gitea.require_collaborator_for_fix":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return err
		}
		cfg.RequireCollaboratorForFix = b
	case "github.api_url", "github.base_url":
		cfg.GitHubBaseURL = val
	case "github.token":
		cfg.GitHubToken = val
	case "github.app_id":
		n, err := strconv.ParseInt(val, 10, 64)
		if err != nil {
			return err
		}
		cfg.GitHubAppID = n
	case "github.installation_id":
		n, err := strconv.ParseInt(val, 10, 64)
		if err != nil {
			return err
		}
		cfg.GitHubInstallationID = n
	case "github.app_private_key_path":
		cfg.GitHubAppPrivateKeyPath = val
	case "github.webhook_secret":
		cfg.GitHubWebhookSecret = val
	case "github.bot_username":
		cfg.GitHubBotUsername = val
	case "github.repos":
		cfg.GitHubRepos = parseInlineList(rawVal)
	case "llm.provider":
		cfg.LLMProvider = strings.ToLower(strings.TrimSpace(val))
	case "llm.base_url":
		cfg.LLMBaseURL = val
	case "llm.api_key":
		cfg.LLMAPIKey = val
	case "llm.infistar_api_key_file":
		cfg.infistarKeyFile = val
	case "llm.stream":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return errors.New("expected a boolean")
		}
		cfg.LLMStream = b
	case "llm.max_output_tokens":
		n, err := strconv.Atoi(val)
		if err != nil || n < 0 || n > 1_000_000 {
			return errors.New("expected an integer between 0 and 1000000")
		}
		cfg.LLMMaxOutputTokens = n
	case "llm.model":
		cfg.LLMModel = val
	case "llm.fast_model":
		cfg.LLMFastModel = val
	case "llm.timeout_seconds":
		n, err := strconv.ParseInt(val, 10, 64)
		if err != nil || n <= 0 || n > maxReconcileIntervalSeconds {
			return fmt.Errorf("llm.timeout_seconds must be an integer between 1 and %d", maxReconcileIntervalSeconds)
		}
		cfg.LLMTimeout = time.Duration(n) * time.Second
	case "llm.max_retries":
		n, err := strconv.Atoi(val)
		if err != nil {
			return errors.New("expected an integer retry count")
		}
		cfg.LLMMaxRetries = n
	case "llm.reasoning_effort":
		cfg.LLMReasoningEffort = strings.ToLower(val)
	case "agent.job_timeout_seconds":
		n, err := strconv.Atoi(val)
		if err != nil {
			return err
		}
		cfg.AgentJobTimeout = time.Duration(n) * time.Second
	case "agent.max_steps":
		n, err := strconv.Atoi(val)
		if err != nil {
			return err
		}
		cfg.AgentMaxSteps = n
	case "agent.max_tokens_per_run":
		n, err := strconv.Atoi(val)
		if err != nil {
			return err
		}
		cfg.AgentMaxTokens = n
	case "agent.skills_dir":
		cfg.AgentSkillsDir = val
	case "agent.default_skills":
		cfg.AgentDefaultSkills = parseInlineList(rawVal)
	case "agent.enable_write":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return err
		}
		cfg.AgentEnableWrite = b
	case "agent.adversarial_security":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return err
		}
		cfg.AgentAdversarialSecurity = b
	case "agent.enable_proof_of_bug":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return err
		}
		cfg.AgentEnableProofOfBug = b
	case "sandbox.mode":
		cfg.SandboxMode = strings.ToLower(val)
	case "sandbox.runtime":
		cfg.SandboxRuntime = strings.ToLower(val)
	case "sandbox.image":
		cfg.SandboxImage = val
	case "sandbox.require_image_digest":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return err
		}
		cfg.SandboxRequireImageDigest = b
	case "ops.telemetry_file":
		cfg.OpsTelemetryPath = val
	case "ops.allow_llm_telemetry_sharing":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return err
		}
		cfg.AllowLLMTelemetrySharing = b
	case "alert.webhook_url":
		cfg.AlertWebhookURL = val
	case "daemon.data_dir", "data_dir":
		cfg.DataDir = val
	case "daemon.workers", "workers":
		n, err := strconv.Atoi(val)
		if err != nil {
			return err
		}
		cfg.Workers = n
	case "daemon.repo_concurrency", "daemon.daily_review_tokens", "daemon.daily_review_seconds",
		"alert.ops_interval_seconds", "alert.ops_queue_age_seconds", "alert.ops_upstream_streak":
		n, err := strconv.ParseInt(val, 10, 64)
		if err != nil {
			return err
		}
		if n < 0 || n > 1_000_000_000 {
			return fmt.Errorf("%s must be between 0 and 1000000000", fullKey)
		}
		switch fullKey {
		case "daemon.repo_concurrency":
			if n > 10000 {
				return fmt.Errorf("%s must be at most 10000", fullKey)
			}
			cfg.RepoConcurrency = int(n)
		case "daemon.daily_review_tokens":
			cfg.DailyReviewTokens = n
		case "daemon.daily_review_seconds":
			cfg.DailyReviewTime = time.Duration(n) * time.Second
		case "alert.ops_interval_seconds":
			cfg.OpsAlertInterval = time.Duration(n) * time.Second
		case "alert.ops_queue_age_seconds":
			cfg.OpsAlertQueueAge = time.Duration(n) * time.Second
		case "alert.ops_upstream_streak":
			cfg.OpsAlertUpstreamStreak = n
		}
	case "daemon.queue_size":
		n, err := strconv.Atoi(val)
		if err != nil {
			return err
		}
		cfg.QueueSize = n
	case "daemon.reconcile_interval_seconds":
		n, err := strconv.ParseInt(val, 10, 64)
		if err != nil {
			return err
		}
		if n < 0 || n > maxReconcileIntervalSeconds {
			return fmt.Errorf("%s must be between 0 and %d seconds", fullKey, maxReconcileIntervalSeconds)
		}
		cfg.ReconcileInterval = time.Duration(n) * time.Second
	case "daemon.update_check_hours":
		n, err := strconv.Atoi(val)
		if err != nil {
			return err
		}
		if n < 0 || n > 24*365 {
			return fmt.Errorf("daemon.update_check_hours must be between 0 and %d", 24*365)
		}
		cfg.UpdateCheckInterval = time.Duration(n) * time.Hour
	case "daemon.log_level", "log_level":
		cfg.LogLevel = val
	}
	return nil
}

func parseInlineList(raw string) []string {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimPrefix(raw, "[")
	raw = strings.TrimSuffix(raw, "]")
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := unquoteAndExpand(strings.TrimSpace(p)); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func unquoteAndExpand(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			s = s[1 : len(s)-1]
		}
	}
	return expandEnvBraced(s)
}

// expandEnvBraced expands only ${VAR} placeholders, leaving literal $ characters intact.
func expandEnvBraced(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if i+2 < len(s) && s[i] == '$' && s[i+1] == '{' {
			if end := strings.IndexByte(s[i+2:], '}'); end != -1 {
				name := s[i+2 : i+2+end]
				b.WriteString(os.Getenv(name))
				i = i + 2 + end + 1
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func stripComment(line string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '"' && !inSingle {
			inDouble = !inDouble
		} else if c == '#' && !inSingle && !inDouble {
			if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' {
				return line[:i]
			}
		}
	}
	return line
}

func countLeadingSpaces(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' {
			n++
		} else if s[i] == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}
