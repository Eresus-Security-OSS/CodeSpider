package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/llm"
)

func TestInfistarConfiguration(t *testing.T) {
	const key = "native-fixture-key"
	t.Setenv(llm.InfistarKeyEnv, key)
	path := writeInfistarConfig(t, "  stream: true\n  max_output_tokens: 256\n  model: fixture-chat\n  fast_model: fixture-fast\n")
	cfg, err := LoadStrictFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LLMBaseURL != llm.InfistarURL || cfg.LLMAPIKey != key || !cfg.LLMStream || cfg.LLMMaxOutputTokens != 256 {
		t.Fatal("native endpoint, credential or model settings not resolved")
	}
	client, err := cfg.NewLLMClient()
	if err != nil || client.Model() != "fixture-chat" {
		t.Fatalf("factory did not select Infistar model: %v", err)
	}
	bootstrap := writeInfistarConfig(t, "  base_url: https://infistar.cc/v1\n")
	regional, err := LoadLLMFromFile(bootstrap)
	if err != nil || regional.LLMModel != "" || regional.LLMBaseURL != llm.InfistarChinaURL {
		t.Fatalf("regional discovery bootstrap failed: %v", err)
	}
	if _, err := LoadFromFile(bootstrap); err == nil || !strings.Contains(err.Error(), "llm.model is required") {
		t.Fatalf("review daemon must require an explicit model: %v", err)
	}
}

func TestInfistarConfigurationRejectsUnsafeInputs(t *testing.T) {
	const key = "native-fixture-key"
	t.Setenv(llm.InfistarKeyEnv, key)
	for _, tc := range []struct{ name, fields, message string }{
		{"unknown hostname", "  base_url: https://infistar.ai.example.test/v1\n", "Infistar"},
		{"embedded credentials", "  base_url: https://" + key + "@infistar.ai/v1\n", "Infistar"},
		{"HTTP", "  base_url: http://infistar.ai/v1\n", "Infistar"},
		{"legacy endpoint", "  base_url: https://coneverse.com/v1\n", "Infistar"},
		{"literal secret", "  api_key: " + key + "\n", "remove llm.api_key"},
		{"secret as model", "  fast_model: ${INFISTAR_API_KEY}\n", "must contain model IDs"},
		{"secret in settings parse error", "  reasoning_effort: ${INFISTAR_API_KEY}\n", "llm.reasoning_effort"},
		{"timeout", "  timeout_seconds: 901\n", "between 1 and 900"},
		{"retry budget", "  max_retries: 9\n", "at most 8"},
		{"output budget", "  max_output_tokens: -1\n", "between 0 and 1000000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadFromFile(writeInfistarConfig(t, "  model: fixture-chat\n"+tc.fields))
			if err == nil || !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("expected safe error containing %q", tc.message)
			}
			if strings.Contains(err.Error(), key) {
				t.Fatal("credential appeared in a configuration error")
			}
		})
	}
	t.Setenv(llm.InfistarKeyEnv, "")
	if _, err := LoadLLMFromFile(writeInfistarConfig(t, "")); err == nil || !strings.Contains(err.Error(), "API key is missing") {
		t.Fatal("missing Infistar credential did not fail discovery configuration")
	}
}

func TestInfistarPrivateSecretFile(t *testing.T) {
	t.Setenv(llm.InfistarKeyEnv, "env-fixture-key")
	path := filepath.Join(t.TempDir(), "infistar.key")
	if err := os.WriteFile(path, []byte("file-fixture-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	yaml := writeInfistarConfig(t, "  model: fixture-chat\n  infistar_api_key_file: "+path+"\n")
	cfg, err := LoadFromFile(yaml)
	if err != nil || cfg.LLMAPIKey != "file-fixture-key" {
		t.Fatal("private file must override the environment")
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFromFile(yaml); err == nil || !strings.Contains(err.Error(), "private regular file") || strings.Contains(err.Error(), path) {
		t.Fatal("public key file was accepted or its path was exposed")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Repeat("x", 4097)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFromFile(yaml); err == nil || !strings.Contains(err.Error(), "4096 bytes") {
		t.Fatal("oversized key file was not rejected")
	}
}

func writeInfistarConfig(t *testing.T, llmFields string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "codespider.yaml")
	data := "gitea:\n  base_url: https://forge.invalid\n  token: forge-fixture\nllm:\n  provider: infistar\n" + llmFields
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
