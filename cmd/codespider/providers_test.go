package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/config"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/llm"
)

const testInfistarKey = "infistar-test-key-must-not-print"

type providerTestClient struct {
	models func(context.Context) ([]string, error)
	chat   func(context.Context, []llm.Message, []llm.ToolDefinition, llm.ChatOptions) (llm.ChatResponse, error)
}

func (c providerTestClient) Models(ctx context.Context) ([]string, error) {
	return c.models(ctx)
}

func (c providerTestClient) ChatWithOptions(ctx context.Context, messages []llm.Message, tools []llm.ToolDefinition, options llm.ChatOptions) (llm.ChatResponse, error) {
	return c.chat(ctx, messages, tools, options)
}

func noInfistarClient(t *testing.T) infistarProviderOpener {
	t.Helper()
	return func(config.Config, string, llm.InfistarOptions) (infistarProviderClient, error) {
		t.Fatal("unexpected Infistar client open")
		return nil, nil
	}
}

func infistarTestYAML(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "codespider.yaml")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestProvidersLocalHelpAndUnsafeArguments(t *testing.T) {
	var out, stderr bytes.Buffer
	open := noInfistarClient(t)
	if code := runProviders(context.Background(), nil, &out, &stderr, open); code != 0 || !strings.Contains(out.String(), "OpenAI-compatible") || !strings.Contains(out.String(), llm.InfistarName) {
		t.Fatalf("provider list: code=%d stdout=%q stderr=%q", code, &out, &stderr)
	}
	out.Reset()
	if code := runProviders(context.Background(), []string{"infistar"}, &out, &stderr, open); code != 0 {
		t.Fatalf("Infistar help: code=%d stderr=%q", code, &stderr)
	}
	for _, want := range []string{llm.InfistarURL, llm.InfistarChinaURL, llm.InfistarReferralURL, llm.InfistarKeyEnv, "Optional referral", "Token Management", "Model Square"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("Infistar help missing %q in %q", want, &out)
		}
	}
	for _, args := range [][]string{
		{testInfistarKey},
		{"infistar", testInfistarKey},
		{"infistar", "models", "-unexpected=" + testInfistarKey},
		{"infistar", "models", testInfistarKey},
		{"infistar", "check"},
		{"infistar", "probe", "-model", "  "},
		{"infistar", "probe", "-model", "m", "-stream", "-json-mode"},
	} {
		stderr.Reset()
		if code := runProviders(context.Background(), args, io.Discard, &stderr, open); code != 2 || strings.Contains(stderr.String(), testInfistarKey) {
			t.Errorf("invalid arguments: code=%d stderr=%q", code, &stderr)
		}
	}
}

func TestProvidersInfistarModelsUseEnvironmentAndPreserveIDs(t *testing.T) {
	t.Setenv(llm.InfistarKeyEnv, testInfistarKey)
	t.Setenv("CODESPIDER_CONFIG_PATH", filepath.Join(t.TempDir(), "missing.yaml"))
	var out, stderr bytes.Buffer
	open := func(cfg config.Config, model string, options llm.InfistarOptions) (infistarProviderClient, error) {
		if cfg.LLMBaseURL != llm.InfistarURL || cfg.LLMAPIKey != testInfistarKey || model != "" || options.Stream {
			t.Fatal("catalog did not use the international base and environment key without a model")
		}
		return providerTestClient{models: func(context.Context) ([]string, error) {
			return []string{"qwen/alpha", "OpenAI/model:v2", "zzz"}, nil
		}}, nil
	}
	code := runProviders(context.Background(), []string{"infistar", "models"}, &out, &stderr, open)
	if code != 0 || out.String() != "OpenAI/model:v2\nqwen/alpha\nzzz\n" || !strings.Contains(stderr.String(), "only lists IDs") {
		t.Fatalf("catalog: code=%d stdout=%q stderr=%q", code, &out, &stderr)
	}
}

func TestProvidersInfistarModelsBootstrapFromRegionalSecretFile(t *testing.T) {
	t.Setenv(llm.InfistarKeyEnv, "must-not-override-key-file")
	secret := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(secret, []byte(testInfistarKey+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	path := infistarTestYAML(t, "llm:\n  provider: infistar\n  base_url: "+llm.InfistarChinaURL+"\n  infistar_api_key_file: "+secret+"\n")
	var out, stderr bytes.Buffer
	open := func(cfg config.Config, model string, _ llm.InfistarOptions) (infistarProviderClient, error) {
		if cfg.LLMBaseURL != llm.InfistarChinaURL || cfg.LLMAPIKey != testInfistarKey || model != "" {
			t.Fatal("catalog did not use the configured regional endpoint and secret file")
		}
		return providerTestClient{models: func(context.Context) ([]string, error) { return []string{"org/exact-model"}, nil }}, nil
	}
	if code := runProviders(context.Background(), []string{"infistar", "models", "-f", path}, &out, &stderr, open); code != 0 || out.String() != "org/exact-model\n" {
		t.Fatalf("regional bootstrap: code=%d stdout=%q stderr=%q", code, &out, &stderr)
	}
}

func TestProvidersInfistarDoesNotExposeSecrets(t *testing.T) {
	t.Setenv(llm.InfistarKeyEnv, "")
	var stderr bytes.Buffer
	if code := runProviders(context.Background(), []string{"infistar", "models"}, io.Discard, &stderr, noInfistarClient(t)); code != 1 || !strings.Contains(stderr.String(), llm.InfistarKeyEnv) {
		t.Fatalf("missing key: code=%d stderr=%q", code, &stderr)
	}
	path := infistarTestYAML(t, "llm:\n  provider: infistar\n  api_key: "+testInfistarKey+"\n")
	stderr.Reset()
	if code := runProviders(context.Background(), []string{"infistar", "models", "-f", path}, io.Discard, &stderr, noInfistarClient(t)); code != 1 || strings.Contains(stderr.String(), testInfistarKey) {
		t.Fatalf("disallowed inline key: code=%d stderr=%q", code, &stderr)
	}
	t.Setenv(llm.InfistarKeyEnv, testInfistarKey)
	for _, tc := range []struct {
		name string
		ids  []string
		err  error
		want string
	}{
		{name: "HTTP error", err: fmt.Errorf("upstream echoed %s: %w", testInfistarKey, &llm.InfistarHTTPError{StatusCode: http.StatusUnauthorized}), want: "HTTP 401"},
		{name: "terminal escape", ids: []string{"first", "a\x1b[31m"}, want: "unsafe model ID"},
		{name: "echoed key", ids: []string{"first", testInfistarKey}, want: "unsafe model ID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, stderr bytes.Buffer
			open := func(config.Config, string, llm.InfistarOptions) (infistarProviderClient, error) {
				return providerTestClient{models: func(context.Context) ([]string, error) { return tc.ids, tc.err }}, nil
			}
			if code := runProviders(context.Background(), []string{"infistar", "models"}, &out, &stderr, open); code != 1 || out.Len() != 0 || !strings.Contains(stderr.String(), tc.want) || strings.Contains(stderr.String(), testInfistarKey) {
				t.Fatalf("unsafe catalog result: code=%d stdout=%q stderr=%q", code, &out, &stderr)
			}
		})
	}
}

func TestProvidersInfistarCheckSeparatesCatalogAndCapabilities(t *testing.T) {
	t.Setenv(llm.InfistarKeyEnv, testInfistarKey)
	path := infistarTestYAML(t, "llm:\n  provider: infistar\n  model: org/Primary:1\n  fast_model: org/Fast:2\n  stream: true\n  max_output_tokens: 640\n  reasoning_effort: low\n")
	for _, tc := range []struct {
		fast string
		code int
	}{
		{fast: "org/Fast:2", code: 0},
		{fast: "org/fast:2", code: 1},
	} {
		t.Run(tc.fast, func(t *testing.T) {
			var out, stderr bytes.Buffer
			calls := 0
			open := func(config.Config, string, llm.InfistarOptions) (infistarProviderClient, error) {
				return providerTestClient{models: func(context.Context) ([]string, error) {
					calls++
					return []string{"org/Primary:1", tc.fast}, nil
				}}, nil
			}
			code := runProviders(context.Background(), []string{"infistar", "check", "-f", path}, &out, &stderr, open)
			if code != tc.code || calls != 1 {
				t.Fatalf("check: code=%d catalog calls=%d stdout=%q stderr=%q", code, calls, &out, &stderr)
			}
			for _, want := range []string{`OK primary model: "org/Primary:1" is listed`, "not verified by the catalog", "Streaming: true", "Output token limit: 640", "Reasoning effort: low"} {
				if !strings.Contains(out.String(), want) {
					t.Errorf("check output missing %q in %q", want, &out)
				}
			}
			if tc.code == 1 && !strings.Contains(stderr.String(), `"org/Fast:2" not listed`) {
				t.Errorf("missing exact fast ID was not reported: %q", &stderr)
			}
		})
	}
}

func TestProvidersInfistarProbeOnlyPrintsAvailableMetadata(t *testing.T) {
	t.Setenv(llm.InfistarKeyEnv, testInfistarKey)
	const responseText = "probe-response-must-not-print"
	path := infistarTestYAML(t, "llm:\n  provider: infistar\n  base_url: "+llm.InfistarChinaURL+"\n  stream: true\n  max_output_tokens: 16\n")
	cached := 0
	for _, tc := range []struct {
		name, mode string
		content    string
		want       string
		valid      bool
		regional   bool
		noThinking bool
		usage      string
	}{
		{name: "plain", content: responseText, want: "received text", valid: true},
		{name: "stream", mode: "-stream", content: responseText, want: "received streamed text", valid: true, usage: "complete"},
		{name: "partial usage", content: responseText, want: "received text", valid: true, usage: "partial"},
		{name: "JSON object", mode: "-json-mode", content: " {\"status\":\"" + responseText + "\"} \n", want: "received a valid JSON object", valid: true, regional: true},
		{name: "JSON object without thinking", mode: "-json-mode", content: `{"ready":true}`, want: "received a valid JSON object", valid: true, noThinking: true},
		{name: "JSON array", mode: "-json-mode", content: `["` + responseText + `"]`, want: "not a valid JSON object"},
		{name: "JSON trailing", mode: "-json-mode", content: "{} " + responseText, want: "not a valid JSON object"},
		{name: "empty", content: " \n", want: "no text received"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, stderr bytes.Buffer
			var prompts []string
			calls := 0
			open := func(cfg config.Config, model string, options llm.InfistarOptions) (infistarProviderClient, error) {
				wantBase, wantLimit := llm.InfistarURL, 32
				if tc.regional {
					wantBase, wantLimit = llm.InfistarChinaURL, 16
				}
				if cfg.LLMBaseURL != wantBase || model != "org/model:tag" || options.MaxTokens != wantLimit || options.Stream != (tc.mode == "-stream") {
					t.Fatalf("unexpected probe parameters: model=%q options=%+v", model, options)
				}
				return providerTestClient{chat: func(ctx context.Context, messages []llm.Message, tools []llm.ToolDefinition, options llm.ChatOptions) (llm.ChatResponse, error) {
					calls++
					if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > 30*time.Second || len(tools) != 0 || len(messages) == 0 ||
						options.JSONMode != (tc.mode == "-json-mode") || options.DisableThinking != tc.noThinking {
						t.Fatal("probe must have a bounded context, synthetic messages, no tools and the selected output mode")
					}
					for _, message := range messages {
						prompts = append(prompts, message.Content)
					}
					resp := llm.ChatResponse{Message: llm.Message{Content: tc.content}}
					switch tc.usage {
					case "complete":
						resp.UsageReported = true
						resp.PromptTokensReported, resp.CompletionTokensReported, resp.TotalTokensReported = true, true, true
						resp.Usage = llm.Usage{PromptTokens: 5, CompletionTokens: 7, TotalTokens: 12, PromptTokensDetails: &llm.PromptTokensDetails{CachedTokens: &cached}}
						resp.Duration = 3 * time.Second
						resp.TimeToFirstToken = 120 * time.Millisecond
					case "partial":
						resp.UsageReported = true
						resp.TotalTokensReported = true
						resp.Usage.PromptTokensDetails = &llm.PromptTokensDetails{CachedTokens: &cached}
					}
					return resp, nil
				}}, nil
			}
			args := []string{"infistar", "probe", "-model", "org/model:tag"}
			if tc.mode != "" {
				args = append(args, tc.mode)
			}
			if tc.regional {
				args = append(args, "-f", path)
			}
			if tc.noThinking {
				args = append(args, "-no-thinking")
			}
			code := runProviders(context.Background(), args, &out, &stderr, open)
			combined := out.String() + stderr.String()
			if (code == 0) != tc.valid || calls != 1 || !strings.Contains(combined, tc.want) || len(prompts) == 0 || strings.Contains(combined, responseText) {
				t.Fatalf("probe result: code=%d calls=%d stdout=%q stderr=%q", code, calls, &out, &stderr)
			}
			for _, prompt := range prompts {
				if strings.Contains(combined, prompt) {
					t.Errorf("probe printed the synthetic prompt: %q", combined)
				}
			}
			for _, metric := range []struct {
				label, complete, partial string
			}{
				{"Prompt tokens: ", "5", ""},
				{"Completion tokens: ", "7", ""},
				{"Total tokens: ", "12", "0"},
				{"Cached prompt tokens: ", "0", "0"},
				{"Time to first token (TTFT): ", "120ms", ""},
				{"Duration: ", "3s", ""},
			} {
				var want string
				switch tc.usage {
				case "complete":
					want = metric.complete
				case "partial":
					want = metric.partial
				}
				if want == "" && strings.Contains(combined, metric.label) {
					t.Errorf("probe reported unavailable %q: %q", metric.label, combined)
				}
				if want != "" && !strings.Contains(combined, metric.label+want+"\n") {
					t.Errorf("probe omitted %q: %q", metric.label+want, combined)
				}
			}
		})
	}
}

func TestProvidersInfistarProbeCancellationAndSafeFailure(t *testing.T) {
	t.Setenv(llm.InfistarKeyEnv, testInfistarKey)
	for _, tc := range []struct {
		name string
		err  error
		code int
		want string
	}{
		{name: "interrupt", err: context.Canceled, code: 130, want: "canceled"},
		{name: "upstream failure", err: errors.New("body with " + testInfistarKey), code: 1, want: "request failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var out, stderr bytes.Buffer
			calls := 0
			open := func(config.Config, string, llm.InfistarOptions) (infistarProviderClient, error) {
				return providerTestClient{chat: func(ctx context.Context, _ []llm.Message, _ []llm.ToolDefinition, _ llm.ChatOptions) (llm.ChatResponse, error) {
					calls++
					if tc.err == context.Canceled {
						cancel()
						return llm.ChatResponse{}, ctx.Err()
					}
					return llm.ChatResponse{}, tc.err
				}}, nil
			}
			if code := runProviders(ctx, []string{"infistar", "probe", "-model", "m"}, &out, &stderr, open); code != tc.code || calls != 1 || out.Len() != 0 || !strings.Contains(stderr.String(), tc.want) || strings.Contains(stderr.String(), testInfistarKey) {
				t.Fatalf("failed probe: code=%d calls=%d stdout=%q stderr=%q", code, calls, &out, &stderr)
			}
		})
	}
}
