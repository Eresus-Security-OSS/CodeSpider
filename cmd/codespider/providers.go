package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/config"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/llm"
)

const (
	infistarCatalogNote = "The catalog only lists IDs for this key and group. It does not verify Chat Completions, streaming, tool calling, JSON mode, reasoning, or cache support. Check Model Square: https://infistar.ai/pricing"
	infistarProbeTokens = 32
)

type infistarProviderClient interface {
	Models(context.Context) ([]string, error)
	ChatWithOptions(context.Context, []llm.Message, []llm.ToolDefinition, llm.ChatOptions) (llm.ChatResponse, error)
}

type infistarProviderOpener func(config.Config, string, llm.InfistarOptions) (infistarProviderClient, error)

func runProvidersCLI(args []string, out, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return runProviders(ctx, args, out, stderr, func(cfg config.Config, model string, options llm.InfistarOptions) (infistarProviderClient, error) {
		client, err := llm.NewInfistarClient(cfg.LLMBaseURL, cfg.LLMAPIKey, model, cfg.LLMTimeout, options)
		if err != nil {
			return nil, err
		}
		return client.WithRetry(0, 0), nil
	})
}

func runProviders(ctx context.Context, args []string, out, stderr io.Writer, open infistarProviderOpener) int {
	if len(args) == 0 || providersHelp(args) {
		fmt.Fprintf(out, "OpenAI-compatible (%s, default): configure a base URL and model\n", config.LLMProviderCompatible)
		fmt.Fprintf(out, "%s (%s): run codespider providers infistar for setup\n", llm.InfistarName, llm.InfistarID)
		return 0
	}
	if args[0] != llm.InfistarID {
		fmt.Fprintln(stderr, "Usage: codespider providers [infistar]")
		return 2
	}
	if len(args) == 1 || providersHelp(args[1:]) {
		fmt.Fprintf(out, "%s\nInternational API: %s\nMainland China API: %s\n", llm.InfistarName, llm.InfistarURL, llm.InfistarChinaURL)
		fmt.Fprintln(out, "Sign up without a referral: https://infistar.ai/register")
		fmt.Fprintf(out, "Optional referral signup link (the referrer may receive a benefit): %s\n", llm.InfistarReferralURL)
		fmt.Fprintf(out, "Create a key in Console > Token Management > Add Token. Set %s or use llm.infistar_api_key_file in a config passed with -f.\n", llm.InfistarKeyEnv)
		fmt.Fprintln(out, infistarCatalogNote)
		fmt.Fprintln(out, "Setup guides: docs/infistar.md and docs/infistar.tr.md.")
		fmt.Fprintln(out)
		fmt.Fprintln(out, "Usage:")
		for _, command := range []string{"models", "check", "probe"} {
			fmt.Fprintln(out, " ", infistarProviderUsage(command))
		}
		return 0
	}

	command := args[1]
	usage := infistarProviderUsage(command)
	if usage == "" {
		fmt.Fprintln(stderr, "Infistar commands: models, check, probe. Run codespider providers infistar for help.")
		return 2
	}
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	// The flag package may include raw arguments in errors; never echo them.
	fs.SetOutput(io.Discard)
	path := fs.String("f", "", "Infistar YAML configuration file")
	var model string
	var stream, jsonMode, noThinking bool
	if command == "probe" {
		fs.StringVar(&model, "model", "", "Exact model ID")
		fs.BoolVar(&stream, "stream", false, "Request streaming output")
		fs.BoolVar(&jsonMode, "json-mode", false, "Require a valid JSON object")
		fs.BoolVar(&noThinking, "no-thinking", false, "Disable thinking on a model route that supports this option")
	}
	parseErr := fs.Parse(args[2:])
	if errors.Is(parseErr, flag.ErrHelp) {
		fmt.Fprintln(out, "Usage:", usage)
		if command == "probe" {
			fmt.Fprintln(out, "Makes one synthetic inference request (may consume credit). No repository data is sent.")
			fmt.Fprintln(out, "Use -no-thinking only on routes that support the DeepSeek thinking toggle.")
		}
		return 0
	}
	if parseErr != nil || fs.NArg() != 0 || (command == "check" && *path == "") ||
		(command == "probe" && (strings.TrimSpace(model) == "" || (stream && jsonMode))) {
		fmt.Fprintln(stderr, "Usage:", usage)
		return 2
	}

	var cfg config.Config
	if *path == "" {
		cfg.LLMBaseURL = llm.InfistarURL
		cfg.LLMAPIKey = strings.TrimSpace(os.Getenv(llm.InfistarKeyEnv))
	} else {
		var err error
		cfg, err = config.LoadLLMFromFile(*path)
		if err != nil {
			fmt.Fprintf(stderr, "Infistar: could not read or validate the LLM config; check llm.provider, llm.base_url, model settings, and %s or llm.infistar_api_key_file.\n", llm.InfistarKeyEnv)
			return 1
		}
		if cfg.LLMProvider != llm.InfistarID {
			fmt.Fprintln(stderr, "Infistar: set llm.provider to infistar in the supplied config.")
			return 1
		}
	}
	if cfg.LLMAPIKey == "" {
		fmt.Fprintf(stderr, "Infistar: no API key; set %s or pass -f with llm.infistar_api_key_file.\n", llm.InfistarKeyEnv)
		return 1
	}
	if command == "check" && cfg.LLMModel == "" {
		fmt.Fprintln(stderr, "Infistar: set llm.model before running check.")
		return 1
	}

	var options llm.InfistarOptions
	if command == "probe" {
		options = llm.InfistarOptions{Stream: stream, MaxTokens: infistarProbeTokens}
		if cfg.LLMMaxOutputTokens > 0 && cfg.LLMMaxOutputTokens < options.MaxTokens {
			options.MaxTokens = cfg.LLMMaxOutputTokens
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
	}
	client, err := open(cfg, model, options)
	if err != nil {
		fmt.Fprintf(stderr, "Infistar: could not open client; check the official API base and %s or llm.infistar_api_key_file.\n", llm.InfistarKeyEnv)
		return 1
	}
	if command == "probe" {
		return probeInfistar(ctx, client, stream, llm.ChatOptions{JSONMode: jsonMode, DisableThinking: noThinking}, out, stderr)
	}

	ids, err := client.Models(ctx)
	if err != nil {
		return reportInfistarFailure(stderr, command, err)
	}
	if command == "check" {
		return checkInfistarModels(cfg, ids, out, stderr)
	}
	for _, id := range ids {
		if !canPrintInfistarValue(id, cfg.LLMAPIKey) {
			fmt.Fprintln(stderr, "Infistar models: catalog contains an unsafe model ID; no IDs printed.")
			return 1
		}
	}
	slices.Sort(ids)
	for _, id := range ids {
		fmt.Fprintln(out, id)
	}
	if len(ids) == 0 {
		fmt.Fprintln(stderr, "Infistar models: no models listed for this key and group.")
	}
	fmt.Fprintln(stderr, infistarCatalogNote)
	return 0
}

func providersHelp(args []string) bool {
	return len(args) == 1 && (args[0] == "-h" || args[0] == "--help" || args[0] == "-help" || args[0] == "help")
}

func infistarProviderUsage(command string) string {
	const prefix = "codespider providers infistar "
	switch command {
	case "models":
		return prefix + "models [-f path]"
	case "check":
		return prefix + "check -f path"
	case "probe":
		return prefix + "probe -model ID [-stream|-json-mode] [-no-thinking] [-f path]"
	default:
		return ""
	}
}

func canPrintInfistarValue(value, key string) bool {
	return !strings.Contains(value, key) && strings.IndexFunc(value, func(r rune) bool { return !unicode.IsPrint(r) }) == -1
}

func checkInfistarModels(cfg config.Config, ids []string, out, stderr io.Writer) int {
	status := 0
	for _, model := range []struct{ role, id string }{{"primary", cfg.LLMModel}, {"fast", cfg.LLMFastModel}} {
		if model.id == "" {
			fmt.Fprintln(out, "Fast model: not configured")
			continue
		}
		if slices.Contains(ids, model.id) {
			fmt.Fprintf(out, "OK %s model: %q is listed\n", model.role, model.id)
		} else {
			fmt.Fprintf(stderr, "FAIL %s model: %q not listed for this key and group\n", model.role, model.id)
			status = 1
		}
	}
	fmt.Fprintln(out, "Configured options (not verified by the catalog):")
	fmt.Fprintf(out, "  Streaming: %t\n", cfg.LLMStream)
	if cfg.LLMMaxOutputTokens > 0 {
		fmt.Fprintf(out, "  Output token limit: %d\n", cfg.LLMMaxOutputTokens)
	} else {
		fmt.Fprintln(out, "  Output token limit: provider default")
	}
	switch {
	case cfg.LLMReasoningEffort == "":
		fmt.Fprintln(out, "  Reasoning effort: not set")
	case canPrintInfistarValue(cfg.LLMReasoningEffort, cfg.LLMAPIKey):
		fmt.Fprintf(out, "  Reasoning effort: %s\n", cfg.LLMReasoningEffort)
	default:
		fmt.Fprintln(out, "  Reasoning effort: set")
	}
	fmt.Fprintln(out, infistarCatalogNote)
	return status
}

func probeInfistar(ctx context.Context, client infistarProviderClient, stream bool, options llm.ChatOptions, out, stderr io.Writer) int {
	content := "Reply with the word ready."
	if options.JSONMode {
		content = `Return exactly this JSON object and no other text: {"ready":true}`
	}
	resp, err := client.ChatWithOptions(ctx, []llm.Message{{Role: "user", Content: content}}, nil, options)
	if err != nil {
		return reportInfistarFailure(stderr, "probe", err)
	}

	text := strings.TrimSpace(resp.Message.Content)
	code := 0
	switch {
	case options.JSONMode && (!strings.HasPrefix(text, "{") || !json.Valid([]byte(resp.Message.Content))):
		fmt.Fprintln(stderr, "Infistar probe: response was not a valid JSON object.")
		code = 1
	case text == "":
		fmt.Fprintln(stderr, "Infistar probe: no text received.")
		code = 1
	case options.JSONMode:
		fmt.Fprintln(out, "OK Infistar probe: received a valid JSON object")
	case stream:
		fmt.Fprintln(out, "OK Infistar probe: received streamed text")
	default:
		fmt.Fprintln(out, "OK Infistar probe: received text")
	}
	if resp.Duration > 0 {
		fmt.Fprintf(out, "Duration: %s\n", resp.Duration)
	}
	if resp.TimeToFirstToken > 0 {
		fmt.Fprintf(out, "Time to first token (TTFT): %s\n", resp.TimeToFirstToken)
	}
	if resp.PromptTokensReported {
		fmt.Fprintf(out, "Prompt tokens: %d\n", resp.Usage.PromptTokens)
	}
	if resp.CompletionTokensReported {
		fmt.Fprintf(out, "Completion tokens: %d\n", resp.Usage.CompletionTokens)
	}
	if resp.TotalTokensReported {
		fmt.Fprintf(out, "Total tokens: %d\n", resp.Usage.TotalTokens)
	}
	if details := resp.Usage.PromptTokensDetails; details != nil && details.CachedTokens != nil {
		fmt.Fprintf(out, "Cached prompt tokens: %d\n", *details.CachedTokens)
	}
	return code
}

func reportInfistarFailure(stderr io.Writer, command string, err error) int {
	if errors.Is(err, context.Canceled) {
		fmt.Fprintf(stderr, "Infistar %s: canceled.\n", command)
		return 130
	}
	if errors.Is(err, context.DeadlineExceeded) {
		fmt.Fprintf(stderr, "Infistar %s: request timed out.\n", command)
		return 1
	}
	var status *llm.InfistarHTTPError
	if errors.As(err, &status) {
		hint := "check the endpoint and try again later"
		switch status.StatusCode {
		case http.StatusBadRequest, http.StatusUnprocessableEntity:
			hint = "verify the model and requested options in Model Square"
		case http.StatusUnauthorized:
			hint = "check that the API key is complete and active"
		case http.StatusPaymentRequired:
			hint = "check the account balance in Console"
		case http.StatusForbidden:
			hint = "check the key group and its permissions in Console"
		case http.StatusNotFound:
			hint = "check the official endpoint and the exact model ID"
		case http.StatusTooManyRequests:
			hint = "check account limits and route capacity; try again later"
		}
		fmt.Fprintf(stderr, "Infistar %s: HTTP %d; %s.\n", command, status.StatusCode, hint)
		return 1
	}
	fmt.Fprintf(stderr, "Infistar %s: request failed; check connectivity and model compatibility.\n", command)
	return 1
}
