// Package llm provides an OpenAI-compatible chat completions client with tool calling.
package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Client calls any OpenAI-compatible /v1/chat/completions endpoint.
type Client struct {
	baseURL         string
	apiKey          string
	model           string
	httpClient      *http.Client
	maxRetries      int
	retryBaseDelay  time.Duration
	reasoningEffort string
	infistar        *infistarState
}

const (
	defaultTimeout        = 120 * time.Second
	defaultMaxRetries     = 2
	defaultRetryBaseDelay = time.Second
)

// NewClient creates a new LLM client with default retry settings.
func NewClient(baseURL, apiKey, model string, timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		apiKey:  apiKey,
		model:   model,
		httpClient: &http.Client{
			Timeout: timeout,
		},
		maxRetries:     defaultMaxRetries,
		retryBaseDelay: defaultRetryBaseDelay,
	}
}

// WithRetry configures retry count and base backoff delay for transient failures.
func (c *Client) WithRetry(maxRetries int, baseDelay time.Duration) *Client {
	if maxRetries < 0 {
		maxRetries = 0
	}
	c.maxRetries = maxRetries
	if baseDelay > 0 {
		c.retryBaseDelay = baseDelay
	}
	return c
}

// WithReasoningEffort sets `reasoning_effort`; an empty value omits it.
// For native Infistar, it applies only to the configured primary model.
// Reasoning-capable local models (for example Qwen via Ollama) can spend most of a review in
// hidden thinking tokens, so "none" or "low" can make slow hardware practical.
func (c *Client) WithReasoningEffort(effort string) *Client {
	if c.infistar == nil || c.model == c.infistar.primaryModel {
		c.reasoningEffort = strings.TrimSpace(effort)
	}
	return c
}

// Model returns the configured model name.
func (c *Client) Model() string {
	return c.model
}

// WithModel returns a shallow copy of Client configured with model (or c if empty/unchanged).
// An invalid native model leaves the copy unable to chat rather than using a different model.
func (c *Client) WithModel(model string) *Client {
	if c.infistar == nil {
		model = strings.TrimSpace(model)
	}
	if model == "" || model == c.model {
		return c
	}
	cp := *c
	if c.infistar != nil && validateInfistarModel(model, c.apiKey) != nil {
		cp.model = ""
	} else {
		cp.model = model
	}
	return &cp
}

// Message represents a single chat message in a conversation.
type Message struct {
	Role       string     `json:"role"` // system, user, assistant, tool
	Content    string     `json:"content,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
}

// ToolCall represents a function call requested by the model.
type ToolCall struct {
	ID       string       `json:"id"`
	Type     string       `json:"type"`
	Function FunctionCall `json:"function"`
}

// FunctionCall holds the function name and raw JSON arguments.
type FunctionCall struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

// ToolDefinition describes a callable tool passed to the model.
type ToolDefinition struct {
	Type     string             `json:"type"`
	Function FunctionDefinition `json:"function"`
}

// FunctionDefinition describes a tool's name, purpose, and JSON Schema parameters.
type FunctionDefinition struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Parameters  any    `json:"parameters"`
}

// Usage captures token consumption returned by the LLM provider.
type Usage struct {
	PromptTokens        int                  `json:"prompt_tokens"`
	CompletionTokens    int                  `json:"completion_tokens"`
	TotalTokens         int                  `json:"total_tokens"`
	PromptTokensDetails *PromptTokensDetails `json:"prompt_tokens_details,omitempty"`
}

// PromptTokensDetails distinguishes an unreported cache count from an explicit zero.
type PromptTokensDetails struct {
	CachedTokens *int `json:"cached_tokens,omitempty"`
}

// ChatResponse holds the assistant turn and timings observed by the client.
type ChatResponse struct {
	Message                  Message
	Usage                    Usage
	UsageReported            bool
	PromptTokensReported     bool
	CompletionTokensReported bool
	TotalTokensReported      bool
	TimeToFirstToken         time.Duration
	Duration                 time.Duration
}

// ChatOptions controls features explicitly confirmed for the selected model.
type ChatOptions struct {
	JSONMode        bool
	DisableThinking bool // Infistar routes that accept the DeepSeek thinking toggle.
}

type chatResponseFormat struct {
	Type string `json:"type"`
}

type chatThinking struct {
	Type string `json:"type"`
}

type chatRequest struct {
	Model           string              `json:"model"`
	Messages        []Message           `json:"messages"`
	Tools           []ToolDefinition    `json:"tools,omitempty"`
	ReasoningEffort string              `json:"reasoning_effort,omitempty"`
	Stream          bool                `json:"stream,omitempty"`
	MaxTokens       int                 `json:"max_tokens,omitempty"`
	ResponseFormat  *chatResponseFormat `json:"response_format,omitempty"`
	Thinking        *chatThinking       `json:"thinking,omitempty"`
}

type reportedUsage struct {
	PromptTokens        *int                 `json:"prompt_tokens"`
	CompletionTokens    *int                 `json:"completion_tokens"`
	TotalTokens         *int                 `json:"total_tokens"`
	PromptTokensDetails *PromptTokensDetails `json:"prompt_tokens_details,omitempty"`
}

func (u reportedUsage) populate(response *ChatResponse) {
	response.Usage.PromptTokensDetails = u.PromptTokensDetails
	if u.PromptTokens != nil {
		response.PromptTokensReported = true
		response.Usage.PromptTokens = *u.PromptTokens
	}
	if u.CompletionTokens != nil {
		response.CompletionTokensReported = true
		response.Usage.CompletionTokens = *u.CompletionTokens
	}
	if u.TotalTokens != nil {
		response.TotalTokensReported = true
		response.Usage.TotalTokens = *u.TotalTokens
	}
	response.UsageReported = response.PromptTokensReported || response.CompletionTokensReported || response.TotalTokensReported ||
		(u.PromptTokensDetails != nil && u.PromptTokensDetails.CachedTokens != nil)
}

type chatCompletionResponse struct {
	Choices []struct {
		Message Message `json:"message"`
	} `json:"choices"`
	Usage reportedUsage `json:"usage"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

// Chat sends a conversation and tool definitions to the LLM and returns the next assistant turn.
func (c *Client) Chat(ctx context.Context, messages []Message, tools []ToolDefinition) (ChatResponse, error) {
	return c.ChatWithOptions(ctx, messages, tools, ChatOptions{})
}

// ChatWithOptions sends per-request options without changing the client configuration.
func (c *Client) ChatWithOptions(ctx context.Context, messages []Message, tools []ToolDefinition, options ChatOptions) (ChatResponse, error) {
	started := time.Now()
	reqBody := chatRequest{
		Model:           c.model,
		Messages:        messages,
		Tools:           tools,
		ReasoningEffort: c.reasoningEffort,
	}
	if options.JSONMode {
		reqBody.ResponseFormat = &chatResponseFormat{Type: "json_object"}
	}
	if c.infistar != nil {
		if options.DisableThinking {
			reqBody.Thinking = &chatThinking{Type: "disabled"}
			reqBody.ReasoningEffort = ""
		}
		return c.chatInfistar(ctx, reqBody, started)
	}
	raw, err := json.Marshal(reqBody)
	if err != nil {
		return ChatResponse{}, err
	}

	var lastErr error
	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if ctx.Err() != nil {
			return ChatResponse{}, ctx.Err()
		}
		chatResp, retryAfter, retryable, callErr := c.doOnce(ctx, raw)
		if callErr == nil {
			chatResp.Duration = time.Since(started)
			return chatResp, nil
		}
		lastErr = callErr
		if retryable {
			lastErr = fmt.Errorf("%w: %w", ErrTransient, callErr)
		}
		if !retryable || attempt == c.maxRetries {
			break
		}

		delay := c.retryBaseDelay * time.Duration(1<<attempt)
		if delay > 30*time.Second {
			delay = 30 * time.Second
		}
		if retryAfter > 0 {
			delay = retryAfter
		}

		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ChatResponse{}, ctx.Err()
		case <-timer.C:
		}
	}
	return ChatResponse{}, lastErr
}

func (c *Client) newRequest(ctx context.Context, method, path string, raw []byte) (*http.Request, error) {
	var body io.Reader
	if raw != nil {
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return nil, err
	}
	if raw != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	return req, nil
}

func (c *Client) doOnce(ctx context.Context, raw []byte) (ChatResponse, time.Duration, bool, error) {
	req, err := c.newRequest(ctx, http.MethodPost, "/chat/completions", raw)
	if err != nil {
		return ChatResponse{}, 0, false, err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		retryable := ctx.Err() == nil
		return ChatResponse{}, 0, retryable, c.redactErr(err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return ChatResponse{}, 0, true, c.redactErr(err)
	}
	if resp.StatusCode >= 300 {
		retryable := isRetryableStatus(resp.StatusCode)
		retryAfter := parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())
		msg := c.redactString(strings.TrimSpace(string(body)))
		return ChatResponse{}, retryAfter, retryable, fmt.Errorf("llm %s: %s", resp.Status, msg)
	}

	var parsed chatCompletionResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return ChatResponse{}, 0, false, fmt.Errorf("decode llm response: %w", err)
	}
	if parsed.Error != nil {
		return ChatResponse{}, 0, false, fmt.Errorf("llm error: %s", c.redactString(parsed.Error.Message))
	}
	if len(parsed.Choices) == 0 {
		return ChatResponse{}, 0, false, fmt.Errorf("llm returned zero choices")
	}

	result := ChatResponse{Message: parsed.Choices[0].Message}
	parsed.Usage.populate(&result)
	return result, 0, false, nil
}

// ErrTransient reports an upstream failure that can be retried.
var ErrTransient = fmt.Errorf("temporary model failure")

func isRetryableStatus(code int) bool {
	switch code {
	case http.StatusRequestTimeout,
		http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func parseRetryAfter(val string, now time.Time) time.Duration {
	val = strings.TrimSpace(val)
	if val == "" {
		return 0
	}

	// Parse digit-only delay-seconds with a bounded accumulator so even a
	// valid integer larger than the machine's int range safely hits the cap.
	seconds := 0
	isDelaySeconds := true
	for _, r := range val {
		if r < '0' || r > '9' {
			isDelaySeconds = false
			break
		}
		if seconds < 15 {
			seconds = seconds*10 + int(r-'0')
			if seconds > 15 {
				seconds = 15
			}
		}
	}
	if isDelaySeconds {
		return time.Duration(seconds) * time.Second
	}

	retryAt, err := http.ParseTime(val)
	if err != nil || !retryAt.After(now) {
		return 0
	}
	delay := retryAt.Sub(now)
	if delay > 15*time.Second {
		return 15 * time.Second
	}
	return delay
}

func (c *Client) redactErr(err error) error {
	if err == nil || c.apiKey == "" {
		return err
	}
	return fmt.Errorf("%s", c.redactString(err.Error()))
}

func (c *Client) redactString(s string) string {
	if c.apiKey == "" {
		return s
	}
	return strings.ReplaceAll(s, c.apiKey, "[REDACTED]")
}
