package llm

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/security"
)

// See artifacts/infistar-integration/API_CONTRACT.md for the verified endpoints and wire contract.
const (
	InfistarID          = "infistar"
	InfistarName        = "Infistar"
	InfistarURL         = "https://infistar.ai/v1"
	InfistarChinaURL    = "https://infistar.cc/v1"
	InfistarKeyEnv      = security.InfistarAPIKeyEnv
	InfistarReferralURL = "https://www.infistar.cc/register?aff=IBRAHIMERESUSSEC&ref_source=link"

	infistarBodyLimit    = 4 << 20
	infistarBackoffLimit = 30 * time.Second
)

var (
	errInfistarTimeout    = errors.New("Infistar request timed out")
	errInfistarTransport  = errors.New("Infistar connection failed")
	errInfistarResponse   = errors.New("Infistar returned an invalid response")
	errInfistarIncomplete = errors.New("Infistar returned an incomplete completion")
	errInfistarSize       = errors.New("Infistar response exceeded the size limit")
	errInfistarCredential = errors.New("Infistar returned credential data; response discarded")
	errInfistarModel      = errors.New("Infistar model ID must be nonblank printable text")
	errInfistarJSONMode   = errors.New("Infistar JSON mode did not return a JSON object")
)

// InfistarOptions apply only to the primary model. Opt in after checking its route supports them.
type InfistarOptions struct {
	Stream          bool
	MaxTokens       int
	ReasoningEffort string
}

type infistarState struct {
	primaryModel string
	stream       bool
	maxTokens    int
	timeout      time.Duration

	mu      sync.Mutex
	stats   InfistarStats
	models  []string
	expires time.Time
	flight  *infistarModelFlight
}

// ValidateInfistarURL rejects endpoints other than the two official HTTPS bases.
// The empty value selects the international base.
func ValidateInfistarURL(baseURL string) error {
	switch baseURL {
	case "", InfistarURL, InfistarChinaURL:
		return nil
	default:
		return errors.New("Infistar base URL must be https://infistar.ai/v1 or https://infistar.cc/v1")
	}
}

// NewInfistarClient builds a pooled client with no redirects or environment proxy.
// The model may be empty for catalog-only clients.
func NewInfistarClient(baseURL, apiKey, model string, timeout time.Duration, options InfistarOptions) (*Client, error) {
	if err := ValidateInfistarURL(baseURL); err != nil {
		return nil, err
	}
	apiKey = strings.TrimSpace(apiKey)
	if apiKey == "" {
		return nil, errors.New("Infistar API key is required")
	}
	if strings.IndexFunc(apiKey, func(r rune) bool { return r <= ' ' || r >= 0x7f }) >= 0 {
		return nil, errors.New("Infistar API key must be a single ASCII token")
	}
	if model != "" {
		if err := validateInfistarModel(model, apiKey); err != nil {
			if err == errInfistarCredential {
				return nil, errors.New("Infistar model must not contain credential data")
			}
			return nil, err
		}
	}
	if options.MaxTokens < 0 {
		return nil, errors.New("Infistar max tokens must not be negative")
	}
	if baseURL == "" {
		baseURL = InfistarURL
	}
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext:            (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ForceAttemptHTTP2:      true,
			MaxIdleConns:           16,
			MaxIdleConnsPerHost:    8,
			IdleConnTimeout:        90 * time.Second,
			TLSHandshakeTimeout:    10 * time.Second,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
			MaxResponseHeaderBytes: 64 << 10,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &Client{
		baseURL:         baseURL,
		apiKey:          apiKey,
		model:           model,
		httpClient:      httpClient,
		maxRetries:      defaultMaxRetries,
		retryBaseDelay:  defaultRetryBaseDelay,
		reasoningEffort: strings.TrimSpace(options.ReasoningEffort),
		infistar:        &infistarState{primaryModel: model, stream: options.Stream, maxTokens: options.MaxTokens, timeout: timeout},
	}, nil
}

// IsInfistar reports whether the client uses native Infistar transport.
func (c *Client) IsInfistar() bool { return c != nil && c.infistar != nil }

// InfistarHTTPError contains only the numeric status; upstream bodies and status text are not exposed.
type InfistarHTTPError struct {
	StatusCode int
}

func (e *InfistarHTTPError) Error() string {
	switch e.StatusCode {
	case http.StatusUnauthorized:
		return "Infistar rejected the API key (HTTP 401)"
	case http.StatusPaymentRequired:
		return "Infistar balance is insufficient (HTTP 402)"
	case http.StatusForbidden:
		return "Infistar key lacks permission (HTTP 403)"
	case http.StatusNotFound:
		return "Infistar endpoint or model was not found (HTTP 404)"
	case http.StatusTooManyRequests:
		return "Infistar rate limit or upstream capacity reached (HTTP 429)"
	default:
		return fmt.Sprintf("Infistar returned HTTP %d", e.StatusCode)
	}
}

func (c *Client) chatInfistar(caller context.Context, request chatRequest, started time.Time) (ChatResponse, error) {
	if err := caller.Err(); err != nil {
		return ChatResponse{}, err
	}
	if strings.TrimSpace(request.Model) == "" {
		return ChatResponse{}, errors.New("Infistar chat requires a model")
	}
	if request.Model == c.infistar.primaryModel {
		request.Stream = c.infistar.stream
		request.MaxTokens = c.infistar.maxTokens
	} else {
		request.ReasoningEffort = ""
	}
	if c.reflectsKey(request.ReasoningEffort) {
		return ChatResponse{}, errors.New("Infistar reasoning effort must not contain credential data")
	}
	raw, err := json.Marshal(request)
	if err != nil {
		return ChatResponse{}, errors.New("Infistar chat request could not be encoded")
	}

	ctx, cancel := context.WithTimeout(caller, c.infistar.timeout)
	defer cancel()
	accept := "application/json"
	if request.Stream {
		accept = "text/event-stream"
	}
	resp, err := c.infistarRequest(ctx, http.MethodPost, "/chat/completions", accept, raw)
	if err != nil {
		return ChatResponse{}, infistarRequestError(caller, ctx, err)
	}
	defer resp.Body.Close()

	var result ChatResponse
	if request.Stream {
		mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if mediaType != "text/event-stream" {
			return ChatResponse{}, infistarRequestError(caller, ctx, errInfistarResponse)
		}
		result, err = c.readInfistarStream(resp.Body, started)
	} else {
		result, err = c.readInfistarCompletion(resp.Body)
	}
	if err != nil {
		return ChatResponse{}, infistarRequestError(caller, ctx, err)
	}
	if ctx.Err() != nil {
		return ChatResponse{}, infistarRequestError(caller, ctx, errInfistarTimeout)
	}
	if request.ResponseFormat != nil && len(result.Message.ToolCalls) == 0 {
		content := strings.TrimLeft(result.Message.Content, " \t\r\n")
		if !strings.HasPrefix(content, "{") || !json.Valid([]byte(content)) {
			return ChatResponse{}, errInfistarJSONMode
		}
	}
	result.Duration = time.Since(started)
	c.infistar.recordCompletion(result)
	return result, nil
}

func infistarRequestError(caller, request context.Context, err error) error {
	if caller.Err() != nil {
		return caller.Err()
	}
	if request.Err() != nil {
		return errInfistarTimeout
	}
	return err
}

func (c *Client) infistarRequest(ctx context.Context, method, path, accept string, raw []byte) (*http.Response, error) {
	backoff := min(c.retryBaseDelay, infistarBackoffLimit)
	for attempt := 0; ; attempt++ {
		if ctx.Err() != nil {
			return nil, errInfistarTimeout
		}
		req, err := c.newRequest(ctx, method, path, raw)
		if err != nil {
			return nil, errInfistarTransport
		}
		req.Header.Set("Accept", accept)
		// Prevent net/http from replaying a POST body; only a received 429 can authorize retry.
		req.GetBody = nil
		resp, err := c.httpClient.Do(req)
		if err != nil {
			return nil, errInfistarTransport
		}
		c.recordInfistarRateLimits(resp.Header)
		if resp.StatusCode == http.StatusOK {
			return resp, nil
		}
		statusErr := &InfistarHTTPError{StatusCode: resp.StatusCode}
		resp.Body.Close()
		if resp.StatusCode != http.StatusTooManyRequests || attempt >= c.maxRetries {
			return nil, statusErr
		}
		delay, specified := infistarRetryAfter(resp.Header.Get("Retry-After"), time.Now())
		if delay > infistarBackoffLimit {
			return nil, statusErr
		}
		if !specified {
			delay = backoff/2 + rand.N(backoff/2+1)
			backoff = min(backoff*2, infistarBackoffLimit)
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, errInfistarTimeout
		case <-timer.C:
		}
	}
}

func infistarRetryAfter(value string, now time.Time) (time.Duration, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, false
	}
	if strings.Trim(value, "0123456789") == "" {
		seconds, err := strconv.ParseUint(value, 10, 64)
		if err != nil || seconds > uint64(infistarBackoffLimit/time.Second) {
			return infistarBackoffLimit + time.Second, true
		}
		return time.Duration(seconds) * time.Second, true
	}
	if deadline, err := http.ParseTime(value); err == nil {
		return max(0, deadline.Sub(now)), true
	}
	return 0, false
}

func readInfistarJSON(body io.Reader, target any) error {
	raw, err := io.ReadAll(io.LimitReader(body, infistarBodyLimit+1))
	switch {
	case err != nil:
		return errInfistarIncomplete
	case len(raw) > infistarBodyLimit:
		return errInfistarSize
	case json.Unmarshal(raw, target) != nil:
		return errInfistarResponse
	default:
		return nil
	}
}

func (c *Client) reflectsKey(value string) bool {
	return strings.Contains(value, c.apiKey)
}

func validateInfistarModel(id, apiKey string) error {
	if strings.Contains(id, apiKey) {
		return errInfistarCredential
	}
	if strings.TrimSpace(id) == "" || strings.IndexFunc(id, func(r rune) bool {
		return r == utf8.RuneError || !unicode.IsPrint(r)
	}) >= 0 {
		return errInfistarModel
	}
	return nil
}
