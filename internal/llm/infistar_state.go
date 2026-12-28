package llm

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

const infistarModelsTTL = 5 * time.Minute

type infistarModelFlight struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	models  []string
	err     error
}

// Models returns the exact key-scoped IDs reported by Infistar, not model capabilities.
// A successful catalog is cached across shallow model copies.
func (c *Client) Models(ctx context.Context) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	state := c.infistar
	if state == nil {
		return nil, errors.New("model discovery is only supported by native Infistar clients")
	}

	state.mu.Lock()
	if time.Now().Before(state.expires) {
		models := state.models
		state.mu.Unlock()
		return slices.Clone(models), nil
	}
	flight := state.flight
	if flight == nil {
		// One caller's cancellation must not abort discovery for the other waiters.
		shared, cancel := context.WithTimeout(context.Background(), state.timeout)
		flight = &infistarModelFlight{done: make(chan struct{}), cancel: cancel}
		state.flight = flight
		go c.fetchInfistarModels(shared, flight)
	}
	flight.waiters++
	state.mu.Unlock()

	select {
	case <-flight.done:
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return slices.Clone(flight.models), flight.err
	case <-ctx.Done():
		state.mu.Lock()
		flight.waiters--
		if flight.waiters == 0 && state.flight == flight {
			state.flight = nil
			flight.cancel()
		}
		state.mu.Unlock()
		return nil, ctx.Err()
	}
}

func (c *Client) fetchInfistarModels(ctx context.Context, flight *infistarModelFlight) {
	defer flight.cancel()
	models, err := c.readInfistarModels(ctx)
	if ctx.Err() != nil {
		models, err = nil, errInfistarTimeout
	}
	state := c.infistar
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.flight == flight {
		if err == nil {
			state.models = models
			state.expires = time.Now().Add(infistarModelsTTL)
		}
		state.flight = nil
	}
	flight.models, flight.err = models, err
	close(flight.done)
}

func (c *Client) readInfistarModels(ctx context.Context) ([]string, error) {
	resp, err := c.infistarRequest(ctx, http.MethodGet, "/models", "application/json", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var catalog struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
		Error *json.RawMessage `json:"error"`
	}
	if err := readInfistarJSON(resp.Body, &catalog); err != nil {
		return nil, err
	}
	if catalog.Error != nil || catalog.Data == nil {
		return nil, errInfistarResponse
	}
	models := make([]string, len(catalog.Data))
	for i, model := range catalog.Data {
		if err := validateInfistarModel(model.ID, c.apiKey); err != nil {
			return nil, err
		}
		models[i] = model.ID
	}
	return models, nil
}

// InfistarStats records usable completions and provider-reported usage, not billing totals.
// An unreported cache count is neither a hit nor a miss. Unobserved TTFT is not sampled.
type InfistarStats struct {
	PromptTokens           int64              `json:"prompt_tokens"`
	CompletionTokens       int64              `json:"completion_tokens"`
	TotalTokens            int64              `json:"total_tokens"`
	PromptTokenSamples     int64              `json:"prompt_token_samples"`
	CompletionTokenSamples int64              `json:"completion_token_samples"`
	TotalTokenSamples      int64              `json:"total_token_samples"`
	CachedTokens           int64              `json:"cached_tokens"`
	UsageResponses         int64              `json:"usage_responses"`
	UnknownUsageResponses  int64              `json:"unknown_usage_responses"`
	CacheHitResponses      int64              `json:"cache_hit_responses"`
	CacheMissResponses     int64              `json:"cache_miss_responses"`
	LatencySamples         int64              `json:"latency_samples"`
	TTFTSamples            int64              `json:"ttft_samples"`
	TotalLatency           time.Duration      `json:"total_latency_ns"`
	TotalTTFT              time.Duration      `json:"total_ttft_ns"`
	LatestRateLimits       InfistarRateLimits `json:"latest_rate_limits"`
}

// InfistarRateLimits contains the latest reported numeric headers for each limit dimension.
type InfistarRateLimits struct {
	Requests           InfistarRateLimit `json:"requests"`
	ConcurrentRequests InfistarRateLimit `json:"concurrent_requests"`
	InputTokens        InfistarRateLimit `json:"input_tokens"`
	OutputTokens       InfistarRateLimit `json:"output_tokens"`
}

// InfistarRateLimit preserves explicit zeroes. Reset uses the provider's units.
type InfistarRateLimit struct {
	Limit     *int64 `json:"limit,omitempty"`
	Remaining *int64 `json:"remaining,omitempty"`
	Reset     *int64 `json:"reset,omitempty"`
}

// InfistarStats returns a snapshot shared by the native client and its model copies.
func (c *Client) InfistarStats() InfistarStats {
	if c.infistar == nil {
		return InfistarStats{}
	}
	c.infistar.mu.Lock()
	defer c.infistar.mu.Unlock()
	stats := c.infistar.stats
	limits := &stats.LatestRateLimits
	for _, dimension := range [...]*InfistarRateLimit{&limits.Requests, &limits.ConcurrentRequests, &limits.InputTokens, &limits.OutputTokens} {
		for _, field := range [...]**int64{&dimension.Limit, &dimension.Remaining, &dimension.Reset} {
			if *field != nil {
				value := **field
				*field = &value
			}
		}
	}
	return stats
}

func (s *infistarState) recordCompletion(result ChatResponse) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stats.LatencySamples++
	s.stats.TotalLatency += result.Duration
	if result.TimeToFirstToken > 0 {
		s.stats.TTFTSamples++
		s.stats.TotalTTFT += result.TimeToFirstToken
	}
	if !result.UsageReported {
		s.stats.UnknownUsageResponses++
		return
	}
	s.stats.UsageResponses++
	if result.PromptTokensReported {
		s.stats.PromptTokenSamples++
		s.stats.PromptTokens = addInfistarTokens(s.stats.PromptTokens, result.Usage.PromptTokens)
	}
	if result.CompletionTokensReported {
		s.stats.CompletionTokenSamples++
		s.stats.CompletionTokens = addInfistarTokens(s.stats.CompletionTokens, result.Usage.CompletionTokens)
	}
	if result.TotalTokensReported {
		s.stats.TotalTokenSamples++
		s.stats.TotalTokens = addInfistarTokens(s.stats.TotalTokens, result.Usage.TotalTokens)
	}
	if details := result.Usage.PromptTokensDetails; details != nil && details.CachedTokens != nil {
		cached := *details.CachedTokens
		s.stats.CachedTokens = addInfistarTokens(s.stats.CachedTokens, cached)
		if cached > 0 {
			s.stats.CacheHitResponses++
		} else {
			s.stats.CacheMissResponses++
		}
	}
}

func addInfistarTokens(total int64, reported int) int64 {
	if int64(reported) > math.MaxInt64-total {
		return math.MaxInt64
	}
	return total + int64(reported)
}

func (c *Client) recordInfistarRateLimits(header http.Header) {
	s := c.infistar
	s.mu.Lock()
	defer s.mu.Unlock()
	limits := &s.stats.LatestRateLimits
	for _, dimension := range [...]struct {
		suffix string
		limit  *InfistarRateLimit
	}{
		{"Requests", &limits.Requests},
		{"Concurrent-Requests", &limits.ConcurrentRequests},
		{"Input-Tokens", &limits.InputTokens},
		{"Output-Tokens", &limits.OutputTokens},
	} {
		for _, field := range [...]struct {
			prefix string
			value  **int64
		}{
			{"X-Ratelimit-Limit-", &dimension.limit.Limit},
			{"X-Ratelimit-Remaining-", &dimension.limit.Remaining},
			{"X-Ratelimit-Reset-", &dimension.limit.Reset},
		} {
			raw := header.Get(field.prefix + dimension.suffix)
			if raw == "" || c.reflectsKey(raw) {
				continue
			}
			if value, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); err == nil && value >= 0 {
				*field.value = &value
			}
		}
	}
}
