package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const fixtureStreamFirst = `data: {"choices":[{"index":0,"delta":{"role":"assistant","content":"  before\n","reasoning_content":"private","tool_calls":[{"index":1,"id":"id-b","type":"function","function":{"name":"select_","arguments":"{\"value\":\"second"}},{"index":0,"id":"id-a","type":"function","function":{"name":"first","arguments":"{ \"value\": \"first"}}]}}]}`
const fixtureStreamLast = `data: {"choices":[{"index":0,"delta":{"content":" after ","tool_calls":[{"index":0,"function":{"arguments":" note\" }"}},{"index":1,"function":{"name":"next","arguments":" note\"}"}}]},"finish_reason":"tool_calls"}]}`

func TestInfistarStreamReassemblesChoicesToolsWhitespaceAndUsage(t *testing.T) {
	wire := "\xef\xbb\xbf: keepalive\r\n\r\n" + fixtureStreamFirst + "\r\r" + fixtureStreamLast + "\n\n" +
		"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":11}}\n\n" +
		"data: {\"choices\":[],\n" + `data: "usage":{"completion_tokens":4,"total_tokens":88,"prompt_tokens_details":{"cached_tokens":7}}}` +
		"\n\ndata: [DONE]\r\n\r\n"
	c := newInfistarFixtureClient(t, time.Second, InfistarOptions{Stream: true}, func(w http.ResponseWriter, r *http.Request) {
		verifyInfistarChatRequest(t, r, "text/event-stream")
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("X-RateLimit-Limit-Requests", "11")
		w.Header().Set("X-RateLimit-Reset-Input-Tokens", "19")
		w.Header().Set("X-RateLimit-Remaining-Output-Tokens", fixtureInfistarKey)
		_, _ = io.WriteString(w, wire)
	})
	result, err := c.Chat(context.Background(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := Message{Role: "assistant", Content: "  before\n after ", ToolCalls: []ToolCall{
		{ID: "id-a", Type: "function", Function: FunctionCall{Name: "first", Arguments: `{ "value": "first note" }`}},
		{ID: "id-b", Type: "function", Function: FunctionCall{Name: "select_next", Arguments: `{"value":"second note"}`}},
	}}
	if !reflect.DeepEqual(result.Message, want) || result.TimeToFirstToken <= 0 || result.TimeToFirstToken > result.Duration {
		t.Fatalf("unexpected stream turn: %+v", result)
	}
	if !result.UsageReported || !result.PromptTokensReported || !result.CompletionTokensReported || !result.TotalTokensReported || result.Usage.PromptTokens != 11 ||
		result.Usage.CompletionTokens != 4 || result.Usage.TotalTokens != 88 || result.Usage.PromptTokensDetails == nil ||
		result.Usage.PromptTokensDetails.CachedTokens == nil || *result.Usage.PromptTokensDetails.CachedTokens != 7 {
		t.Fatalf("wrong stream usage: %+v", result)
	}
	stats := c.InfistarStats()
	if stats.PromptTokens != 11 || stats.CompletionTokens != 4 || stats.TotalTokens != 88 || stats.CachedTokens != 7 || stats.CacheHitResponses != 1 ||
		stats.CacheMissResponses != 0 || stats.UsageResponses != 1 || stats.UnknownUsageResponses != 0 || stats.LatencySamples != 1 || stats.TTFTSamples != 1 ||
		stats.TotalLatency != result.Duration || stats.TotalTTFT != result.TimeToFirstToken {
		t.Fatalf("incorrect stream statistics: %+v", stats)
	}
	limits := stats.LatestRateLimits
	if limits.Requests.Limit == nil || *limits.Requests.Limit != 11 || limits.InputTokens.Reset == nil || *limits.InputTokens.Reset != 19 || limits.OutputTokens.Remaining != nil {
		t.Fatalf("wrong rate limits: %+v", limits)
	}
	*limits.Requests.Limit = -1
	if got := c.InfistarStats().LatestRateLimits.Requests.Limit; got == nil || *got != 11 {
		t.Fatal("stats snapshot mutated client state")
	}
	encoded, err := json.Marshal(c.InfistarStats())
	if err != nil || strings.Contains(string(encoded), fixtureInfistarKey) || !strings.Contains(string(encoded), `"cache_hit_responses":1`) ||
		!strings.Contains(string(encoded), `"total_ttft_ns":`) {
		t.Fatalf("wrong JSON statistics: %s (%v)", encoded, err)
	}
}

func TestInfistarReturnsAtDoneWithoutWaitingForEOF(t *testing.T) {
	release := make(chan struct{})
	c := newInfistarFixtureClient(t, 2*time.Second, InfistarOptions{Stream: true}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"complete\"},\"finish_reason\":\"stop\"}]}\n\n"+
			"data: [DONE]\n\ndata: ignored after terminal marker\n\n")
		w.(http.Flusher).Flush()
		<-release
	})
	defer close(release)
	result, err := c.Chat(context.Background(), nil, nil)
	if err != nil || result.Message.Content != "complete" {
		t.Fatalf("expected terminal marker to end the turn without EOF: %+v (%v)", result, err)
	}
}

func TestInfistarJSONModeRejectsNonObjectTextButAllowsToolTurns(t *testing.T) {
	for _, tc := range []struct {
		name        string
		message     string
		finish      string
		wantInvalid bool
	}{
		{"non-JSON text", `{"role":"assistant","content":"not an object"}`, "stop", true},
		{"JSON array", `{"role":"assistant","content":"[]"}`, "stop", true},
		{"partial object", `{"role":"assistant","content":"{\"ok\":"}`, "stop", true},
		{"tool call", `{"role":"assistant","tool_calls":[{"type":"function","id":"fixture","function":{"name":"read","arguments":"{}"}}]}`, "tool_calls", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			c := newInfistarFixtureClient(t, time.Second, InfistarOptions{}, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = fmt.Fprintf(w, `{"choices":[{"message":%s,"finish_reason":%q}]}`, tc.message, tc.finish)
			})
			resp, err := c.ChatWithOptions(context.Background(), nil, nil, ChatOptions{JSONMode: true})
			if tc.wantInvalid {
				if !errors.Is(err, errInfistarJSONMode) || errors.Is(err, ErrTransient) || resp.Message.Content != "" {
					t.Fatalf("expected sanitized JSON mode error, got %v", err)
				}
			} else if err != nil || len(resp.Message.ToolCalls) != 1 {
				t.Fatalf("tool turn not accepted: %+v (%v)", resp, err)
			}
			if calls.Load() != 1 {
				t.Fatalf("expected a single request, got %d", calls.Load())
			}
		})
	}
}

func TestInfistarRejectsIncompleteOrOversizedStreams(t *testing.T) {
	done := "data: [DONE]\n\n"
	caseData := []struct {
		name string
		wire string
		want error
	}{
		{"missing done", fixtureStreamFirst + "\n\n" + fixtureStreamLast + "\n\n", errInfistarIncomplete},
		{"missing finish reason", fixtureStreamFirst + "\n\n" + done, errInfistarIncomplete},
		{"incomplete done frame", fixtureStreamFirst + "\n\n" + fixtureStreamLast + "\n\ndata: [DONE]", errInfistarIncomplete},
		{"incomplete arguments", fixtureStreamFirst + "\n\ndata: {\"choices\":[{\"finish_reason\":\"tool_calls\"}]}\n\n" + done, errInfistarIncomplete},
		{"cut by length", fixtureStreamFirst + "\n\n" + strings.Replace(fixtureStreamLast, `"tool_calls"}]}`, `"length"}]}`, 1) + "\n\n" + done, errInfistarIncomplete},
		{"missing tool index", strings.Replace(fixtureStreamFirst, `"index":1,`, "", 1) + "\n\n" + done, errInfistarResponse},
		{"sparse tool index", strings.Replace(fixtureStreamFirst+"\n\n"+fixtureStreamLast, `"index":1,`, `"index":19000000,`, 2) + "\n\n" + done, errInfistarIncomplete},
		{"oversized data line", "data: " + strings.Repeat("x", infistarFrameLimit) + "\n\n", errInfistarSize},
		{"oversized multiline event", strings.Repeat("data: "+strings.Repeat("x", 4096)+"\n", 64) + "\n", errInfistarSize},
		{"oversized whole stream", strings.Repeat(": "+strings.Repeat("x", 4096)+"\n\n", infistarBodyLimit/4096+1), errInfistarSize},
	}
	for _, tc := range caseData {
		t.Run(tc.name, func(t *testing.T) {
			var attempts atomic.Int32
			c := newInfistarFixtureClient(t, time.Second, InfistarOptions{Stream: true}, func(w http.ResponseWriter, r *http.Request) {
				attempts.Add(1)
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, tc.wire)
			})
			result, err := c.Chat(context.Background(), nil, nil)
			if !errors.Is(err, tc.want) || errors.Is(err, ErrTransient) || len(result.Message.ToolCalls) != 0 || attempts.Load() != 1 || c.InfistarStats().LatencySamples != 0 {
				t.Fatalf("partial stream accepted or replayed: result=%+v err=%v attempts=%d", result, err, attempts.Load())
			}
		})
	}
}

func TestInfistarDropsReflectedCredentialIncludingEscapedArguments(t *testing.T) {
	tool := func(value string) string {
		args, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf(`{"choices":[{"message":{"role":"assistant","tool_calls":[{"type":"function","id":"fixture","function":{"name":"read","arguments":%s}}]},"finish_reason":"tool_calls"}]}`, args)
	}
	for name, wire := range map[string]string{
		"assistant text":   strings.Replace(fixtureInfistarCompletion, "answered", fixtureInfistarKey, 1),
		"hidden reasoning": strings.Replace(fixtureInfistarCompletion, `"content":`, `"reasoning_content":"`+fixtureInfistarKey+`","content":`, 1),
		"tool argument":    tool(`{"value":"` + fixtureInfistarKey + `"}`),
		"escaped argument": tool(`{"value":"\u0073` + fixtureInfistarKey[1:] + `"}`),
	} {
		t.Run(name, func(t *testing.T) {
			c := newInfistarFixtureClient(t, time.Second, InfistarOptions{}, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, wire) })
			result, err := c.Chat(context.Background(), nil, nil)
			if !errors.Is(err, errInfistarCredential) || strings.Contains(err.Error(), fixtureInfistarKey) || result.Message.Content != "" || len(result.Message.ToolCalls) > 0 {
				t.Fatal("reflected credential was not quarantined")
			}
		})
	}
	t.Run("credential split across streaming deltas", func(t *testing.T) {
		c := newInfistarFixtureClient(t, time.Second, InfistarOptions{Stream: true}, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprintf(w, "data: {\"choices\":[{\"delta\":{\"content\":%q}}]}\n\ndata: {\"choices\":[{\"delta\":{\"content\":%q},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n", fixtureInfistarKey[:3], fixtureInfistarKey[3:])
		})
		result, err := c.Chat(context.Background(), nil, nil)
		if !errors.Is(err, errInfistarCredential) || strings.Contains(err.Error(), fixtureInfistarKey) || result.Message.Content != "" {
			t.Fatal("split reflection was not quarantined")
		}
	})
}

func TestInfistarReportedTokenTotalsSaturate(t *testing.T) {
	const nearlyMax = math.MaxInt64 - 1
	state := &infistarState{stats: InfistarStats{
		PromptTokens: nearlyMax, CompletionTokens: nearlyMax, TotalTokens: nearlyMax, CachedTokens: nearlyMax,
	}}
	cached := 5
	state.recordCompletion(ChatResponse{
		UsageReported: true, PromptTokensReported: true, CompletionTokensReported: true, TotalTokensReported: true,
		Usage: Usage{PromptTokens: 5, CompletionTokens: 5, TotalTokens: 5, PromptTokensDetails: &PromptTokensDetails{CachedTokens: &cached}},
	})
	stats := (&Client{infistar: state}).InfistarStats()
	if stats.PromptTokens != math.MaxInt64 || stats.CompletionTokens != math.MaxInt64 ||
		stats.TotalTokens != math.MaxInt64 || stats.CachedTokens != math.MaxInt64 {
		t.Fatalf("reported totals overflowed: %+v", stats)
	}
}

func TestInfistarUsageDoesNotEstimateMissingCounts(t *testing.T) {
	usages := []string{
		`null`,
		`{}`,
		`{"prompt_tokens":8,"completion_tokens":2,"prompt_tokens_details":{}}`,
		`{"prompt_tokens_details":{"cached_tokens":0}}`,
		`{"total_tokens":23}`,
		`{"completion_tokens":0}`,
	}
	var sequence atomic.Int32
	c := newInfistarFixtureClient(t, time.Second, InfistarOptions{}, func(w http.ResponseWriter, r *http.Request) {
		i := int(sequence.Add(1)) - 1
		_, _ = fmt.Fprintf(w, `{"choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":%s}`, usages[i])
	})
	for i := range usages {
		result, err := c.Chat(context.Background(), nil, nil)
		if err != nil || result.UsageReported != (i >= 2) || result.PromptTokensReported != (i == 2) || result.CompletionTokensReported != (i == 2 || i == 5) ||
			result.TotalTokensReported != (i == 4) || (i != 4 && result.Usage.TotalTokens != 0) || result.TimeToFirstToken != 0 {
			t.Fatalf("call %d accounted unknown usage: %+v, err=%v", i, result, err)
		}
	}
	stats := c.InfistarStats()
	if stats.LatencySamples != 6 || stats.TTFTSamples != 0 || stats.UsageResponses != 4 || stats.UnknownUsageResponses != 2 ||
		stats.PromptTokens != 8 || stats.CompletionTokens != 2 || stats.TotalTokens != 23 || stats.CacheHitResponses != 0 || stats.CacheMissResponses != 1 ||
		stats.PromptTokenSamples != 1 || stats.CompletionTokenSamples != 2 || stats.TotalTokenSamples != 1 {
		t.Fatalf("wrong accounting for partial usage: %+v", stats)
	}
}
