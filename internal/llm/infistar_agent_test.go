package llm_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/agent"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/gitea"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/llm"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/tools"
)

func TestInfistarStreamingReviewAgentWorkflow(t *testing.T) {
	const key = "fixture-infistar-agent-key"
	const model = "fixture-agent-chat"
	var turns atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost || req.URL.Path != "/v1/chat/completions" || req.Header.Get("Authorization") != "Bearer "+key {
			t.Error("unexpected native inference route or authentication")
			http.Error(w, "unexpected native inference request", http.StatusUnauthorized)
			return
		}
		var body struct {
			Model    string               `json:"model"`
			Messages []llm.Message        `json:"messages"`
			Tools    []llm.ToolDefinition `json:"tools"`
			Stream   bool                 `json:"stream"`
		}
		if err := json.NewDecoder(io.LimitReader(req.Body, 1<<20)).Decode(&body); err != nil || body.Model != model || !body.Stream || len(body.Tools) == 0 {
			t.Error("native request did not carry model, streaming mode and approved tool definitions")
			http.Error(w, "bad fixture request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		switch turns.Add(1) {
		case 1:
			fmt.Fprint(w, "data: "+`{"choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"diff-1","type":"function","function":{"name":"get_pr_diff","arguments":"{"}}]}}]}`+"\n\n")
			fmt.Fprint(w, "data: "+`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"}"}}]},"finish_reason":"tool_calls"}]}`+"\n\n")
			fmt.Fprint(w, "data: "+`{"choices":[],"usage":{"prompt_tokens":25,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":8}}}`+"\n\n")
		case 2:
			last := body.Messages[len(body.Messages)-1]
			if last.Role != "tool" || last.ToolCallID != "diff-1" || !strings.Contains(last.Content, "+const Example = 42") {
				t.Error("agent did not return the approved diff tool result")
			}
			fmt.Fprint(w, "data: "+`{"choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"submit-1","type":"function","function":{"name":"submit_review","arguments":"{\"verdict\":\"COMMENT\",\"summary\":\"Fixture review complete\"}"}}]},"finish_reason":"tool_calls"}]}`+"\n\n")
			fmt.Fprint(w, "data: "+`{"choices":[],"usage":{"prompt_tokens":25,"completion_tokens":5,"total_tokens":30,"prompt_tokens_details":{"cached_tokens":8}}}`+"\n\n")
		default:
			t.Error("agent dispatched an unexpected inference turn")
		}
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer srv.Close()
	client, err := llm.NewInfistarClient(llm.InfistarURL, key, model, 2*time.Second, llm.InfistarOptions{Stream: true})
	if err != nil {
		t.Fatal(err)
	}
	llm.RouteInfistarFixture(t, client, srv)
	runner := agent.NewRunner(client, agent.Options{MaxSteps: 3})
	trigger := gitea.ReviewTrigger{Kind: "pr_review", Owner: "fixture", Repo: "review", PRNumber: 1}
	t.Log("Loopback TLS fixture: no live Infistar requests")
	reg := tools.NewRegistry(tools.Params{
		Trigger: trigger,
		Diff:    "diff --git a/main.go b/main.go\n+const Example = 42",
		OnToolCall: func(name, _ string) {
			t.Logf("CodeSpider registry invoked %s", name)
		},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	res, err := runner.Run(ctx, trigger, reg)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Submitted || !res.PreventAutomaticReplay || res.StepsUsed != 2 || res.TokensUsed != 60 || !strings.Contains(res.Summary, "Fixture review complete") || turns.Load() != 2 {
		t.Fatalf("native streaming loop did not finish or account for both completions: %+v", res)
	}
	stats := client.InfistarStats()
	if stats.CachedTokens != 16 || stats.CacheHitResponses != 2 || stats.TTFTSamples != 2 || stats.TotalTokenSamples != 1 || stats.TotalTokens != 30 {
		t.Fatalf("missing cache or latency accounting: %+v", stats)
	}
	t.Logf("CodeSpider agent: %d turns, %d accounted tokens, %d cached input tokens, review submitted=%t", res.StepsUsed, res.TokensUsed, stats.CachedTokens, res.Submitted)
}
