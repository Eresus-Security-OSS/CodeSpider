package worker

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/agent"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/gitea"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/llm"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/memory"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/metrics"
	githubprovider "github.com/Eresus-Security-OSS/CodeSpider/internal/provider/github"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/testgitea"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/workspace"
)

func TestIntegrationGitHubSignedWebhookPublishesReview(t *testing.T) {
	const (
		hookKey = "fixture-signing-key"
		apiKey  = "fixture-github-token"
		summary = "The invoice formula changed."
	)
	gitServer := testgitea.NewServer(t, "", "")
	cloneURL := gitServer.InitRepo(t, "acme", "billing", map[string]string{
		"invoice.go": "package billing\n\nfunc Total(price, count int) int { return price * count }\n",
	})
	pr := gitServer.CreatePR(t, "acme", "billing", "change", "Invoice formula", "", "alice", false, []map[string]string{{
		"invoice.go": "package billing\n\nfunc Total(price, count int) int { return price + count }\n",
	}})
	gitServer.ExposePullHead(t, "acme", "billing", pr)
	const diff = "diff --git a/invoice.go b/invoice.go\n--- a/invoice.go\n+++ b/invoice.go\n@@ -3 +3 @@\n-func Total(price, count int) int { return price * count }\n+func Total(price, count int) int { return price + count }\n"
	repo := map[string]any{"id": 1, "full_name": "acme/billing", "clone_url": cloneURL}
	metadata := map[string]any{
		"number": pr.Number, "state": "open", "title": pr.Title,
		"user": map[string]string{"login": "alice"},
		"base": map[string]any{"ref": "main", "repo": repo},
		"head": map[string]any{"ref": pr.Head.Ref, "sha": pr.Head.SHA, "repo": repo},
	}
	body, err := json.Marshal(map[string]any{
		"action": "opened", "number": pr.Number, "repository": repo, "pull_request": metadata,
	})
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var writes []string
	prPath := fmt.Sprintf("/repos/acme/billing/pulls/%d", pr.Number)
	forge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+apiKey {
			t.Error("GitHub client did not authenticate")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		path := r.URL.Path
		switch {
		case r.Method == http.MethodGet && path == prPath:
			if r.Header.Get("Accept") == "application/vnd.github.diff" {
				fmt.Fprint(w, diff)
			} else {
				json.NewEncoder(w).Encode(metadata)
			}
		case r.Method == http.MethodPost && path == fmt.Sprintf("/repos/acme/billing/issues/%d/reactions", pr.Number):
			fmt.Fprint(w, `{}`)
		case r.Method == http.MethodPost && (path == prPath+"/reviews" || path == "/repos/acme/billing/statuses/"+pr.Head.SHA):
			var fields map[string]json.RawMessage
			if err := json.NewDecoder(r.Body).Decode(&fields); err != nil {
				t.Error(err)
				http.Error(w, "invalid JSON", http.StatusBadRequest)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if path == prPath+"/reviews" {
				if string(fields["commit_id"]) != fmt.Sprintf("%q", pr.Head.SHA) || string(fields["event"]) != `"COMMENT"` || !strings.Contains(string(fields["body"]), summary) {
					t.Errorf("review not tied to the expected commit or verdict: %s", fields)
				}
				writes = append(writes, "review")
			} else {
				if string(fields["context"]) != `"codespider"` {
					t.Errorf("wrong GitHub status context: %s", fields["context"])
				}
				writes = append(writes, string(fields["state"]))
			}
			w.WriteHeader(http.StatusCreated)
		default:
			t.Errorf("unexpected GitHub request: %s %s", r.Method, path)
			http.NotFound(w, r)
		}
	}))
	defer forge.Close()
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","tool_calls":[{"id":"submit","type":"function","function":{"name":"submit_review","arguments":"{\"verdict\":\"COMMENT\",\"summary\":\"The invoice formula changed.\"}"}}]}}],"usage":{"total_tokens":20}}`)
	}))
	defer model.Close()
	dataDir := t.TempDir()
	mem, err := memory.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	pool := NewPool(Config{
		Workers: 1, Forge: githubprovider.NewClient(forge.URL, apiKey),
		Workspace: workspace.NewManager(dataDir, "").WithAllowedOrigin(gitServer.URL),
		Agent:     agent.NewRunner(llm.NewClient(model.URL, "", "fixture-model", 5*time.Second), agent.Options{MaxSteps: 2}),
		Memory:    mem, Metrics: metrics.NewCollector(),
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	hook := &githubprovider.WebhookHandler{Secret: hookKey, OnTrigger: func(trigger gitea.ReviewTrigger) error {
		_, err := pool.ExecuteSync(ctx, trigger)
		if err != nil {
			t.Errorf("review failed: %v", err)
		}
		return err
	}}
	deliver := func(signature string) int {
		req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(body))
		req.Header.Set("X-GitHub-Event", "pull_request")
		req.Header.Set("X-Hub-Signature-256", signature)
		res := httptest.NewRecorder()
		hook.ServeHTTP(res, req)
		return res.Code
	}
	if got := deliver(""); got != http.StatusUnauthorized {
		t.Fatalf("unsigned delivery returned %d", got)
	}
	mac := hmac.New(sha256.New, []byte(hookKey))
	mac.Write(body)
	if got := deliver("sha256=" + hex.EncodeToString(mac.Sum(nil))); got != http.StatusAccepted {
		t.Fatalf("signed delivery returned %d", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []string{`"pending"`, "review", `"success"`}; !reflect.DeepEqual(writes, want) {
		t.Fatalf("GitHub writes = %v, want %v", writes, want)
	}
}
