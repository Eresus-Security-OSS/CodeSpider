package worker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/agent"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/gitea"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/llm"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/metrics"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/skills"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/store"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/workspace"
)

func TestReviewSchedulerRoundRobinsRepositories(t *testing.T) {
	pool := NewPool(Config{Workers: 3, QueueSize: 8, RepoConcurrency: 1})
	for _, trigger := range []gitea.ReviewTrigger{
		{Owner: "acme", Repo: "a", PRNumber: 1},
		{Owner: "acme", Repo: "a", PRNumber: 2},
		{Owner: "acme", Repo: "b", PRNumber: 3},
	} {
		if err := pool.Enqueue(trigger); err != nil {
			t.Fatal(err)
		}
	}
	first, ok := pool.dequeue(t.Context())
	if !ok || first.Repo != "a" || first.PRNumber != 1 {
		t.Fatalf("first job = %+v, want acme/a#1", first)
	}
	second, ok := pool.dequeue(t.Context())
	if !ok || second.Repo != "b" || second.PRNumber != 3 {
		t.Fatalf("second job = %+v, want acme/b#3 while a is at capacity", second)
	}
	pool.releaseRepository(first)
	third, ok := pool.dequeue(t.Context())
	if !ok || third.Repo != "a" || third.PRNumber != 2 {
		t.Fatalf("third job = %+v, want next FIFO job acme/a#2", third)
	}
	pool.releaseRepository(second)
	pool.releaseRepository(third)
}

func TestReviewSchedulerSkipsBudgetBlockedRepo(t *testing.T) {
	pool := NewPool(Config{Workers: 2, QueueSize: 4})
	pool.budget = &reviewBudget{
		day:        utcBudgetDay(time.Now()),
		tokenLimit: 1,
		repos: map[string]reviewBudgetUsage{
			"acme/a": {TokensUsed: 1},
		},
		inFlight: make(map[string]bool),
	}
	for _, trigger := range []gitea.ReviewTrigger{
		{Kind: "pr_review", Owner: "acme", Repo: "a", PRNumber: 1},
		{Kind: "pr_review", Owner: "acme", Repo: "b", PRNumber: 2},
	} {
		if err := pool.Enqueue(trigger); err != nil {
			t.Fatal(err)
		}
	}
	job, ok := pool.dequeue(t.Context())
	if !ok || job.Repo != "b" || job.PRNumber != 2 {
		t.Fatalf("dequeued = %+v, %v; want runnable acme/b#2 past budget-blocked acme/a", job, ok)
	}
	pool.releaseRepository(job)
}

func TestReviewSchedulerTreatsCaseAliasesAsOneRepo(t *testing.T) {
	pool := NewPool(Config{Workers: 2, QueueSize: 4, RepoConcurrency: 1})
	for _, trigger := range []gitea.ReviewTrigger{
		{Owner: "Acme", Repo: "API", PRNumber: 1},
		{Owner: "acme", Repo: "api", PRNumber: 2},
		{Owner: "acme", Repo: "other", PRNumber: 3},
	} {
		if err := pool.Enqueue(trigger); err != nil {
			t.Fatal(err)
		}
	}
	first, ok := pool.dequeue(t.Context())
	if !ok || first.PRNumber != 1 {
		t.Fatalf("first job = %+v, want case-alias acme/api#1", first)
	}
	second, ok := pool.dequeue(t.Context())
	if !ok || second.PRNumber != 3 {
		t.Fatalf("second job = %+v, want spillover to acme/other#3 while api alias is active", second)
	}
	pool.releaseRepository(first)
	third, ok := pool.dequeue(t.Context())
	if !ok || third.PRNumber != 2 {
		t.Fatalf("third job = %+v, want queued alias acme/api#2 after first releases", third)
	}
	pool.releaseRepository(second)
	pool.releaseRepository(third)
}

func TestSupersedingClearActiveDoesNotDeleteNewerJob(t *testing.T) {
	pool := NewPool(Config{})
	prKey := "acme/api#1"

	_, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	id1 := pool.registerActive(prKey, cancel1)

	_, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	id2 := pool.registerActive(prKey, cancel2)

	// Clearing id1 must NOT remove id2 from active map
	pool.clearActive(prKey, id1)
	if !pool.IsActive(prKey) {
		t.Fatal("expected newer job id2 to remain active after clearing id1")
	}

	pool.clearActive(prKey, id2)
	if pool.IsActive(prKey) {
		t.Fatal("expected job to be cleared when matching id2 is passed")
	}
}

func TestWorkerHelpCommandAndReconcileOnce(t *testing.T) {
	var postedHelp atomic.Bool
	giteaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/repos/acme/api/issues/comments/55/reactions":
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/repos/acme/api/issues/3/comments":
			postedHelp.Store(true)
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/acme/api/pulls":
			_ = json.NewEncoder(w).Encode([]gitea.PullRequest{
				{
					Number: 10,
					Title:  "Unreviewed PR",
					Head:   gitea.BranchRef{Ref: "feat", SHA: "deadbeef"},
					Base:   gitea.BranchRef{Ref: "main", Repo: gitea.Repository{CloneURL: "https://gitea.local/acme/api.git"}},
					User:   gitea.User{Username: "alice"},
				},
				{
					Number: 11,
					Title:  "Draft PR",
					Draft:  true,
					Head:   gitea.BranchRef{Ref: "wip", SHA: "1234567"},
					User:   gitea.User{Username: "alice"},
				},
				{
					Number: 12,
					Title:  "Already Reviewed PR",
					Head:   gitea.BranchRef{Ref: "done", SHA: "reviewedsha"},
					User:   gitea.User{Username: "alice"},
				},
			})
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer giteaSrv.Close()

	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RecordRun(store.RunRecord{
		PRKey:      store.PRKey("acme", "api", 12),
		Kind:       "pr_review",
		HeadSHA:    "reviewedsha",
		Status:     "success",
		FinishedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	mc := metrics.NewCollector()
	pool := NewPool(Config{
		Workers:    1,
		QueueSize:  16,
		AuthorName: "codespider",
		SkipDrafts: true,
		IgnoreBots: true,
		Gitea:      gitea.NewClient(giteaSrv.URL, "tok"),
		Workspace:  workspace.NewManager(t.TempDir(), "tok"),
		Agent:      agent.NewRunner(llm.NewClient("http://127.0.0.1:0", "k", "m", time.Second), agent.Options{}),
		Store:      st,
		Metrics:    mc,
	})

	// Test /help fast-path directly
	_, _ = pool.runJob(context.Background(), 1, gitea.ReviewTrigger{
		Kind:      "comment_reply",
		Command:   "help",
		Owner:     "acme",
		Repo:      "api",
		PRNumber:  3,
		CommentID: 55,
	})
	if !postedHelp.Load() {
		t.Fatal("expected /help command to post help comment")
	}

	// Test ReconcileOnce enqueues only PR #10 (skips draft #11 and reviewed #12)
	enqueued := pool.ReconcileOnce(context.Background(), []string{"acme/api"})
	if enqueued != 1 {
		t.Fatalf("expected 1 enqueued PR, got %d", enqueued)
	}
	if added := pool.ReconcileOnce(context.Background(), []string{"acme/api"}); added != 0 {
		t.Fatalf("reconciliation reported %d new jobs for an already queued commit", added)
	}
	if pool.QueueDepth() != 1 {
		t.Fatalf("expected QueueDepth 1, got %d", pool.QueueDepth())
	}
	tr, _ := pool.dequeue(context.Background())
	if tr.PRNumber != 10 || !strings.EqualFold(tr.HeadSHA, "deadbeef") {
		t.Fatalf("unexpected reconciled trigger: %+v", tr)
	}

	var draftRun store.RunRecord
	for _, run := range st.RecentRuns() {
		if run.PRKey == store.PRKey("acme", "api", 11) {
			draftRun = run
			break
		}
	}
	if draftRun.HeadSHA != "1234567" || draftRun.Status != reviewStatusSkipped || draftRun.Stage != reviewStageFilter || draftRun.Reason != reviewReasonDraft {
		t.Fatalf("expected a commit-specific draft skip record, got %+v", draftRun)
	}
}

func TestWorkerCollaboratorGateForFixAndExecuteSyncDryRun(t *testing.T) {
	var postedUnauthorized atomic.Bool
	var alertSent atomic.Bool

	alertSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		alertSent.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer alertSrv.Close()

	giteaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/acme/api/collaborators/outsider":
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/repos/acme/api/issues/4/comments":
			postedUnauthorized.Store(true)
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/acme/api/pulls/7":
			_ = json.NewEncoder(w).Encode(gitea.PullRequest{
				Number: 7,
				Title:  "Dry run PR",
				Head:   gitea.BranchRef{Ref: "feat", SHA: "deadbeef"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/acme/api/pulls/7.diff":
			_, _ = w.Write([]byte("diff --git a/main.go b/main.go\n+++ b/main.go\n@@ -1,1 +1,2 @@\n+const k = \"AKIAZ9X8C7V6B5N4M3Q2\"\n"))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/acme/api/collaborators/outsider":
			w.WriteHeader(http.StatusNotFound)
		default:
			t.Fatalf("unexpected Gitea call in dry-run/gate test: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer giteaSrv.Close()

	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{
				"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{map[string]any{
						"id": "call_1", "type": "function",
						"function": map[string]any{
							"name":      "submit_review",
							"arguments": `{"verdict":"REQUEST_CHANGES","summary":"Found secret"}`,
						},
					}},
				},
			}},
			"usage": map[string]any{"total_tokens": 25},
		})
	}))
	defer llmSrv.Close()

	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pool := NewPool(Config{
		Workers:                   1,
		AuthorName:                "codespider",
		RequireCollaboratorForFix: true,
		AlertWebhookURL:           alertSrv.URL,
		Gitea:                     gitea.NewClient(giteaSrv.URL, "tok"),
		Agent:                     agent.NewRunner(llm.NewClient(llmSrv.URL, "k", "gpt-5", 2*time.Second), agent.Options{}),
		Store:                     st,
		Metrics:                   metrics.NewCollector(),
	})

	// Unauthorized /fix should be rejected before touching LLM
	_, err = pool.ExecuteSync(context.Background(), gitea.ReviewTrigger{
		Kind:      "comment_reply",
		Command:   "fix",
		Owner:     "acme",
		Repo:      "api",
		PRNumber:  4,
		CommentBy: "outsider",
	})
	if err == nil || !postedUnauthorized.Load() {
		t.Fatalf("expected unauthorized /fix rejection, err=%v posted=%v", err, postedUnauthorized.Load())
	}

	// DryRun review should return findings and secret alerts without mutating Gitea or alert webhook
	dryRes, err := pool.ExecuteSync(context.Background(), gitea.ReviewTrigger{
		Kind:     "pr_review",
		DryRun:   true,
		Owner:    "acme",
		Repo:     "api",
		PRNumber: 7,
	})
	if err != nil {
		t.Fatalf("ExecuteSync dry-run failed: %v", err)
	}
	if len(dryRes.SecretFindings) != 1 || dryRes.Verdict != "COMMENT" {
		t.Fatalf("unexpected dry-run result: %+v", dryRes)
	}
	if alertSent.Load() {
		t.Fatal("dry-run must not trigger alert webhook")
	}
}

func TestWorkerRoutesChangedPathsIntoReviewPrompt(t *testing.T) {
	skillDir := filepath.Join("..", "..", "skills")
	defaults, err := skills.LoadSelected(skillDir, []string{"code-quality"})
	if err != nil {
		t.Fatal(err)
	}
	playbooks, err := skills.LoadSelected(skillDir, []string{"iac-supply-chain", "migrations-db"})
	if err != nil {
		t.Fatal(err)
	}

	forge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/repos/acme/app/pulls/7":
			_ = json.NewEncoder(w).Encode(gitea.PullRequest{
				Number: 7, State: "open", Head: gitea.BranchRef{Ref: "feat", SHA: "deadbeef"},
			})
		case "/api/v1/repos/acme/app/pulls/7.diff":
			_, _ = w.Write([]byte("diff --git a/deploy/Dockerfile b/deploy/Dockerfile\n--- a/deploy/Dockerfile\n+++ b/deploy/Dockerfile\n@@ -1 +1 @@\n-USER 0\n+USER 10001\n"))
		default:
			t.Errorf("unexpected forge request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer forge.Close()

	prompt := make(chan string, 1)
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []llm.Message `json:"messages"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 128<<10)).Decode(&req); err != nil || len(req.Messages) == 0 {
			t.Errorf("missing LLM request messages: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		select {
		case prompt <- req.Messages[0].Content:
		default:
			t.Error("unexpected extra model request")
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"Reviewed."}}]}`))
	}))
	defer model.Close()

	pool := NewPool(Config{
		Gitea: gitea.NewClient(forge.URL, "test-token"),
		Agent: agent.NewRunner(llm.NewClient(model.URL, "test-key", "test-model", 2*time.Second), agent.Options{
			SkillsDir: skillDir,
			Skills:    defaults,
		}),
		Metrics: metrics.NewCollector(),
	})
	_, err = pool.ExecuteSync(context.Background(), gitea.ReviewTrigger{
		Kind: "pr_review", DryRun: true, Owner: "acme", Repo: "app", PRNumber: 7,
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-prompt:
		if !strings.Contains(got, defaults[0].Body) || !strings.Contains(got, playbooks[0].Body) ||
			strings.Contains(got, "### Skill: "+playbooks[1].Name) {
			t.Fatal("Dockerfile review must receive the default and infrastructure playbooks, but not the migration playbook")
		}
	default:
		t.Fatal("worker did not send a model request")
	}
}

func TestReconcileOnceMarksForkPRs(t *testing.T) {
	giteaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]gitea.PullRequest{
			{
				Number: 10,
				Title:  "Fork PR",
				User:   gitea.User{Username: "outsider"},
				Base:   gitea.BranchRef{Ref: "main", Repo: gitea.Repository{ID: 1, FullName: "acme/api", CloneURL: "https://gitea.local/acme/api.git"}},
				Head:   gitea.BranchRef{Ref: "patch-1", SHA: "1111111", Repo: gitea.Repository{ID: 2, FullName: "outsider/api"}},
			},
			{
				Number: 11,
				Title:  "Internal PR",
				User:   gitea.User{Username: "alice"},
				Base:   gitea.BranchRef{Ref: "main", Repo: gitea.Repository{ID: 1, FullName: "acme/api", CloneURL: "https://gitea.local/acme/api.git"}},
				Head:   gitea.BranchRef{Ref: "feat", SHA: "2222222", Repo: gitea.Repository{ID: 1, FullName: "acme/api"}},
			},
		})
	}))
	defer giteaSrv.Close()

	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pool := NewPool(Config{
		Workers: 1,
		Gitea:   gitea.NewClient(giteaSrv.URL, "tok"),
		Store:   st,
		Metrics: metrics.NewCollector(),
	})

	if n := pool.ReconcileOnce(context.Background(), []string{"acme/api"}); n != 2 {
		t.Fatalf("expected 2 enqueued PRs, got %d", n)
	}
	t1, _ := pool.dequeue(context.Background())
	t2, _ := pool.dequeue(context.Background())
	if t1.PRNumber != 10 || !t1.IsFork {
		t.Fatalf("expected PR #10 from fork to have IsFork=true, got %+v", t1)
	}
	if t2.PRNumber != 11 || t2.IsFork {
		t.Fatalf("expected PR #11 from same repo to have IsFork=false, got %+v", t2)
	}
}

func TestAutomaticReviewLifecyclePersistsQueueAndWebhookOutcomes(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pool := NewPool(Config{QueueSize: 1, Store: st, Metrics: metrics.NewCollector()})
	trigger := gitea.ReviewTrigger{
		Kind:     "pr_review",
		Owner:    "acme",
		Repo:     "api",
		PRNumber: 7,
		HeadSHA:  "sha-queued",
	}
	if err := pool.Enqueue(trigger); err != nil {
		t.Fatalf("enqueue failed: %v", err)
	}
	if err := pool.Enqueue(trigger); err != nil {
		t.Fatalf("duplicate should be accepted even when queue is full: %v", err)
	}
	full := trigger
	full.PRNumber = 8
	full.HeadSHA = "sha-full"
	if err := pool.Enqueue(full); err == nil {
		t.Fatal("expected a full queue to reject the second trigger")
	}
	pool.RecordWebhookSkip("acme", "api", 9, "sha-draft", "draft")
	pool.RecordWebhookSkip("acme", "api", 10, "sha-bot", "bot")
	pool.RecordWebhookSkip("acme", "api", 12, "sha-invalid", "unsupported")
	pool.RecordWebhookSkip("acme", "api", 0, "sha-invalid", "draft")
	pilot := trigger
	pilot.PRNumber = 11
	pilot.HeadSHA = "sha-pilot"
	pool.RecordReviewOutcome(pilot, reviewStatusSkipped, reviewStagePilot, ReviewReasonSilentPilot)
	dryRun := trigger
	dryRun.DryRun = true
	pool.RecordReviewOutcome(dryRun, reviewStatusSkipped, reviewStagePilot, ReviewReasonSilentPilot)

	runs := st.RecentRuns()
	want := []struct {
		status string
		stage  string
		reason string
		sha    string
	}{
		{reviewStatusQueued, reviewStageEnqueue, reviewReasonQueued, "sha-queued"},
		{reviewStatusFailed, reviewStageEnqueue, reviewReasonQueueFull, "sha-full"},
		{reviewStatusSkipped, reviewStageWebhook, reviewReasonDraft, "sha-draft"},
		{reviewStatusSkipped, reviewStageWebhook, reviewReasonBot, "sha-bot"},
		{reviewStatusSkipped, reviewStagePilot, ReviewReasonSilentPilot, "sha-pilot"},
	}
	if len(runs) != len(want) {
		t.Fatalf("expected %d durable lifecycle records, got %d: %+v", len(want), len(runs), runs)
	}
	for i, expected := range want {
		if runs[i].Status != expected.status || runs[i].Stage != expected.stage || runs[i].Reason != expected.reason || runs[i].HeadSHA != expected.sha {
			t.Fatalf("record %d = %+v, want status=%q stage=%q reason=%q sha=%q", i, runs[i], expected.status, expected.stage, expected.reason, expected.sha)
		}
	}
}

func TestRunningCommitCoalescesUntilReviewFinishes(t *testing.T) {
	diffStarted := make(chan struct{})
	failDiff := make(chan struct{})
	forge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/repos/acme/api/pulls/7.diff" {
			w.WriteHeader(http.StatusOK)
			return
		}
		close(diffStarted)
		select {
		case <-failDiff:
			w.WriteHeader(http.StatusServiceUnavailable)
		case <-r.Context().Done():
		}
	}))
	defer forge.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	pool := NewPool(Config{
		QueueSize: 3,
		Gitea:     gitea.NewClient(forge.URL, "tok"),
		Metrics:   metrics.NewCollector(),
	})
	trigger := gitea.ReviewTrigger{
		Kind: "pr_review", Owner: "acme", Repo: "api", PRNumber: 7, HeadSHA: "sha-running",
		CloneURL: forge.URL, PRTitle: "Change",
	}
	if err := pool.Enqueue(trigger); err != nil {
		t.Fatal(err)
	}
	queued, _ := pool.dequeue(context.Background())
	finished := make(chan struct{})
	go func() {
		pool.handleTrigger(ctx, 1, queued)
		close(finished)
	}()

	select {
	case <-diffStarted:
	case <-ctx.Done():
		t.Fatal("review did not reach the forge")
	}
	if err := pool.Enqueue(trigger); err != nil || pool.QueueDepth() != 0 {
		t.Fatalf("duplicate while running: err=%v depth=%d", err, pool.QueueDepth())
	}
	newHead := trigger
	newHead.HeadSHA = "sha-new-head"
	if err := pool.Enqueue(newHead); err != nil {
		t.Fatal(err)
	}
	manual := trigger
	manual.Command = "force_review"
	if err := pool.Enqueue(manual); err != nil {
		t.Fatal(err)
	}
	if depth := pool.QueueDepth(); depth != 2 {
		t.Fatalf("new commit and manual request should each use a queue slot; depth=%d", depth)
	}

	close(failDiff)
	select {
	case <-finished:
	case <-ctx.Done():
		t.Fatal("review did not finish")
	}
	if err := pool.Enqueue(trigger); err != nil || pool.QueueDepth() != 3 {
		t.Fatalf("failed commit must be eligible for retry: err=%v depth=%d", err, pool.QueueDepth())
	}
}

func TestPausedAutomaticReviewLifecycle(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	trigger := gitea.ReviewTrigger{
		Kind:     "pr_review",
		Owner:    "acme",
		Repo:     "api",
		PRNumber: 15,
		HeadSHA:  "sha-paused",
	}
	if _, err := st.SetPaused(store.PRKey(trigger.Owner, trigger.Repo, trigger.PRNumber), true); err != nil {
		t.Fatal(err)
	}
	pool := NewPool(Config{QueueSize: 1, Store: st, Metrics: metrics.NewCollector()})
	if err := pool.Enqueue(trigger); err != nil {
		t.Fatal(err)
	}
	queued, _ := pool.dequeue(context.Background())
	pool.handleTrigger(context.Background(), 1, queued)

	runs := st.RecentRuns()
	if len(runs) != 3 {
		t.Fatalf("expected queued, started, and paused records, got %+v", runs)
	}
	want := []struct {
		status string
		stage  string
		reason string
	}{
		{reviewStatusQueued, reviewStageEnqueue, reviewReasonQueued},
		{reviewStatusStarted, reviewStageReview, reviewReasonStarted},
		{reviewStatusSkipped, reviewStageGate, reviewReasonPaused},
	}
	for i, expected := range want {
		if runs[i].Status != expected.status || runs[i].Stage != expected.stage || runs[i].Reason != expected.reason || runs[i].HeadSHA != trigger.HeadSHA {
			t.Fatalf("record %d = %+v, want status=%q stage=%q reason=%q and SHA %q", i, runs[i], expected.status, expected.stage, expected.reason, trigger.HeadSHA)
		}
	}
}

func TestReviewFailureHistoryUsesStableReasons(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pool := NewPool(Config{Store: st, Metrics: metrics.NewCollector()})

	supersededCtx, cancelSuperseded := context.WithCancelCause(context.Background())
	cancelSuperseded(errReviewSuperseded)
	timeoutCtx, cancelTimeout := context.WithCancelCause(context.Background())
	cancelTimeout(errReviewTimeout)
	defer cancelSuperseded(context.Canceled)
	defer cancelTimeout(context.Canceled)

	tests := []struct {
		name   string
		ctx    context.Context
		err    error
		stage  string
		reason string
		status string
	}{
		{"stale", context.Background(), ErrStaleHeadSHA, reviewStageVerify, reviewReasonHeadChanged, reviewStatusStale},
		{"superseded", supersededCtx, context.Canceled, reviewStageReview, reviewReasonSuperseded, reviewStatusSuperseded},
		{"timeout", timeoutCtx, context.Canceled, reviewStageReview, reviewReasonTimeout, reviewStatusTimeout},
		{"publication", context.Background(), errors.New("sensitive provider response"), reviewStagePublication, reviewReasonPublicationFailed, reviewStatusFailed},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			trigger := gitea.ReviewTrigger{
				Kind:     "pr_review",
				Owner:    "acme",
				Repo:     "api",
				PRNumber: 20,
				HeadSHA:  "sha-" + test.name,
			}
			stage, reason := reviewStageAgent, reviewReasonReviewFailed
			if test.name == "publication" {
				stage, reason = reviewStagePublication, reviewReasonPublicationFailed
			}
			pool.finishReviewWithError(test.ctx, store.PRKey(trigger.Owner, trigger.Repo, trigger.PRNumber), trigger, time.Now(), 1, 2, 3, test.err, stage, reason)
			runs := st.RecentRuns()
			got := runs[len(runs)-1]
			if got.Status != test.status || got.Stage != test.stage || got.Reason != test.reason || got.HeadSHA != trigger.HeadSHA {
				t.Fatalf("got %+v, want status=%q stage=%q reason=%q sha=%q", got, test.status, test.stage, test.reason, trigger.HeadSHA)
			}
		})
	}
	raw, err := json.Marshal(st.RecentRuns())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "sensitive provider response") {
		t.Fatal("durable run history must not include raw provider errors")
	}
}
