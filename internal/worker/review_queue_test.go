package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/gitea"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/llm"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/metrics"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/store"
)

func queuedPR(number int64) gitea.ReviewTrigger {
	return gitea.ReviewTrigger{
		Kind: "pr_review", Owner: "acme", Repo: "api", PRNumber: number, HeadSHA: "deadbeef",
		PRTitle: "private title", PRBody: "private description", CloneURL: "https://example.invalid/acme/api.git",
	}
}

func restorePool(t *testing.T, dir, forgeURL string, cfg Config, want int) *Pool {
	t.Helper()
	pool := NewPool(cfg)
	if n, err := pool.RestoreReviewQueue(dir, forgeURL); err != nil || n != want {
		t.Fatalf("restored %d reviews, want %d (err: %v)", n, want, err)
	}
	return pool
}

func TestReviewQueuePersistsExplicitDeadLetterReplayMarker(t *testing.T) {
	dir := t.TempDir()
	spool, _, err := openReviewSpool(dir)
	if err != nil {
		t.Fatal(err)
	}
	key, ok := queueKey(queuedPR(7))
	if !ok {
		t.Fatal("test trigger has no queue identity")
	}
	if err := spool.save(key, false); err != nil {
		t.Fatal(err)
	}
	if err := spool.save(key, true); err != nil {
		t.Fatal(err)
	}
	_, restored, err := openReviewSpool(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(restored) != 1 || !restored[0].deadLetterReplay {
		t.Fatalf("explicit replay marker was not restored: %+v", restored)
	}
}

func TestArchivedQueueRecordIsNotRestoredAsAutomaticReplay(t *testing.T) {
	const forgeURL = "https://forge.example.invalid"
	dir := t.TempDir()
	cfg := Config{Workers: 1, QueueSize: 2, Gitea: gitea.NewClient(forgeURL, "")}
	pool := restorePool(t, dir, forgeURL, cfg, 0)
	if err := pool.OpenReviewOperations(0, 0); err != nil {
		t.Fatal(err)
	}
	trigger := queuedPR(7)
	if err := pool.rememberExhausted(trigger); err != nil {
		t.Fatal(err)
	}
	key, ok := queueKey(trigger)
	if !ok {
		t.Fatal("test trigger has no queue identity")
	}
	if err := pool.spool.save(key, false); err != nil {
		t.Fatal(err)
	}
	restarted := restorePool(t, dir, forgeURL, cfg, 1)
	if err := restarted.OpenReviewOperations(0, 0); err != nil {
		t.Fatal(err)
	}
	job, ok := restarted.dequeue(context.Background())
	if !ok {
		t.Fatal("interrupted queue record was not restored")
	}
	restarted.handleTrigger(context.Background(), 0, job)
	if depth := restarted.QueueDepth(); depth != 0 {
		t.Fatalf("archived automatic review was re-dispatched: queue depth=%d", depth)
	}
	if len(restarted.ListDeadLetters()) != 1 {
		t.Fatal("archived review was removed while skipping interrupted queue record")
	}
}

func TestRestoreReviewQueueRejectsMissingForge(t *testing.T) {
	pool := NewPool(Config{})
	if count, err := pool.RestoreReviewQueue(t.TempDir(), "https://forge.example.invalid"); err == nil {
		t.Fatalf("expected missing forge error, got count %d", count)
	} else if !strings.Contains(err.Error(), "forge provider") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRestoreReviewQueueRejectsDuplicateInitialization(t *testing.T) {
	const forgeURL = "https://forge.example.invalid"
	pool := NewPool(Config{Gitea: gitea.NewClient(forgeURL, "")})
	dir := t.TempDir()
	if count, err := pool.RestoreReviewQueue(dir, forgeURL); count != 0 || err != nil {
		t.Fatalf("initial restore: count=%d err=%v", count, err)
	}
	if count, err := pool.RestoreReviewQueue(dir, forgeURL); err == nil {
		t.Fatalf("expected duplicate initialization error, got count %d", count)
	} else if !strings.Contains(err.Error(), "already initialized") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestReviewQueueRestoresFIFOAndHonorsReducedCapacity(t *testing.T) {
	const forgeURL = "https://forge.example.invalid"
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Workers: 1, QueueSize: 3, Store: st, Gitea: gitea.NewClient(forgeURL, "token")}
	p := restorePool(t, dir, forgeURL, cfg, 0)
	manual := queuedPR(9)
	manual.Command = "force_review"
	for _, trigger := range []gitea.ReviewTrigger{queuedPR(2), manual, queuedPR(1)} {
		if err := p.Enqueue(trigger); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.Enqueue(queuedPR(3)); !errors.Is(err, gitea.ErrReviewQueueFull) {
		t.Fatalf("expected full queue to reject new job, got %v", err)
	}
	saved := filepath.Join(p.spool.dir, "00000000000000000001.json")
	raw, err := os.ReadFile(saved)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "private") || strings.Contains(string(raw), "https://") {
		t.Fatal("queue file retained PR content or clone URL")
	}
	info, err := os.Stat(saved)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("queue file is accessible to other users: %v", info.Mode())
	}

	orphan := filepath.Join(p.spool.dir, ".pending-interrupted")
	if err := os.WriteFile(orphan, []byte(`{"incomplete":`), 0o600); err != nil {
		t.Fatal(err)
	}
	restorePool(t, dir, forgeURL+"/other-instance", cfg, 0)
	cfg.QueueSize = 1
	restarted := restorePool(t, dir, forgeURL, cfg, 2)
	if restarted.QueueCapacity() != 1 || restarted.QueueDepth() != 2 {
		t.Fatalf("capacity=%d depth=%d after reducing queue size", restarted.QueueCapacity(), restarted.QueueDepth())
	}
	if err := restarted.Enqueue(queuedPR(2)); err != nil {
		t.Fatalf("restored job did not coalesce with webhook: %v", err)
	}
	if err := restarted.Enqueue(queuedPR(3)); !errors.Is(err, gitea.ErrReviewQueueFull) {
		t.Fatalf("expected backlog to block new admission, got %v", err)
	}
	for _, number := range []int64{2, 1} {
		job, _ := restarted.dequeue(context.Background())
		if job.PRNumber != number || job.HeadSHA != "deadbeef" || job.PRTitle != "" || job.PRBody != "" || job.CloneURL != "" {
			t.Fatalf("restored job %d should contain only current lookup identifiers: %+v", number, job)
		}
		prKey := store.PRKey(job.Owner, job.Repo, job.PRNumber)
		if _, err := st.SetPaused(prKey, true); err != nil {
			t.Fatal(err)
		}
		restarted.handleTrigger(t.Context(), 1, job)
	}
	if err := restarted.Enqueue(queuedPR(3)); err != nil {
		t.Fatalf("cannot enqueue after draining restored work: %v", err)
	}
	restorePool(t, dir, forgeURL, cfg, 1)
}

func TestReviewQueueKeepsInterruptedActiveJob(t *testing.T) {
	var diffs atomic.Int32
	firstDiff := make(chan struct{})
	forge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/repos/acme/api/pulls/1":
			_ = json.NewEncoder(w).Encode(gitea.PullRequest{
				Number: 1, State: "open", Title: "Latest PR title", Head: gitea.BranchRef{SHA: "deadbeef"},
				Base: gitea.BranchRef{Repo: gitea.Repository{CloneURL: "https://example.invalid/acme/api.git"}},
			})
		case "/api/v1/repos/acme/api/pulls/1.diff":
			if diffs.Add(1) == 1 {
				close(firstDiff)
				<-r.Context().Done()
				return
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer forge.Close()
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Workers: 1, QueueSize: 1, Store: st, Metrics: metrics.NewCollector(), Gitea: gitea.NewClient(forge.URL, "token")}
	p := restorePool(t, dir, forge.URL, cfg, 0)
	if err := p.Enqueue(queuedPR(1)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	p.Start(ctx)
	defer func() {
		cancel()
		p.Wait()
	}()
	select {
	case <-firstDiff:
	case <-ctx.Done():
		t.Fatal("automatic review never reached the forge")
	}
	cancel()
	p.Wait()

	restarted := restorePool(t, dir, forge.URL, cfg, 1)
	job, _ := restarted.dequeue(t.Context())
	restarted.handleTrigger(t.Context(), 1, job)
	if got := diffs.Load(); got != 4 {
		t.Fatalf("expected one interrupted call and three retry attempts, got %d", got)
	}
	runs := st.RecentRuns()
	if reason := runs[len(runs)-1].Reason; reason != reviewReasonRetriesExhausted {
		t.Fatalf("retry exhaustion not visible in history: %s", reason)
	}
	if age, _ := restarted.QueueTelemetry(); age != 0 {
		t.Fatalf("drained queue reported nonzero age: %g", age)
	}
	restorePool(t, dir, forge.URL, cfg, 0)
}

func TestReviewQueueFiltersRecoveredPRsBeforeSideEffects(t *testing.T) {
	for _, tc := range []struct {
		name, state, sha, reason string
		draft, reviewed          bool
	}{
		{name: "closed", state: "closed", sha: "deadbeef", reason: reviewReasonPRClosed},
		{name: "moved", state: "open", sha: "feedface", reason: reviewReasonHeadChanged},
		{name: "draft", state: "open", sha: "deadbeef", draft: true, reason: reviewReasonDraft},
		{name: "reviewed", reviewed: true, reason: reviewReasonAlreadyReviewed},
		{name: "metadata unavailable", reason: reviewReasonMetadataUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			forge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/api/v1/repos/acme/api/pulls/1" || tc.reviewed {
					t.Errorf("unexpected forge request: %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if tc.state == "" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				_ = json.NewEncoder(w).Encode(gitea.PullRequest{
					Number: 1, State: tc.state, Draft: tc.draft, Head: gitea.BranchRef{SHA: tc.sha},
				})
			}))
			defer forge.Close()
			dir := t.TempDir()
			st, err := store.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			cfg := Config{SkipDrafts: true, Store: st, Gitea: gitea.NewClient(forge.URL, "token")}
			p := restorePool(t, dir, forge.URL, cfg, 0)
			trigger := queuedPR(1)
			if err := p.Enqueue(trigger); err != nil {
				t.Fatal(err)
			}
			if tc.reviewed {
				if err := st.RecordRun(store.RunRecord{
					PRKey: "acme/api#1", Kind: "pr_review", HeadSHA: trigger.HeadSHA, Status: "success",
				}); err != nil {
					t.Fatal(err)
				}
			}
			restarted := restorePool(t, dir, forge.URL, cfg, 1)
			job, _ := restarted.dequeue(t.Context())
			restarted.handleTrigger(t.Context(), 1, job)
			runs := st.RecentRuns()
			if actual := runs[len(runs)-1].Reason; actual != tc.reason {
				t.Fatalf("outcome = %q, want %q", actual, tc.reason)
			}
			restorePool(t, dir, forge.URL, cfg, 0)
		})
	}
}

func TestReviewQueueDoesNotReplayPotentiallyBilledInference(t *testing.T) {
	for _, err := range []error{
		fmt.Errorf("job timed out after invoking the model: %w", context.DeadlineExceeded),
		&gitea.HTTPError{Code: http.StatusServiceUnavailable},
	} {
		if !canReplayReview(DryRunResult{}, err) {
			t.Fatal("a timeout or forge 503 before billable model work should remain retryable")
		}
		if canReplayReview(DryRunResult{preventReplay: true}, err) {
			t.Fatal("a review with a potentially billed turn must not be automatically replayed")
		}
	}
}

func TestReviewQueueObservesInfistarRateLimitWithoutReplaying(t *testing.T) {
	var p Pool
	err := &llm.InfistarHTTPError{StatusCode: http.StatusTooManyRequests}
	p.observeUpstream(err)
	if p.opsFailures.Load() != 1 || canReplayReview(DryRunResult{preventReplay: true}, err) {
		t.Fatal("provider rate limit should be visible without re-running the review")
	}
	p.observeUpstream(&llm.InfistarHTTPError{StatusCode: http.StatusUnauthorized})
	if p.opsFailures.Load() != 1 {
		t.Fatal("invalid credentials are not a transient outage")
	}
	p.observeUpstream(nil)
	if p.opsFailures.Load() != 0 {
		t.Fatal("successful review did not clear the outage streak")
	}
}

func TestReviewQueueReportsCorruptFileWithoutReplacingIt(t *testing.T) {
	const forgeURL = "https://forge.example.invalid"
	dir := t.TempDir()
	cfg := Config{Gitea: gitea.NewClient(forgeURL, "token")}
	p := restorePool(t, dir, forgeURL, cfg, 0)
	name := fmt.Sprintf("%020d.json", 1)
	file := filepath.Join(p.spool.dir, name)
	const corrupt = `{"owner":"acme"`
	if err := os.WriteFile(file, []byte(corrupt), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewPool(cfg).RestoreReviewQueue(dir, forgeURL); err == nil || !strings.Contains(err.Error(), name) {
		t.Fatalf("expected corrupt queue file error, got %v", err)
	}
	data, err := os.ReadFile(file)
	if err != nil || string(data) != corrupt {
		t.Fatalf("corrupt queue file should be left untouched, got %q (err: %v)", data, err)
	}
}
