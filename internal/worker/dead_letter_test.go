package worker

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/gitea"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/metrics"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/store"
)

func TestDeadLetterPersistenceFailureIncrementsQueueTelemetry(t *testing.T) {
	p := NewPool(Config{})
	p.recordQueueDiskError("failed to save exhausted review", os.ErrPermission)
	_, failures := p.QueueTelemetry()
	if failures != 1 {
		t.Fatalf("queue persistence failures = %d, want 1", failures)
	}
}

func TestDeadLetterStorePersistsOnlySafeReviewIdentity(t *testing.T) {
	dir := t.TempDir()
	p := &Pool{}
	if err := p.openDeadLetters(dir); err != nil {
		t.Fatal(err)
	}
	trigger := gitea.ReviewTrigger{Kind: "pr_review", Owner: "acme", Repo: "api", PRNumber: 7, HeadSHA: "abc123", CommentBy: "operator-secret", Instruction: "private instruction"}
	if err := p.rememberExhausted(trigger); err != nil {
		t.Fatal(err)
	}
	items := p.ListDeadLetters()
	if len(items) != 1 || items[0].HeadSHA != "abc123" || items[0].Stage != reviewStageReview || items[0].Reason != reviewReasonRetriesExhausted || !p.isDeadLetter(trigger) {
		t.Fatalf("unexpected dead letters: %+v", items)
	}
	paths, err := filepath.Glob(filepath.Join(dir, "dead-letters", "*.json"))
	if err != nil || len(paths) != 1 {
		t.Fatalf("dead-letter files = %v, err=%v", paths, err)
	}
	data, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"operator-secret", "private instruction"} {
		if strings.Contains(string(data), secret) {
			t.Fatalf("persisted sensitive trigger field %q", secret)
		}
	}
	q := &Pool{}
	if err := q.openDeadLetters(dir); err != nil {
		t.Fatal(err)
	}
	if got := q.ListDeadLetters(); len(got) != 1 || got[0].Owner != "acme" {
		t.Fatalf("restored dead letters: %+v", got)
	}
	key, _ := queueKey(trigger)
	q.historyMu.Lock()
	q.inFlight = map[reviewQueueKey]struct{}{key: {}}
	q.historyMu.Unlock()
	if err := q.DismissDeadLetter(trigger.Owner, trigger.Repo, trigger.PRNumber, trigger.HeadSHA); err != ErrDeadLetterActive {
		t.Fatalf("active dismissal error = %v, want conflict", err)
	}
	q.historyMu.Lock()
	delete(q.inFlight, key)
	q.historyMu.Unlock()
	if err := q.DismissDeadLetter(trigger.Owner, trigger.Repo, trigger.PRNumber, trigger.HeadSHA); err != nil {
		t.Fatal(err)
	}
	if q.isDeadLetter(trigger) || len(q.ListDeadLetters()) != 0 {
		t.Fatal("dismissed dead letter remained active")
	}
	if _, err := os.Stat(paths[0]); !os.IsNotExist(err) {
		t.Fatalf("dead-letter file still exists: %v", err)
	}
	if err := q.DismissDeadLetter(trigger.Owner, trigger.Repo, trigger.PRNumber, trigger.HeadSHA); !os.IsNotExist(err) {
		t.Fatalf("second dismissal error = %v, want not-exist", err)
	}
}

func TestRequeueDeadLetterPreservesForkAndRefreshesLiveHead(t *testing.T) {
	pr := gitea.PullRequest{
		Number: 7,
		State:  "open",
		Title:  "Update API",
		User:   gitea.User{Username: "contributor"},
		Base: gitea.BranchRef{
			Ref:  "main",
			Repo: gitea.Repository{ID: 1, FullName: "acme/api", CloneURL: "https://gitea.local/acme/api.git"},
		},
		Head: gitea.BranchRef{
			Ref:  "change",
			SHA:  "deadbeef",
			Repo: gitea.Repository{ID: 2, FullName: "contributor/api"},
		},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(pr)
	}))
	defer server.Close()

	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pool := NewPool(Config{Gitea: gitea.NewClient(server.URL, "test-token"), Store: st, Metrics: metrics.NewCollector()})
	if err := pool.openDeadLetters(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	dead := gitea.ReviewTrigger{Kind: "pr_review", Owner: "acme", Repo: "api", PRNumber: 7, HeadSHA: "deadbeef"}
	if err := pool.rememberExhausted(dead); err != nil {
		t.Fatal(err)
	}

	if queued, err := pool.RequeueDeadLetter(context.Background(), "acme", "api", 7, "deadbeef"); err != nil || !queued {
		t.Fatalf("requeue result = (%t, %v), want queued", queued, err)
	}
	if queued, err := pool.RequeueDeadLetter(context.Background(), "acme", "api", 7, "deadbeef"); err != nil || queued {
		t.Fatalf("duplicate requeue result = (%t, %v), want coalesced duplicate", queued, err)
	}
	job, ok := pool.dequeue(context.Background())
	if !ok {
		t.Fatal("requeued review was not available")
	}
	if !job.recovered || !job.IsFork {
		t.Fatalf("requeued review lost refresh or fork metadata: %+v", job)
	}

	pr.Head.SHA = "changed-head"
	ready, err := pool.refreshRecoveredReview(context.Background(), &job.ReviewTrigger)
	if err != nil {
		t.Fatalf("refresh failed: %v", err)
	}
	if ready {
		t.Fatal("review remained eligible after live head changed")
	}
	if got := pool.QueueDepth(); got != 0 {
		t.Fatalf("changed-head replay unexpectedly queued another review: depth=%d", got)
	}
}

func TestListDeadLettersPageUsesStableSHAOrderAndTrueTotal(t *testing.T) {
	exhausted := time.Date(2025, time.January, 2, 3, 4, 5, 0, time.UTC)
	entries := make(map[reviewQueueKey]DeadLetter, maxDeadLetterList+2)
	for i := maxDeadLetterList + 1; i >= 0; i-- {
		sha := fmt.Sprintf("%05d", i)
		item := DeadLetter{
			Owner: "acme", Repo: "api", PRNumber: 7, HeadSHA: sha,
			Exhausted: exhausted, Stage: reviewStageReview, Reason: reviewReasonRetriesExhausted,
		}
		entries[deadLetterKey(item)] = item
	}
	p := &Pool{deadLetters: &deadLetterStore{entries: entries}}

	first, total := p.ListDeadLettersPage(0, maxDeadLetterList)
	if total != maxDeadLetterList+2 || len(first) != maxDeadLetterList || first[0].HeadSHA != "00000" || first[len(first)-1].HeadSHA != "00999" {
		t.Fatalf("first page: total=%d len=%d first=%q last=%q", total, len(first), first[0].HeadSHA, first[len(first)-1].HeadSHA)
	}
	second, secondTotal := p.ListDeadLettersPage(maxDeadLetterList, maxDeadLetterList)
	if secondTotal != total || len(second) != 2 || second[0].HeadSHA != "01000" || second[1].HeadSHA != "01001" {
		t.Fatalf("second page: total=%d items=%+v", secondTotal, second)
	}
	if got := p.ListDeadLetters(); len(got) != maxDeadLetterList {
		t.Fatalf("legacy list size=%d, want %d", len(got), maxDeadLetterList)
	}
}

func TestDeadLetterStoreIgnoresManualTriggers(t *testing.T) {
	p := &Pool{}
	if err := p.openDeadLetters(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if err := p.rememberExhausted(gitea.ReviewTrigger{Kind: "pr_review", Command: "redteam", Owner: "acme", Repo: "api", PRNumber: 7, HeadSHA: "abc123"}); err != nil {
		t.Fatal(err)
	}
	if len(p.ListDeadLetters()) != 0 {
		t.Fatal("manual trigger was dead-lettered")
	}
	if err := p.rememberExhausted(gitea.ReviewTrigger{Kind: "pr_review", Owner: "acme", Repo: "api", PRNumber: 7, HeadSHA: "abc123"}); err != nil {
		t.Fatal(err)
	}
	items := p.ListDeadLetters()
	if len(items) != 1 || items[0].Exhausted.After(time.Now()) {
		t.Fatalf("unexpected automatic dead letter: %+v", items)
	}
}
