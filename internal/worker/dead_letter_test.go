package worker

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/gitea"
)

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
	q.forgetDeadLetter(trigger)
	if q.isDeadLetter(trigger) || len(q.ListDeadLetters()) != 0 {
		t.Fatal("forgotten dead letter remained active")
	}
	if _, err := os.Stat(paths[0]); !os.IsNotExist(err) {
		t.Fatalf("dead-letter file still exists: %v", err)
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
