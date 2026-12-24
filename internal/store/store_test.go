package store

import (
	"testing"
	"time"
)

func TestStorePersistenceAndQueries(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	prKey := PRKey("acme", "api", 7)
	if st.IsAlreadyReviewed(prKey, "sha1") {
		t.Fatal("expected unreviewed initially")
	}

	err = st.RecordRun(RunRecord{
		PRKey:          prKey,
		Kind:           "pr_review",
		HeadSHA:        "sha1",
		StepsUsed:      3,
		TokensUsed:     450,
		InlineComments: 2,
		DurationMs:     1200,
		Status:         "success",
		Stage:          "complete",
		Reason:         "review_completed",
		FinishedAt:     time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("RecordRun failed: %v", err)
	}

	if !st.IsAlreadyReviewed(prKey, "sha1") {
		t.Fatal("expected sha1 to be marked reviewed")
	}
	if got := st.LastReviewedSHA(prKey); got != "sha1" {
		t.Fatalf("expected LastReviewedSHA sha1, got %q", got)
	}
	if st.ReviewedPRCount() != 1 {
		t.Fatalf("expected ReviewedPRCount 1, got %d", st.ReviewedPRCount())
	}

	// Re-open from disk and verify durability
	st2, err := Open(dir)
	if err != nil {
		t.Fatalf("re-open failed: %v", err)
	}
	if !st2.IsAlreadyReviewed(prKey, "sha1") {
		t.Fatal("expected persisted SHA across reopen")
	}
	runs := st2.RecentRuns()
	if len(runs) != 1 || runs[0].DurationMs != 1200 || runs[0].Stage != "complete" || runs[0].Reason != "review_completed" {
		t.Fatalf("unexpected persisted runs: %+v", runs)
	}

	for i := 0; i < 120; i++ {
		if err := st2.RecordRun(RunRecord{
			PRKey:      prKey,
			Kind:       "pr_review",
			HeadSHA:    "sha-loop",
			Status:     "success",
			DurationMs: int64(i),
			FinishedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("RecordRun %d failed: %v", i, err)
		}
	}
	capped := st2.RecentRuns()
	if len(capped) != 100 || capped[len(capped)-1].DurationMs != 119 {
		t.Fatalf("expected 100 capped runs ending at 119, got len=%d last=%d", len(capped), capped[len(capped)-1].DurationMs)
	}
}

func TestListRunsExactRepoPreservesLegacySubstring(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"team/api#1", "team/api-tools#2", "other/api#3"} {
		if err := st.RecordRun(RunRecord{PRKey: key, Status: "success"}); err != nil {
			t.Fatal(err)
		}
	}
	legacy, legacyTotal := st.ListRuns(0, 10, "", "team/api")
	if legacyTotal != 2 || len(legacy) != 2 {
		t.Fatalf("legacy substring result count=%d total=%d", len(legacy), legacyTotal)
	}
	exact, exactTotal := st.ListRunsFiltered(0, 10, RunFilter{Repo: "team/api", ExactRepo: true})
	if exactTotal != 1 || len(exact) != 1 || exact[0].PRKey != "team/api#1" {
		t.Fatalf("exact repo result=%+v total=%d", exact, exactTotal)
	}
}

func TestListRunsHeadSHARequiresExactMatch(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, sha := range []string{"abc123", "abc1234", "ABC123"} {
		if err := st.RecordRun(RunRecord{PRKey: "team/api#12", HeadSHA: sha, Status: "success"}); err != nil {
			t.Fatal(err)
		}
	}
	got, total := st.ListRunsFiltered(0, 10, RunFilter{HeadSHA: "abc123"})
	if total != 1 || len(got) != 1 || got[0].HeadSHA != "abc123" {
		t.Fatalf("head SHA result=%+v total=%d", got, total)
	}
}

func TestSkippedRunDoesNotMarkCommitReviewed(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	prKey := PRKey("acme", "api", 17)
	if err := st.RecordRun(RunRecord{
		PRKey:      prKey,
		Kind:       "pr_review",
		HeadSHA:    "sha-skipped",
		Status:     "skipped",
		Stage:      "filter",
		Reason:     "draft",
		FinishedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if st.IsAlreadyReviewed(prKey, "sha-skipped") {
		t.Fatal("skipped commits must not be marked reviewed")
	}
}
