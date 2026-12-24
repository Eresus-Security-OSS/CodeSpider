package worker

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReviewBudgetPersistsAndBlocksUntilDailyReset(t *testing.T) {
	dir := t.TempDir()
	p := &Pool{}
	if err := p.openReviewBudget(dir, 100, time.Minute); err != nil {
		t.Fatal(err)
	}
	res, ok := p.budget.begin("owner/repo")
	if !ok {
		t.Fatal("first review was not admitted")
	}
	if _, ok := p.budget.begin("owner/repo"); ok {
		t.Fatal("same repository admitted concurrent review")
	}
	if err := p.budget.finish(res, 100, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if !p.budget.blocked("owner/repo") {
		t.Fatal("exhausted budget did not block admission")
	}
	if p.budget.blocked("other/repo") {
		t.Fatal("one repository's usage blocked another repository")
	}
	p2 := &Pool{}
	if err := p2.openReviewBudget(dir, 100, time.Minute); err != nil {
		t.Fatal(err)
	}
	status := p2.BudgetStatus()
	if status.TokensUsed != 100 || status.DurationUsedMs != 10_000 || !status.Enabled {
		t.Fatalf("restored status = %#v", status)
	}
}

func TestReviewBudgetFinishAtCreditsCompletionDayAndOverlappingDuration(t *testing.T) {
	dir := t.TempDir()
	p := &Pool{}
	if err := p.openReviewBudget(dir, 100, time.Minute); err != nil {
		t.Fatal(err)
	}
	res, ok := p.budget.begin("owner/repo")
	if !ok {
		t.Fatal("review was not admitted")
	}

	completedAt := time.Now().UTC().Truncate(24 * time.Hour).Add(1500 * time.Millisecond)
	res.day = utcBudgetDay(completedAt.AddDate(0, 0, -1))
	p.budget.mu.Lock()
	p.budget.day = res.day
	p.budget.repos = map[string]reviewBudgetUsage{"owner/repo": {TokensUsed: 80, DurationUsedMs: 90_000}}
	p.budget.mu.Unlock()
	if err := p.budget.finishAt(res, 42, 3500*time.Millisecond, completedAt); err != nil {
		t.Fatal(err)
	}
	status := p.BudgetStatus()
	if status.Day != utcBudgetDay(completedAt) || status.TokensUsed != 42 || status.DurationUsedMs != 1500 {
		t.Fatalf("completion-day usage = %#v", status)
	}

	restarted := &Pool{}
	if err := restarted.openReviewBudget(dir, 100, time.Minute); err != nil {
		t.Fatal(err)
	}
	restored := restarted.BudgetStatus()
	if restored.Day != status.Day || restored.TokensUsed != 42 || restored.DurationUsedMs != 1500 {
		t.Fatalf("restored completion-day usage = %#v", restored)
	}
}

func TestReviewBudgetIgnoresOldDayRecordOnRestore(t *testing.T) {
	dir := t.TempDir()
	yesterday := utcBudgetDay(time.Now().UTC().AddDate(0, 0, -1))
	record, err := json.Marshal(reviewBudgetRecord{
		Day: yesterday,
		Repos: map[string]reviewBudgetUsage{
			"owner/repo": {TokensUsed: 9, DurationUsedMs: 700},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "review-budget.json"), record, 0o600); err != nil {
		t.Fatal(err)
	}
	p := &Pool{}
	if err := p.openReviewBudget(dir, 100, time.Minute); err != nil {
		t.Fatal(err)
	}
	if status := p.BudgetStatus(); status.TokensUsed != 0 || status.DurationUsedMs != 0 {
		t.Fatalf("old-day usage restored: %#v", status)
	}
}

func TestReviewBudgetAccountsFailedUsageAndReleasesPermit(t *testing.T) {
	p := &Pool{}
	if err := p.openReviewBudget(t.TempDir(), 50, time.Minute); err != nil {
		t.Fatal(err)
	}
	res, ok := p.budget.begin("repo")
	if !ok {
		t.Fatal("review was not admitted")
	}
	if err := p.budget.finish(res, 12, 2500*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if p.budget.blocked("repo") {
		t.Fatal("permit remained held after completion")
	}
	status := p.BudgetStatus()
	if status.TokensUsed != 12 || status.DurationUsedMs != 2500 {
		t.Fatalf("usage was not accounted: %#v", status)
	}
}

func TestReviewBudgetZeroDimensionIsUnlimited(t *testing.T) {
	p := &Pool{}
	if err := p.openReviewBudget(t.TempDir(), 0, time.Minute); err != nil {
		t.Fatal(err)
	}
	res, ok := p.budget.begin("repo-a")
	if !ok {
		t.Fatal("review was not admitted")
	}
	if err := p.budget.finish(res, 100000, time.Second); err != nil {
		t.Fatal(err)
	}
	if p.budget.blocked("repo-a") {
		t.Fatal("unlimited token dimension blocked review")
	}
	if p.budget.blocked("repo-b") {
		t.Fatal("independent repository was blocked")
	}
}

func TestReviewBudgetRejectsRecordLargerThanReadLimit(t *testing.T) {
	dir := t.TempDir()
	recordPath := filepath.Join(dir, "review-budget.json")
	if err := os.WriteFile(recordPath, []byte(strings.Repeat("x", maxReviewBudgetRecordBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}

	p := &Pool{}
	if err := p.openReviewBudget(dir, 10, time.Second); err == nil || err.Error() != "review budget record is too large" {
		t.Fatalf("oversized record error = %v", err)
	}
}

func TestReviewBudgetPersistenceLimitPreservesUsageAndFile(t *testing.T) {
	dir := t.TempDir()
	p := &Pool{}
	if err := p.openReviewBudget(dir, 10, time.Second); err != nil {
		t.Fatal(err)
	}
	recordPath := filepath.Join(dir, "review-budget.json")
	if err := p.budget.persistLocked(p.budget.repos); err != nil {
		t.Fatal(err)
	}
	originalFile, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}

	p.budget.mu.Lock()
	p.budget.repos = make(map[string]reviewBudgetUsage, 6000)
	for i := range 6000 {
		p.budget.repos[strings.Repeat("r", 200)+string(rune(i+1))] = reviewBudgetUsage{TokensUsed: 1}
	}
	before := p.budget.repos
	p.budget.mu.Unlock()
	res := budgetReservation{day: p.budget.day, repo: "new/repo"}
	if err := p.budget.finish(res, 5, time.Second); err == nil || err.Error() != "review budget record is too large" {
		t.Fatalf("oversized persistence error = %v", err)
	}

	p.budget.mu.Lock()
	if _, exists := p.budget.repos["new/repo"]; exists {
		t.Fatal("failed persistence changed in-process usage")
	}
	if len(p.budget.repos) != len(before) {
		t.Fatalf("in-process usage count = %d, want %d", len(p.budget.repos), len(before))
	}
	p.budget.mu.Unlock()
	persisted, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(persisted) != string(originalFile) {
		t.Fatal("failed persistence replaced the existing ledger")
	}
}

func TestReviewBudgetRejectsCorruptRecordAndDisabledStatus(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "review-budget.json"), []byte(`{"day":"bad"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	p := &Pool{}
	if err := p.openReviewBudget(dir, 10, time.Second); err == nil {
		t.Fatal("corrupt persisted state accepted")
	}
	if err := p.openReviewBudget(dir, 0, 0); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(p.BudgetStatus())
	if err != nil || string(data) != `{"enabled":false}` {
		t.Fatalf("disabled status JSON = %s, err=%v", data, err)
	}
}
