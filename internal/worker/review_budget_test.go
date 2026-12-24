package worker

import (
	"encoding/json"
	"os"
	"path/filepath"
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
