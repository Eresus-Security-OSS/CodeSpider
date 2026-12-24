package worker

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const maxReviewBudgetRecordBytes = 1 << 20

// ReviewBudgetStatus is a JSON-safe snapshot of configured daily limits and usage.
type ReviewBudgetStatus struct {
	Enabled         bool                         `json:"enabled"`
	Day             string                       `json:"day,omitempty"`
	TokenLimit      int64                        `json:"token_limit,omitempty"`
	DurationLimitMs int64                        `json:"duration_limit_ms,omitempty"`
	TokensUsed      int64                        `json:"tokens_used,omitempty"`
	DurationUsedMs  int64                        `json:"duration_used_ms,omitempty"`
	NextReset       time.Time                    `json:"next_reset,omitzero"`
	Repositories    map[string]reviewBudgetUsage `json:"repositories,omitempty"`
}

type reviewBudgetUsage struct {
	TokensUsed     int64 `json:"tokens_used"`
	DurationUsedMs int64 `json:"duration_used_ms"`
}

type reviewBudgetRecord struct {
	Day   string                       `json:"day"`
	Repos map[string]reviewBudgetUsage `json:"repos"`
}

type budgetReservation struct {
	day  string
	repo string
}

type reviewBudget struct {
	mu            sync.Mutex
	path          string
	tokenLimit    int64
	durationLimit time.Duration
	day           string
	repos         map[string]reviewBudgetUsage
	inFlight      map[string]bool
}

// openReviewBudget configures the optional daily automatic-review budget under dir.
// A zero limit disables that dimension; both zero limits disable the budget.
func (p *Pool) openReviewBudget(dir string, tokens int64, duration time.Duration) error {
	if tokens < 0 || duration < 0 {
		return errors.New("review budget limits cannot be negative")
	}
	if tokens == 0 && duration == 0 {
		p.budget = nil
		return nil
	}
	if strings.TrimSpace(dir) == "" {
		return errors.New("invalid review budget directory")
	}
	b := &reviewBudget{path: filepath.Join(dir, "review-budget.json"), tokenLimit: tokens, durationLimit: duration, inFlight: make(map[string]bool)}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b.day = utcBudgetDay(time.Now())
	f, err := os.Open(b.path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err == nil {
		data, readErr := io.ReadAll(io.LimitReader(f, maxReviewBudgetRecordBytes+1))
		closeErr := f.Close()
		if readErr != nil {
			return readErr
		}
		if closeErr != nil {
			return closeErr
		}
		if len(data) > maxReviewBudgetRecordBytes {
			return errors.New("review budget record is too large")
		}
		var rec reviewBudgetRecord
		if json.Unmarshal(data, &rec) != nil || !validBudgetRecord(rec) {
			return errors.New("invalid review budget record")
		}
		if rec.Day == b.day {
			b.repos = rec.Repos
		}
	}
	if b.repos == nil {
		b.repos = make(map[string]reviewBudgetUsage)
	}
	p.budget = b
	return nil
}

func validBudgetRecord(rec reviewBudgetRecord) bool {
	if len(rec.Day) != len("2006-01-02") || rec.Repos == nil {
		return false
	}
	if _, err := time.Parse("2006-01-02", rec.Day); err != nil {
		return false
	}
	for repo, usage := range rec.Repos {
		if canonicalBudgetRepo(repo) == "" || usage.TokensUsed < 0 || usage.DurationUsedMs < 0 {
			return false
		}
	}
	return true
}

func canonicalBudgetRepo(repo string) string { return strings.ToLower(strings.TrimSpace(repo)) }
func utcBudgetDay(t time.Time) string        { return t.UTC().Format("2006-01-02") }

func (b *reviewBudget) rotateLocked(now time.Time) {
	day := utcBudgetDay(now)
	if day != b.day {
		b.day, b.repos = day, make(map[string]reviewBudgetUsage)
	}
}

func (b *reviewBudget) begin(repo string) (budgetReservation, bool) {
	if b == nil {
		return budgetReservation{}, true
	}
	repo = canonicalBudgetRepo(repo)
	if repo == "" {
		return budgetReservation{}, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rotateLocked(time.Now())
	if b.blockedLocked(repo) {
		return budgetReservation{}, false
	}
	b.inFlight[repo] = true
	return budgetReservation{day: b.day, repo: repo}, true
}

func (b *reviewBudget) blocked(repo string) bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rotateLocked(time.Now())
	return b.blockedLocked(canonicalBudgetRepo(repo))
}

func (b *reviewBudget) blockedLocked(repo string) bool {
	usage := b.repos[repo]
	return repo == "" || b.inFlight[repo] || (b.tokenLimit > 0 && usage.TokensUsed >= b.tokenLimit) || (b.durationLimit > 0 && usage.DurationUsedMs >= b.durationLimit.Milliseconds())
}

func (b *reviewBudget) finish(res budgetReservation, tokens int, duration time.Duration) error {
	return b.finishAt(res, tokens, duration, time.Now())
}

func (b *reviewBudget) finishAt(res budgetReservation, tokens int, duration time.Duration, completedAt time.Time) error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.inFlight, res.repo)
	b.rotateLocked(completedAt)
	if res.repo == "" {
		return nil
	}
	if tokens < 0 {
		tokens = 0
	}
	if duration < 0 {
		duration = 0
	}
	dayStart, err := time.Parse("2006-01-02", b.day)
	if err != nil {
		return err
	}
	dayStart = dayStart.UTC()
	startedAt := completedAt.Add(-duration)
	if startedAt.Before(dayStart) {
		duration = completedAt.Sub(dayStart)
		if duration < 0 {
			duration = 0
		}
	}
	usage := b.repos[res.repo]
	usage.TokensUsed = saturatingAdd(usage.TokensUsed, int64(tokens))
	usage.DurationUsedMs = saturatingAdd(usage.DurationUsedMs, duration.Milliseconds())
	repos := make(map[string]reviewBudgetUsage, len(b.repos)+1)
	for repo, current := range b.repos {
		repos[repo] = current
	}
	repos[res.repo] = usage
	if err := b.persistLocked(repos); err != nil {
		return err
	}
	b.repos = repos
	return nil
}

func saturatingAdd(a, c int64) int64 {
	if c > 0 && a > int64(^uint64(0)>>1)-c {
		return int64(^uint64(0) >> 1)
	}
	return a + c
}

func (b *reviewBudget) persistLocked(repos map[string]reviewBudgetUsage) error {
	data, err := json.Marshal(reviewBudgetRecord{Day: b.day, Repos: repos})
	if err != nil {
		return err
	}
	if len(data) > maxReviewBudgetRecordBytes {
		return errors.New("review budget record is too large")
	}
	f, err := os.CreateTemp(filepath.Dir(b.path), ".review-budget-")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(name, b.path)
}

func (p *Pool) BudgetStatus() ReviewBudgetStatus {
	b := p.budget
	if b == nil {
		return ReviewBudgetStatus{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rotateLocked(time.Now())
	var tokens, durationMs int64
	repos := make(map[string]reviewBudgetUsage, len(b.repos))
	for repo, usage := range b.repos {
		repos[repo] = usage
		tokens = saturatingAdd(tokens, usage.TokensUsed)
		durationMs = saturatingAdd(durationMs, usage.DurationUsedMs)
	}
	return ReviewBudgetStatus{Enabled: true, Day: b.day, TokenLimit: b.tokenLimit, DurationLimitMs: b.durationLimit.Milliseconds(), TokensUsed: tokens, DurationUsedMs: durationMs, NextReset: nextBudgetReset(b.day), Repositories: repos}
}

func nextBudgetReset(day string) time.Time {
	t, err := time.Parse("2006-01-02", day)
	if err != nil {
		return time.Time{}
	}
	return t.UTC().Add(24 * time.Hour)
}
