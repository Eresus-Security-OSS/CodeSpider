package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/gitea"
)

const (
	maxDeadLetterFileBytes = 1 << 20
	maxDeadLetterEntries   = 10000
	maxDeadLetterList      = 1000
)

// DeadLetter is the safe, non-secret summary of an exhausted automatic review.
type DeadLetter struct {
	Owner     string    `json:"owner"`
	Repo      string    `json:"repo"`
	PRNumber  int64     `json:"pr_number"`
	HeadSHA   string    `json:"head_sha"`
	Exhausted time.Time `json:"exhausted_at"`
	Stage     string    `json:"stage"`
	Reason    string    `json:"reason"`
}

type deadLetterStore struct {
	mu      sync.RWMutex
	dir     string
	entries map[reviewQueueKey]DeadLetter
}

func (p *Pool) openDeadLetters(dir string) error {
	dir = filepath.Join(dir, "dead-letters")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	s := &deadLetterStore{dir: dir, entries: make(map[reviewQueueKey]DeadLetter)}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("invalid dead letter file %q", entry.Name())
		}
		f, err := os.Open(filepath.Join(dir, entry.Name()))
		if err != nil {
			return err
		}
		data, readErr := io.ReadAll(io.LimitReader(f, maxDeadLetterFileBytes+1))
		closeErr := f.Close()
		if readErr != nil {
			return readErr
		}
		if closeErr != nil {
			return closeErr
		}
		var item DeadLetter
		if len(data) > maxDeadLetterFileBytes || json.Unmarshal(data, &item) != nil || !validDeadLetter(item) || entry.Name() != deadLetterFilename(item) {
			return fmt.Errorf("invalid dead letter record %q", entry.Name())
		}
		key := deadLetterKey(item)
		if _, exists := s.entries[key]; exists {
			return fmt.Errorf("duplicate dead letter record %q", entry.Name())
		}
		if len(s.entries) >= maxDeadLetterEntries {
			return errors.New("dead letter ledger exceeds capacity")
		}
		s.entries[key] = item
	}
	p.deadLetters = s
	return nil
}

func validDeadLetter(d DeadLetter) bool {
	return strings.TrimSpace(d.Owner) != "" && strings.TrimSpace(d.Repo) != "" && d.PRNumber > 0 && strings.TrimSpace(d.HeadSHA) != "" && !d.Exhausted.IsZero() && d.Stage == reviewStageReview && d.Reason == reviewReasonRetriesExhausted
}

func deadLetterKey(d DeadLetter) reviewQueueKey {
	return reviewQueueKey{owner: d.Owner, repo: d.Repo, number: d.PRNumber, sha: d.HeadSHA}
}

func deadLetterFilename(d DeadLetter) string {
	identity := fmt.Sprintf("%s\x00%s\x00%d\x00%s", d.Owner, d.Repo, d.PRNumber, d.HeadSHA)
	sum := sha256.Sum256([]byte(identity))
	return hex.EncodeToString(sum[:]) + ".json"
}

func (p *Pool) rememberExhausted(t gitea.ReviewTrigger) error {
	if p.deadLetters == nil || !isAutomaticReview(t) || !validReviewHistoryMetadata(t) {
		return nil
	}
	d := DeadLetter{Owner: t.Owner, Repo: t.Repo, PRNumber: t.PRNumber, HeadSHA: t.HeadSHA, Exhausted: time.Now().UTC(), Stage: reviewStageReview, Reason: reviewReasonRetriesExhausted}
	key := deadLetterKey(d)
	s := p.deadLetters
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.entries[key]; ok {
		return nil
	}
	if len(s.entries) >= maxDeadLetterEntries {
		return errors.New("dead letter ledger is full")
	}
	data, err := json.Marshal(d)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, ".pending-")
	if err != nil {
		return err
	}
	name := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(name)
		}
	}()
	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(name, filepath.Join(s.dir, deadLetterFilename(d))); err != nil {
		return err
	}
	s.entries[key] = d
	committed = true
	return nil
}

func (p *Pool) forgetDeadLetter(t gitea.ReviewTrigger) {
	if p.deadLetters == nil {
		return
	}
	key, ok := queueKey(t)
	if !ok {
		return
	}
	s := p.deadLetters
	s.mu.Lock()
	defer s.mu.Unlock()
	item, exists := s.entries[key]
	if !exists {
		return
	}
	if err := os.Remove(filepath.Join(s.dir, deadLetterFilename(item))); err != nil && !errors.Is(err, os.ErrNotExist) {
		return
	}
	delete(s.entries, key)
}

func (p *Pool) isDeadLetter(t gitea.ReviewTrigger) bool {
	if p.deadLetters == nil {
		return false
	}
	key, ok := queueKey(t)
	if !ok {
		return false
	}
	p.deadLetters.mu.RLock()
	_, found := p.deadLetters.entries[key]
	p.deadLetters.mu.RUnlock()
	return found
}

// DeadLetterLedgerStatus reports current usage and the fixed insertion limit.
func (p *Pool) DeadLetterLedgerStatus() (used, capacity int) {
	if p.deadLetters == nil {
		return 0, maxDeadLetterEntries
	}
	p.deadLetters.mu.RLock()
	used = len(p.deadLetters.entries)
	p.deadLetters.mu.RUnlock()
	return used, maxDeadLetterEntries
}

// ListDeadLetters returns the first page of exhausted automatic reviews.
func (p *Pool) ListDeadLetters() []DeadLetter {
	items, _ := p.ListDeadLettersPage(0, maxDeadLetterList)
	return items
}

// ListDeadLettersPage returns a bounded page in oldest-first order and the total
// number of exhausted reviews, independent of the requested page.
func (p *Pool) ListDeadLettersPage(offset, limit int) ([]DeadLetter, int) {
	if p.deadLetters == nil {
		return []DeadLetter{}, 0
	}
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 || limit > maxDeadLetterList {
		limit = maxDeadLetterList
	}
	p.deadLetters.mu.RLock()
	total := len(p.deadLetters.entries)
	out := make([]DeadLetter, 0, total)
	for _, item := range p.deadLetters.entries {
		out = append(out, item)
	}
	p.deadLetters.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if !a.Exhausted.Equal(b.Exhausted) {
			return a.Exhausted.Before(b.Exhausted)
		}
		if a.Owner != b.Owner {
			return a.Owner < b.Owner
		}
		if a.Repo != b.Repo {
			return a.Repo < b.Repo
		}
		if a.PRNumber != b.PRNumber {
			return a.PRNumber < b.PRNumber
		}
		return a.HeadSHA < b.HeadSHA
	})
	if offset >= total {
		return []DeadLetter{}, total
	}
	end := total
	if limit < total-offset {
		end = offset + limit
	}
	return out[offset:end], total
}

// ErrDeadLetterIneligible indicates that a dead letter no longer qualifies for replay.
var ErrDeadLetterIneligible = errors.New("dead letter is not eligible for replay")

// ErrDeadLetterActive indicates that the review is still queued or running.
var ErrDeadLetterActive = errors.New("dead letter is still active")

// DismissDeadLetter removes one exhausted review by its exact identity. It
// refuses to remove a review while that identity is queued or running.
func (p *Pool) DismissDeadLetter(owner, repo string, number int64, sha string) error {
	if p.deadLetters == nil {
		return errors.New("dead letter ledger unavailable")
	}
	key := reviewQueueKey{owner: owner, repo: repo, number: number, sha: sha}
	p.historyMu.Lock()
	defer p.historyMu.Unlock()
	if _, active := p.inFlight[key]; active {
		return ErrDeadLetterActive
	}
	s := p.deadLetters
	s.mu.Lock()
	defer s.mu.Unlock()
	item, exists := s.entries[key]
	if !exists {
		return os.ErrNotExist
	}
	if err := os.Remove(filepath.Join(s.dir, deadLetterFilename(item))); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	delete(s.entries, key)
	return nil
}

// RequeueDeadLetter replays only an automatic review, and only while the live PR
// still points at the exhausted SHA. It deliberately does not accept commands.
func (p *Pool) RequeueDeadLetter(ctx context.Context, owner, repo string, number int64, sha string) (bool, error) {
	if p.deadLetters == nil || p.forge == nil {
		return false, errors.New("dead letter replay unavailable")
	}
	p.deadLetters.mu.RLock()
	item, found := p.deadLetters.entries[reviewQueueKey{owner: owner, repo: repo, number: number, sha: sha}]
	p.deadLetters.mu.RUnlock()
	if !found {
		return false, os.ErrNotExist
	}
	pr, err := p.forge.GetPullRequest(ctx, owner, repo, number)
	if err != nil {
		return false, err
	}
	if pr.State != "open" || pr.Merged || pr.Head.SHA == "" || !strings.EqualFold(pr.Head.SHA, item.HeadSHA) {
		return false, ErrDeadLetterIneligible
	}
	if p.store != nil && p.store.IsPaused(fmt.Sprintf("%s/%s#%d", owner, repo, number)) {
		return false, ErrDeadLetterIneligible
	}
	if reason := p.automaticReviewSkip(pr); reason != "" {
		return false, ErrDeadLetterIneligible
	}
	trigger := gitea.ReviewTrigger{Kind: "pr_review", Owner: item.Owner, Repo: item.Repo, PRNumber: item.PRNumber, HeadSHA: item.HeadSHA}
	p.populateReviewTrigger(&trigger, pr)
	queued, err := p.enqueueReview(queuedReview{ReviewTrigger: trigger, recovered: true, deadLetterReplay: true})
	return queued, err
}
