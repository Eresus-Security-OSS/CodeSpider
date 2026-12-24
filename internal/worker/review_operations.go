package worker

import (
	"errors"
	"path/filepath"
	"time"
)

// OpenReviewOperations opens forge-scoped state after restoring the review queue.
func (p *Pool) OpenReviewOperations(tokens int64, duration time.Duration) error {
	if p.spool == nil {
		return errors.New("review queue must be opened before review operations")
	}
	dir := filepath.Join(p.spool.dir, "operations")
	if err := p.openDeadLetters(dir); err != nil {
		return err
	}
	return p.openReviewBudget(dir, tokens, duration)
}
