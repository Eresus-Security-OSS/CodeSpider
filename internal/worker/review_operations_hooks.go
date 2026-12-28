package worker

import (
	"errors"
	"net/http"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/llm"
)

func (p *Pool) reviewRunnable(job queuedReview) bool {
	t := job.ReviewTrigger
	return p.budget == nil || !isAutomaticReview(t) || !p.budget.blocked(t.Owner+"/"+t.Repo)
}

func (p *Pool) observeUpstream(err error) {
	var native *llm.InfistarHTTPError
	if retryableReviewError(err) || (errors.As(err, &native) &&
		(native.StatusCode == http.StatusTooManyRequests || native.StatusCode >= 500)) {
		p.opsFailures.Add(1)
	} else if err == nil {
		p.opsFailures.Store(0)
	}
}
