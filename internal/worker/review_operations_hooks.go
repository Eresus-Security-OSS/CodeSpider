package worker

func (p *Pool) reviewRunnable(job queuedReview) bool {
	t := job.ReviewTrigger
	return p.budget == nil || !isAutomaticReview(t) || !p.budget.blocked(t.Owner+"/"+t.Repo)
}

func (p *Pool) observeUpstream(err error) {
	if retryableReviewError(err) {
		p.opsFailures.Add(1)
	} else if err == nil {
		p.opsFailures.Store(0)
	}
}
