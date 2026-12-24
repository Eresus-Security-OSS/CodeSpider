package worker

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/gitea"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/store"
)

const (
	reviewStatusQueued     = "queued"
	reviewStatusStarted    = "started"
	reviewStatusSkipped    = "skipped"
	reviewStatusSuccess    = "success"
	reviewStatusFailed     = "failed"
	reviewStatusCanceled   = "canceled"
	reviewStatusStale      = "stale"
	reviewStatusSuperseded = "superseded"
	reviewStatusTimeout    = "timeout"

	reviewStageEnqueue     = "enqueue"
	reviewStageReview      = "review"
	reviewStageFilter      = "filter"
	reviewStageGate        = "gate"
	reviewStageVerify      = "verify"
	reviewStageHydrate     = "hydrate"
	reviewStageFetch       = "fetch"
	reviewStageAgent       = "agent"
	reviewStagePublication = "publication"
	reviewStageComplete    = "complete"
	reviewStageReconcile   = "reconcile"
	reviewStageWebhook     = "webhook"
	reviewStagePilot       = "pilot"

	reviewReasonQueued              = "review_queued"
	reviewReasonQueueFull           = "queue_full"
	reviewReasonQueueStorage        = "queue_storage_error"
	reviewReasonRetriesExhausted    = "retries_exhausted"
	reviewReasonStarted             = "review_started"
	reviewReasonPaused              = "paused"
	reviewReasonPRClosed            = "pr_closed"
	reviewReasonDraft               = "draft"
	reviewReasonBot                 = "bot"
	reviewReasonOwnPR               = "own_pr"
	reviewReasonAlreadyRunning      = "already_running"
	reviewReasonAlreadyReviewed     = "already_reviewed"
	reviewReasonRepoDisabled        = "repo_disabled"
	reviewReasonRepoSkipRule        = "repo_skip_rule"
	reviewReasonIgnoredPathsOnly    = "ignored_paths_only"
	reviewReasonHeadChanged         = "head_changed"
	reviewReasonSuperseded          = "newer_run_superseded"
	reviewReasonTimeout             = "job_timeout"
	reviewReasonPublicationFailed   = "publication_failed"
	reviewReasonReviewFailed        = "review_failed"
	reviewReasonMetadataUnavailable = "metadata_unavailable"
	reviewReasonDiffUnavailable     = "diff_unavailable"
	reviewReasonCanceled            = "run_canceled"
	reviewReasonCompleted           = "review_completed"
	ReviewReasonSilentPilot         = "silent_pilot"
)

var (
	errReviewTimeout    = errors.New("review job timed out")
	errReviewSuperseded = errors.New("review superseded by a newer run")
)

var reviewOutcomeCodes = map[string]map[string]map[string]struct{}{
	reviewStatusQueued: {
		reviewStageEnqueue: {reviewReasonQueued: {}},
	},
	reviewStatusStarted: {
		reviewStageReview: {reviewReasonStarted: {}},
	},
	reviewStatusSkipped: {
		reviewStageGate: {
			reviewReasonPaused:          {},
			reviewReasonAlreadyRunning:  {},
			reviewReasonAlreadyReviewed: {},
		},
		reviewStageFilter: {
			reviewReasonPRClosed:         {},
			reviewReasonDraft:            {},
			reviewReasonBot:              {},
			reviewReasonOwnPR:            {},
			reviewReasonRepoDisabled:     {},
			reviewReasonRepoSkipRule:     {},
			reviewReasonIgnoredPathsOnly: {},
		},
		reviewStageReconcile: {
			reviewReasonPaused:          {},
			reviewReasonAlreadyRunning:  {},
			reviewReasonAlreadyReviewed: {},
		},
		reviewStageWebhook: {
			reviewReasonDraft: {},
			reviewReasonBot:   {},
		},
		reviewStagePilot: {ReviewReasonSilentPilot: {}},
	},
	reviewStatusSuccess: {
		reviewStageComplete: {reviewReasonCompleted: {}},
	},
	reviewStatusFailed: {
		reviewStageEnqueue:     {reviewReasonQueueFull: {}, reviewReasonQueueStorage: {}},
		reviewStageReview:      {reviewReasonRetriesExhausted: {}},
		reviewStageHydrate:     {reviewReasonMetadataUnavailable: {}},
		reviewStageFetch:       {reviewReasonDiffUnavailable: {}},
		reviewStageAgent:       {reviewReasonReviewFailed: {}},
		reviewStagePublication: {reviewReasonPublicationFailed: {}},
	},
	reviewStatusCanceled: {
		reviewStageReview: {reviewReasonCanceled: {}},
	},
	reviewStatusStale: {
		reviewStageVerify: {reviewReasonHeadChanged: {}},
	},
	reviewStatusSuperseded: {
		reviewStageReview: {reviewReasonSuperseded: {}},
	},
	reviewStatusTimeout: {
		reviewStageReview: {reviewReasonTimeout: {}},
	},
}

// RecordReviewOutcome appends a validated automatic-review lifecycle event.
// The dry-run and offline paths do not write lifecycle records.
func (p *Pool) RecordReviewOutcome(t gitea.ReviewTrigger, status, stage, reason string) {
	p.recordReviewOutcome(t, status, stage, reason)
}

// RecordWebhookSkip records a webhook draft or bot prefilter result for a commit.
func (p *Pool) RecordWebhookSkip(owner, repo string, number int64, sha, reason string) {
	if reason != reviewReasonDraft && reason != reviewReasonBot {
		return
	}
	p.recordReviewOutcome(gitea.ReviewTrigger{
		Kind:     "pr_review",
		Owner:    owner,
		Repo:     repo,
		PRNumber: number,
		HeadSHA:  sha,
	}, reviewStatusSkipped, reviewStageWebhook, reason)
}

func (p *Pool) setReviewCommitStatus(ctx context.Context, t gitea.ReviewTrigger, state, description string) {
	if t.DryRun || p == nil || p.forge == nil {
		return
	}
	if err := p.forge.SetCommitStatus(ctx, t.Owner, t.Repo, t.HeadSHA, state, description); err != nil {
		p.recordReviewOutcome(t, reviewStatusFailed, reviewStagePublication, reviewReasonPublicationFailed)
	}
}

func (p *Pool) recordReviewOutcome(t gitea.ReviewTrigger, status, stage, reason string) bool {
	if p == nil {
		return false
	}
	p.historyMu.Lock()
	defer p.historyMu.Unlock()
	return p.appendReviewOutcome(t, status, stage, reason)
}

func (p *Pool) appendReviewOutcome(t gitea.ReviewTrigger, status, stage, reason string) bool {
	if p == nil || p.store == nil || !isAutomaticReview(t) || !validReviewHistoryMetadata(t) {
		return false
	}
	reasons, ok := reviewOutcomeCodes[status][stage]
	if !ok {
		return false
	}
	if _, ok := reasons[reason]; !ok {
		return false
	}

	rec := store.RunRecord{
		PRKey:      store.PRKey(strings.TrimSpace(t.Owner), strings.TrimSpace(t.Repo), t.PRNumber),
		Kind:       "pr_review",
		HeadSHA:    strings.TrimSpace(t.HeadSHA),
		Status:     status,
		Stage:      stage,
		Reason:     reason,
		FinishedAt: time.Now().UTC(),
	}
	if err := p.store.RecordRun(rec); err != nil {
		if p.logger != nil {
			p.logger.Warn("failed to persist review lifecycle event", "pr", rec.PRKey, "stage", stage, "reason", reason, "err", err)
		}
		return false
	}
	return true
}

func isAutomaticReview(t gitea.ReviewTrigger) bool {
	return t.Kind == "pr_review" && t.Command == "" && !t.DryRun && !t.Offline
}

func validReviewHistoryMetadata(t gitea.ReviewTrigger) bool {
	return strings.TrimSpace(t.Owner) != "" && strings.TrimSpace(t.Repo) != "" && t.PRNumber > 0 && strings.TrimSpace(t.HeadSHA) != ""
}
