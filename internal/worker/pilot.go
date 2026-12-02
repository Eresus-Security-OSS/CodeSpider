package worker

import (
	"context"
	"errors"
	"strings"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/gitea"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/pilot"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/store"
)

// routeSilentPilot intercepts only automatic PR reviews. It never falls back
// to publication when a pilot review fails or another worker owns the commit.
func (p *Pool) routeSilentPilot(ctx context.Context, t gitea.ReviewTrigger) (bool, error) {
	if p.pilot == nil || t.Kind != "pr_review" || t.Command != "" || t.DryRun {
		return false, nil
	}
	repo := t.Owner + "/" + t.Repo
	prKey := store.PRKey(t.Owner, t.Repo, t.PRNumber)
	active := p.pilot.Active(repo)
	if p.pilot.HasCommit(repo, prKey, t.HeadSHA) {
		p.RecordReviewOutcome(t, "skipped", "pilot", "silent_pilot")
		return true, nil
	}
	if !active || p.store.IsPaused(prKey) || (p.store != nil && p.store.IsAlreadyReviewed(prKey, t.HeadSHA)) {
		return false, nil
	}
	if !p.pilot.Claim(repo, prKey, t.HeadSHA) {
		return true, nil
	}
	defer p.pilot.Release(repo, prKey, t.HeadSHA)
	p.RecordReviewOutcome(t, "skipped", "pilot", "silent_pilot")

	ctx, cancel := context.WithTimeout(ctx, p.jobTimeout)
	defer cancel()
	rec := pilot.Record{PRKey: prKey, SHA: t.HeadSHA, Result: "completed"}
	var err error
	if err = p.checkPilotHead(ctx, t); err == nil {
		t.DryRun, t.Offline = true, true
		var result DryRunResult
		result, err = p.runJob(ctx, 0, t)
		if err == nil {
			err = p.checkPilotHead(ctx, t)
		}
		if err == nil {
			rec.FindingTotal = len(result.Findings) + len(result.SecretFindings)
			for _, f := range result.Findings {
				if len(rec.Findings) == 25 {
					break
				}
				rec.Findings = append(rec.Findings, pilot.Finding{Rule: f.RuleID, Path: f.Path, Title: f.Title})
			}
		}
	}
	if err != nil {
		rec.Result = "failed"
		rec.Retryable = !errors.Is(err, ErrStaleHeadSHA)
	}
	return true, errors.Join(err, p.pilot.Record(repo, rec))
}

func (p *Pool) checkPilotHead(ctx context.Context, t gitea.ReviewTrigger) error {
	if p.forge == nil {
		return errors.New("pilot forge not configured")
	}
	pr, err := p.forge.GetPullRequest(ctx, t.Owner, t.Repo, t.PRNumber)
	if err != nil {
		return err
	}
	if !strings.EqualFold(pr.Head.SHA, t.HeadSHA) {
		return ErrStaleHeadSHA
	}
	return nil
}
