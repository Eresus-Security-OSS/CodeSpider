// Package worker manages the 24/7 asynchronous review queue, PR superseding, and execution.
package worker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/agent"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/analysis"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/audit"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/events"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/evidence"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/gitea"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/memory"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/metrics"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/opsintel"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/orggraph"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/pilot"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/policy"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/provider"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/repoconfig"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/sandbox"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/security"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/store"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/tools"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/workspace"
)

type activeJob struct {
	id     uint64
	cancel context.CancelFunc
}

type reviewQueueKey struct {
	owner, repo, sha string
	number           int64
}

// DryRunResult captures the full output of a synchronous, offline, or dry-run PR review.
type DryRunResult struct {
	PRKey           string                `json:"pr_key"`
	Model           string                `json:"model"`
	Verdict         string                `json:"verdict"`
	Summary         string                `json:"summary"`
	InlineComments  []gitea.ReviewComment `json:"inline_comments"`
	Findings        []evidence.Finding    `json:"findings,omitempty"`
	SecretFindings  []security.Finding    `json:"secret_findings,omitempty"`
	Stages          []StageMetric         `json:"stages,omitempty"`
	StepsUsed       int                   `json:"steps_used"`
	TokensUsed      int                   `json:"tokens_used"`
	BlueTeamRefuted int                   `json:"blue_team_refuted"`
	SuppressedCount int                   `json:"suppressed_count,omitempty"`
	DurationMs      int64                 `json:"duration_ms"`
	preventReplay   bool
}

// Pool processes normalized forge triggers concurrently with per-PR superseding.
type Pool struct {
	workers                 int
	enableWrite             bool
	enableProofOfBug        bool
	authorName              string
	skipDrafts              bool
	ignoreBots              bool
	stickySummary           bool
	requireCollabFix        bool
	allowSameOwnerCrossRepo bool
	crossRepoAllowlist      []string
	sandboxMode             string
	alertWebhookURL         string
	jobTimeout              time.Duration
	queueLimit              int
	repoConcurrency         int
	queueMu                 sync.Mutex
	queue                   []queuedReview
	queueWake               chan struct{}
	repoActive              map[string]int
	repoOrder               []string
	repoCursor              int
	firstRunnableByRepo     map[string]int
	forge                   provider.ForgeProvider
	workspace               *workspace.Manager
	agent                   *agent.Runner
	store                   *store.Store
	metrics                 *metrics.Collector
	events                  *events.Broker
	audit                   *audit.Logger
	sandbox                 *sandbox.Executor
	analysis                *analysis.Pipeline
	memory                  *memory.Store
	orgGraph                *orggraph.Graph
	opsIntel                *opsintel.Correlator
	pilot                   *pilot.Store
	logger                  *slog.Logger

	mu        sync.Mutex
	nextJobID uint64
	active    map[string]activeJob
	wg        sync.WaitGroup

	// historyMu serializes spool changes and orders admission before review history.
	historyMu       sync.Mutex
	inFlight        map[reviewQueueKey]struct{}
	waiting         map[time.Time]int
	spool           *reviewSpool
	budget          *reviewBudget
	deadLetters     *deadLetterStore
	opsFailures     atomic.Int64
	queueDiskErrors uint64
	draining        atomic.Bool
}

// Config bundles dependencies for the worker Pool.
type Config struct {
	Workers   int
	QueueSize int
	// RepoConcurrency limits simultaneous reviews per repository; zero defaults to 1 when contended.
	RepoConcurrency int
	// JobTimeout bounds one PR review job end to end. Zero means 5 minutes.
	JobTimeout                time.Duration
	EnableWrite               bool
	EnableProofOfBug          bool
	AuthorName                string
	SkipDrafts                bool
	IgnoreBots                bool
	StickySummary             bool
	RequireCollaboratorForFix bool
	AllowSameOwnerCrossRepo   bool
	CrossRepoAllowlist        []string
	SandboxMode               string
	AlertWebhookURL           string
	Gitea                     *gitea.Client
	Forge                     provider.ForgeProvider
	Workspace                 *workspace.Manager
	Agent                     *agent.Runner
	Store                     *store.Store
	Metrics                   *metrics.Collector
	Events                    *events.Broker
	Audit                     *audit.Logger
	Sandbox                   *sandbox.Executor
	Analysis                  *analysis.Pipeline
	Memory                    *memory.Store
	OrgGraph                  *orggraph.Graph
	OpsIntel                  *opsintel.Correlator
	Pilot                     *pilot.Store
	Logger                    *slog.Logger
}

// NewPool creates a new worker Pool.
func NewPool(cfg Config) *Pool {
	if cfg.Workers < 1 {
		cfg.Workers = 2
	}
	if cfg.QueueSize < 1 {
		cfg.QueueSize = 128
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Analysis == nil {
		cfg.Analysis = analysis.NewPipeline()
	}
	if cfg.Sandbox == nil {
		cfg.Sandbox = sandbox.NewExecutor(sandbox.Config{Mode: cfg.SandboxMode})
	}
	forge := cfg.Forge
	if forge == nil && cfg.Gitea != nil {
		forge = &provider.GiteaAdapter{Client: cfg.Gitea}
	}
	return &Pool{
		workers:                 cfg.Workers,
		enableWrite:             cfg.EnableWrite,
		enableProofOfBug:        cfg.EnableProofOfBug,
		authorName:              cfg.AuthorName,
		skipDrafts:              cfg.SkipDrafts,
		ignoreBots:              cfg.IgnoreBots,
		stickySummary:           cfg.StickySummary,
		requireCollabFix:        cfg.RequireCollaboratorForFix,
		allowSameOwnerCrossRepo: cfg.AllowSameOwnerCrossRepo,
		crossRepoAllowlist:      append([]string(nil), cfg.CrossRepoAllowlist...),
		sandboxMode:             cfg.SandboxMode,
		alertWebhookURL:         cfg.AlertWebhookURL,
		jobTimeout:              jobTimeoutOrDefault(cfg.JobTimeout),
		queueLimit:              cfg.QueueSize,
		repoConcurrency:         cfg.RepoConcurrency,
		queueWake:               make(chan struct{}, 1),
		repoActive:              make(map[string]int),
		firstRunnableByRepo:     make(map[string]int),
		forge:                   forge,
		workspace:               cfg.Workspace,
		agent:                   cfg.Agent,
		store:                   cfg.Store,
		metrics:                 cfg.Metrics,
		events:                  cfg.Events,
		audit:                   cfg.Audit,
		sandbox:                 cfg.Sandbox,
		analysis:                cfg.Analysis,
		memory:                  cfg.Memory,
		orgGraph:                cfg.OrgGraph,
		opsIntel:                cfg.OpsIntel,
		pilot:                   cfg.Pilot,
		logger:                  cfg.Logger,
		active:                  make(map[string]activeJob),
		inFlight:                make(map[reviewQueueKey]struct{}),
		waiting:                 make(map[time.Time]int),
	}
}

// UpdateRuntimeConfig updates hot-reloadable pool settings safely on SIGHUP.
func (p *Pool) UpdateRuntimeConfig(stickySummary bool, alertWebhookURL string, allowSameOwner bool, allowlist []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stickySummary = stickySummary
	p.alertWebhookURL = alertWebhookURL
	p.allowSameOwnerCrossRepo = allowSameOwner
	p.crossRepoAllowlist = append([]string(nil), allowlist...)
}

// Start launches the worker goroutines until ctx is canceled.
func (p *Pool) Start(ctx context.Context) {
	for i := 0; i < p.workers; i++ {
		p.wg.Add(1)
		go p.runWorker(ctx, i+1)
	}
}

// StartReconciler periodically scans open pull requests to recover missed webhooks.
func (p *Pool) StartReconciler(ctx context.Context, interval time.Duration, repos []string) {
	if interval <= 0 || p.forge == nil {
		return
	}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		p.logger.Info("reconciler started", "interval", interval.String(), "configured_repos", len(repos))

		initialTimer := time.NewTimer(10 * time.Second)
		select {
		case <-ctx.Done():
			initialTimer.Stop()
			return
		case <-initialTimer.C:
			p.ReconcileOnce(ctx, repos)
		}

		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				p.logger.Info("reconciler stopping")
				return
			case <-ticker.C:
				p.ReconcileOnce(ctx, repos)
			}
		}
	}()
}

// ReconcileOnce checks open PRs across configured or accessible repositories and enqueues unreviewed ones.
func (p *Pool) ReconcileOnce(ctx context.Context, repos []string) int {
	if p.forge == nil || ctx.Err() != nil {
		return 0
	}
	targets, err := p.resolveReconcileTargets(ctx, repos)
	if err != nil {
		p.logger.Warn("reconciler failed to list repositories", "err", err)
		p.metrics.RecordReconcile(false)
		return 0
	}

	enqueued := 0
	hadError := false
	queueFull := false
	for _, target := range targets {
		if ctx.Err() != nil {
			break
		}
		prs, err := p.forge.ListOpenPullRequests(ctx, target.owner, target.repo)
		if err != nil {
			hadError = true
			p.logger.Warn("reconciler failed to list open PRs", "repo", target.owner+"/"+target.repo, "err", err)
			continue
		}
		for _, pr := range prs {
			if ctx.Err() != nil {
				break
			}
			prKey := store.PRKey(target.owner, target.repo, pr.Number)
			trigger := gitea.ReviewTrigger{
				Kind:     "pr_review",
				Owner:    target.owner,
				Repo:     target.repo,
				PRNumber: pr.Number,
				HeadSHA:  pr.Head.SHA,
			}
			if reason := p.automaticReviewSkip(pr); reason != "" {
				p.recordReviewOutcome(trigger, reviewStatusSkipped, reviewStageFilter, reason)
				continue
			}
			if p.IsActive(prKey) {
				p.recordReviewOutcome(trigger, reviewStatusSkipped, reviewStageReconcile, reviewReasonAlreadyRunning)
				continue
			}
			if p.store != nil && p.store.IsPaused(prKey) {
				p.recordReviewOutcome(trigger, reviewStatusSkipped, reviewStageReconcile, reviewReasonPaused)
				continue
			}
			if p.store != nil && p.store.IsAlreadyReviewed(prKey, pr.Head.SHA) {
				p.recordReviewOutcome(trigger, reviewStatusSkipped, reviewStageReconcile, reviewReasonAlreadyReviewed)
				continue
			}
			if p.pilot.HasCommit(target.owner+"/"+target.repo, prKey, pr.Head.SHA) {
				continue
			}
			if p.isDeadLetter(trigger) {
				continue
			}
			p.populateReviewTrigger(&trigger, pr)
			if trigger.CloneURL == "" {
				trigger.CloneURL = target.cloneURL
			}
			added, err := p.enqueue(trigger)
			if err != nil {
				if errors.Is(err, gitea.ErrReviewQueueFull) {
					queueFull = true
				} else {
					hadError = true
				}
				p.logger.Warn("reconciler failed to enqueue PR", "pr", prKey, "err", err)
				break
			}
			if added {
				enqueued++
			}
		}
		if queueFull {
			break
		}
	}
	p.metrics.RecordReconcile(!hadError)
	if enqueued > 0 {
		p.logger.Info("reconciler enqueued unreviewed PRs", "count", enqueued)
	}
	return enqueued
}

func (p *Pool) automaticReviewSkip(pr gitea.PullRequest) string {
	if p.skipDrafts && gitea.IsDraftPR(pr) {
		return reviewReasonDraft
	}
	prAuthor := pr.User.Username
	if prAuthor == "" {
		prAuthor = pr.User.Login
	}
	if p.authorName != "" && strings.EqualFold(prAuthor, p.authorName) {
		return reviewReasonOwnPR
	}
	if p.ignoreBots && gitea.IsBotUser(pr.User) {
		return reviewReasonBot
	}
	return ""
}

func (p *Pool) populateReviewTrigger(t *gitea.ReviewTrigger, pr gitea.PullRequest) {
	t.CloneURL = pr.Base.Repo.CloneURL
	t.PRTitle, t.PRBody = pr.Title, pr.Body
	t.BaseRef, t.HeadRef = pr.Base.Ref, pr.Head.Ref
	t.IsFork = isForkPR(p.forge, pr, pr.Base.Repo)
	t.HeadRemoteRef = githubPullRef(p.forge, t.PRNumber)
}

type repoTarget struct {
	owner    string
	repo     string
	cloneURL string
}

func githubPullRef(forge provider.ForgeProvider, number int64) string {
	if forge != nil && forge.Name() == "github" && number > 0 {
		return fmt.Sprintf("refs/pull/%d/head", number)
	}
	return ""
}

func (p *Pool) addCommentReaction(ctx context.Context, t gitea.ReviewTrigger, content string) error {
	if p.forge == nil {
		return nil
	}
	if t.CommentIsReview {
		return p.forge.AddReviewCommentReaction(ctx, t.Owner, t.Repo, t.CommentID, content)
	}
	return p.forge.AddCommentReaction(ctx, t.Owner, t.Repo, t.CommentID, content)
}

func isForkPR(forge provider.ForgeProvider, pr gitea.PullRequest, base gitea.Repository) bool {
	if gitea.IsForkPR(pr, base) {
		return true
	}
	if forge != nil && forge.Name() == "github" && pr.Head.Repo.ID == 0 && pr.Head.Repo.FullName == "" {
		// GitHub can return a null head repository after a fork is deleted; fail closed.
		return true
	}
	return false
}

func (p *Pool) resolveReconcileTargets(ctx context.Context, repos []string) ([]repoTarget, error) {
	if len(repos) > 0 {
		out := make([]repoTarget, 0, len(repos))
		for _, slug := range repos {
			owner, repo, ok := strings.Cut(strings.TrimSpace(slug), "/")
			if ok && owner != "" && repo != "" {
				out = append(out, repoTarget{owner: owner, repo: repo})
			}
		}
		return out, nil
	}
	accessible, err := p.forge.ListAccessibleRepos(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]repoTarget, 0, len(accessible))
	for _, r := range accessible {
		owner, repo, ok := strings.Cut(strings.TrimSpace(r.FullName), "/")
		if ok && owner != "" && repo != "" {
			out = append(out, repoTarget{owner: owner, repo: repo, cloneURL: r.CloneURL})
		}
	}
	return out, nil
}

// ErrPoolDraining is returned when new work is submitted after shutdown begins.
var ErrPoolDraining = errors.New("worker pool is draining")

// SetDraining stops accepting new jobs without changing persisted queue state.
func (p *Pool) SetDraining() {
	p.draining.Store(true)
}

// Wait blocks until all worker and reconciler goroutines exit.
func (p *Pool) Wait() {
	p.wg.Wait()
}

// Enqueue accepts a trigger or coalesces it with an outstanding automatic review of the same commit.
func (p *Pool) Enqueue(t gitea.ReviewTrigger) error {
	if p.draining.Load() {
		return ErrPoolDraining
	}
	if p.isDeadLetter(t) {
		return nil
	}
	_, err := p.enqueue(t)
	return err
}

func (p *Pool) enqueue(t gitea.ReviewTrigger) (bool, error) {
	return p.enqueueReview(queuedReview{ReviewTrigger: t})
}

func (p *Pool) enqueueReview(job queuedReview) (bool, error) {
	t := job.ReviewTrigger
	key, tracked := queueKey(t)
	p.historyMu.Lock()
	defer p.historyMu.Unlock()
	if p.draining.Load() {
		return false, ErrPoolDraining
	}
	if _, exists := p.inFlight[key]; tracked && exists {
		return false, nil
	}
	if p.QueueDepth() >= p.queueLimit {
		if tracked {
			p.appendReviewOutcome(t, reviewStatusFailed, reviewStageEnqueue, reviewReasonQueueFull)
		}
		return false, gitea.ErrReviewQueueFull
	}
	if tracked && p.spool != nil {
		if err := p.spool.save(key, job.deadLetterReplay); err != nil {
			p.queueDiskErrors++
			p.logger.Error("failed to save queued review", "err", err)
			p.appendReviewOutcome(t, reviewStatusFailed, reviewStageEnqueue, reviewReasonQueueStorage)
			return false, gitea.ErrReviewQueueStorage
		}
	}
	// Producers are serialized, so workers can only free channel space here.
	now := time.Now()
	p.waiting[now]++
	job.queuedAt = now
	p.enqueueScheduled(job)
	if tracked {
		p.inFlight[key] = struct{}{}
		p.appendReviewOutcome(t, reviewStatusQueued, reviewStageEnqueue, reviewReasonQueued)
	}
	return true, nil
}

func queueKey(t gitea.ReviewTrigger) (reviewQueueKey, bool) {
	if !isAutomaticReview(t) || !validReviewHistoryMetadata(t) {
		return reviewQueueKey{}, false
	}
	return reviewQueueKey{owner: t.Owner, repo: t.Repo, sha: t.HeadSHA, number: t.PRNumber}, true
}

// ActiveCount returns the number of PR jobs currently executing.
func (p *Pool) ActiveCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.active)
}

// IsActive reports whether a job is currently executing for prKey.
func (p *Pool) IsActive(prKey string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.active[prKey]
	return ok
}

// QueueDepth returns the number of triggers currently waiting in the queue.
func (p *Pool) QueueDepth() int {
	p.queueMu.Lock()
	defer p.queueMu.Unlock()
	return len(p.queue)
}

func (p *Pool) enqueueScheduled(job queuedReview) {
	p.queueMu.Lock()
	repo := schedulingRepositoryKey(job.ReviewTrigger)
	if len(p.queue) == 0 || !hasRepository(p.queue, repo) {
		p.repoOrder = append(p.repoOrder, repo)
	}
	p.queue = append(p.queue, job)
	p.queueMu.Unlock()
	select {
	case p.queueWake <- struct{}{}:
	default:
	}
}

func repositoryKey(t gitea.ReviewTrigger) string { return t.Owner + "/" + t.Repo }

func schedulingRepositoryKey(t gitea.ReviewTrigger) string {
	return canonicalBudgetRepo(repositoryKey(t))
}

func hasRepository(jobs []queuedReview, repo string) bool {
	for _, job := range jobs {
		if schedulingRepositoryKey(job.ReviewTrigger) == repo {
			return true
		}
	}
	return false
}

func (p *Pool) dequeue(ctx context.Context) (queuedReview, bool) {
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for ctx.Err() == nil {
		p.queueMu.Lock()
		var retry <-chan time.Time
		if len(p.queue) > 0 {
			idx, repoIndex := p.nextScheduled()
			if idx >= 0 {
				job := p.queue[idx]
				copy(p.queue[idx:], p.queue[idx+1:])
				p.queue[len(p.queue)-1] = queuedReview{}
				p.queue = p.queue[:len(p.queue)-1]
				repo := schedulingRepositoryKey(job.ReviewTrigger)
				p.repoActive[repo]++
				if !hasRepository(p.queue, repo) {
					p.repoOrder = append(p.repoOrder[:repoIndex], p.repoOrder[repoIndex+1:]...)
				} else {
					repoIndex++
				}
				p.repoCursor = 0
				if len(p.repoOrder) > 0 {
					p.repoCursor = repoIndex % len(p.repoOrder)
				}
				more := len(p.queue) > 0
				p.queueMu.Unlock()
				if more {
					select {
					case p.queueWake <- struct{}{}:
					default:
					}
				}
				return job, true
			}
			if p.budget != nil {
				if timer == nil {
					timer = time.NewTimer(time.Second)
				} else {
					timer.Reset(time.Second)
				}
				retry = timer.C
			}
		}
		p.queueMu.Unlock()
		select {
		case <-ctx.Done():
		case <-p.queueWake:
		case <-retry:
		}
	}
	return queuedReview{}, false
}

func (p *Pool) nextScheduled() (int, int) {
	clear(p.firstRunnableByRepo)
	for jobIndex, job := range p.queue {
		repo := schedulingRepositoryKey(job.ReviewTrigger)
		if _, exists := p.firstRunnableByRepo[repo]; exists {
			continue
		}
		if !p.reviewRunnable(job) || (p.budget != nil && isAutomaticReview(job.ReviewTrigger) && p.repoActive[repo] > 0) {
			continue
		}
		p.firstRunnableByRepo[repo] = jobIndex
	}

	fallbackJob, fallbackRepo := -1, -1
	for i := range p.repoOrder {
		repoIndex := (p.repoCursor + i) % len(p.repoOrder)
		repo := p.repoOrder[repoIndex]
		jobIndex, exists := p.firstRunnableByRepo[repo]
		if !exists {
			continue
		}
		if p.repoActive[repo] < max(1, p.repoConcurrency) {
			return jobIndex, repoIndex
		}
		if fallbackJob < 0 {
			fallbackJob, fallbackRepo = jobIndex, repoIndex
		}
	}
	return fallbackJob, fallbackRepo
}

func (p *Pool) releaseRepository(job queuedReview) {
	repo := schedulingRepositoryKey(job.ReviewTrigger)
	p.queueMu.Lock()
	if p.repoActive[repo] > 1 {
		p.repoActive[repo]--
	} else {
		delete(p.repoActive, repo)
	}
	p.queueMu.Unlock()
	select {
	case p.queueWake <- struct{}{}:
	default:
	}
}

// QueueTelemetry reports waiting age and storage failures since startup.
func (p *Pool) recordQueueDiskError(message string, err error) {
	p.historyMu.Lock()
	p.queueDiskErrors++
	p.historyMu.Unlock()
	p.logger.Error(message, "err", err)
}

func (p *Pool) QueueTelemetry() (float64, uint64) {
	p.historyMu.Lock()
	defer p.historyMu.Unlock()
	var oldest time.Time
	for at := range p.waiting {
		if oldest.IsZero() || at.Before(oldest) {
			oldest = at
		}
	}
	if oldest.IsZero() {
		return 0, p.queueDiskErrors
	}
	return max(0, time.Since(oldest).Seconds()), p.queueDiskErrors
}

// QueueCapacity returns the maximum number of triggers waiting for workers.
func (p *Pool) QueueCapacity() int {
	return p.queueLimit
}

// ExecuteSync runs a single review or dry-run synchronously and returns the full result.
func (p *Pool) ExecuteSync(ctx context.Context, t gitea.ReviewTrigger) (DryRunResult, error) {
	if t.Kind == "" {
		t.Kind = "pr_review"
	}
	return p.runJob(ctx, 0, t)
}

func (p *Pool) runWorker(ctx context.Context, id int) {
	defer p.wg.Done()
	p.logger.Info("worker started", "worker_id", id)
	for {
		select {
		case <-ctx.Done():
			p.logger.Info("worker stopping", "worker_id", id)
			return
		default:
			trigger, ok := p.dequeue(ctx)
			if !ok {
				p.logger.Info("worker stopping", "worker_id", id)
				return
			}
			p.handleTrigger(ctx, id, trigger)
		}
	}
}

func (p *Pool) handleTrigger(parentCtx context.Context, workerID int, job queuedReview) {
	defer p.releaseRepository(job)
	t := job.ReviewTrigger
	p.historyMu.Lock()
	if p.waiting[job.queuedAt] <= 1 {
		delete(p.waiting, job.queuedAt)
	} else {
		p.waiting[job.queuedAt]--
	}
	p.historyMu.Unlock()
	key, tracked := queueKey(t)
	requeued := false
	if tracked {
		defer func() {
			if requeued {
				return
			}
			p.historyMu.Lock()
			defer p.historyMu.Unlock()
			if p.spool != nil && parentCtx.Err() == nil {
				if err := p.spool.complete(key); err != nil {
					p.queueDiskErrors++
					p.logger.Error("failed to remove completed review from queue", "err", err)
				}
			}
			delete(p.inFlight, key)
		}()
	}
	if tracked && p.isDeadLetter(t) && !job.deadLetterReplay {
		return
	}
	var tokens int
	if p.budget != nil && isAutomaticReview(t) {
		reservation, ok := p.budget.begin(repositoryKey(t))
		if !ok {
			p.historyMu.Lock()
			p.waiting[job.queuedAt]++
			p.enqueueScheduled(job)
			p.historyMu.Unlock()
			requeued = true
			return
		}
		started := time.Now()
		defer func() {
			if err := p.budget.finish(reservation, tokens, time.Since(started)); err != nil {
				p.logger.Error("failed to persist review budget usage", "err", err)
			}
		}()
	}
	for attempt := 1; parentCtx.Err() == nil; attempt++ {
		var err error
		var result DryRunResult
		ready := true
		if job.recovered || attempt > 1 {
			ready, err = p.refreshRecoveredReview(parentCtx, &t)
		}
		if ready {
			result, err = p.runJob(parentCtx, workerID, t)
			tokens += result.TokensUsed
			if err == nil && tracked && p.store != nil && p.store.IsAlreadyReviewed(store.PRKey(t.Owner, t.Repo, t.PRNumber), t.HeadSHA) {
				p.forgetDeadLetter(t)
			}
		}
		if tracked && (ready || err != nil) && parentCtx.Err() == nil {
			p.observeUpstream(err)
		}
		if !tracked || p.spool == nil || !canReplayReview(result, err) || parentCtx.Err() != nil {
			return
		}
		if attempt == 3 {
			if err := p.rememberExhausted(t); err != nil {
				p.recordQueueDiskError("failed to save exhausted review", err)
			}
			p.recordReviewOutcome(t, reviewStatusFailed, reviewStageReview, reviewReasonRetriesExhausted)
			p.logger.Warn("automatic review retries exhausted", "pr", store.PRKey(t.Owner, t.Repo, t.PRNumber))
			return
		}
		timer := time.NewTimer(time.Second << (attempt - 1))
		select {
		case <-parentCtx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (p *Pool) runJob(parentCtx context.Context, workerID int, t gitea.ReviewTrigger) (DryRunResult, error) {
	startedAt := time.Now()
	prKey := store.PRKey(t.Owner, t.Repo, t.PRNumber)
	out := DryRunResult{PRKey: prKey}
	historyStarted := p.recordReviewOutcome(t, reviewStatusStarted, reviewStageReview, reviewReasonStarted)

	if isAutomaticReview(t) && p.skipDrafts && gitea.IsDraftPR(gitea.PullRequest{Title: t.PRTitle}) {
		p.recordReviewOutcome(t, reviewStatusSkipped, reviewStageFilter, reviewReasonDraft)
		p.metrics.RecordRun(t.Kind, reviewStatusSkipped, 0, 0, 0, time.Since(startedAt))
		return out, nil
	}
	if handled, err := p.routeSilentPilot(parentCtx, t); handled {
		if err != nil {
			p.logger.Warn("silent pilot review failed", "pr", prKey)
		}
		return out, err
	}

	// Fast-path for /help command without cloning or calling the LLM.
	if t.Command == "help" {
		if !t.DryRun && t.CommentID > 0 && p.forge != nil {
			_ = p.addCommentReaction(parentCtx, t, "eyes")
		}
		helpText := p.buildHelpMessage()
		out.Summary = helpText
		out.Verdict = "COMMENT"
		if !t.DryRun && p.forge != nil {
			if err := p.forge.PostComment(parentCtx, t.Owner, t.Repo, t.PRNumber, helpText); err != nil {
				p.finishReviewWithError(parentCtx, prKey, t, startedAt, 0, 0, 0, err, reviewStagePublication, reviewReasonPublicationFailed)
				return out, err
			}
			dur := time.Since(startedAt)
			p.metrics.RecordRun(t.Kind, "success", 0, 0, 0, dur)
			_ = p.store.RecordRun(store.RunRecord{
				PRKey:      prKey,
				Kind:       t.Kind,
				HeadSHA:    t.HeadSHA,
				DurationMs: dur.Milliseconds(),
				Status:     "success",
				FinishedAt: time.Now().UTC(),
			})
		}
		return out, nil
	}

	// Control commands mutate per-PR bot state and never clone or call the LLM.
	if isControlCommand(t.Command) {
		return out, p.runControlCommand(parentCtx, t, prKey, startedAt, &out)
	}

	// /pause suppresses automatic reviews; explicit /review and /redteam still run.
	if !t.DryRun && t.Kind == "pr_review" && t.Command == "" && p.store != nil && p.store.IsPaused(prKey) {
		p.logger.Info("skipping automatic review: PR is paused", "pr", prKey)
		p.recordReviewOutcome(t, reviewStatusSkipped, reviewStageGate, reviewReasonPaused)
		p.metrics.RecordRun(t.Kind, reviewStatusSkipped, 0, 0, 0, time.Since(startedAt))
		return out, nil
	}

	// Collaborator authorization gate for /fix commands.
	if !t.DryRun && t.Command == "fix" && p.requireCollabFix && t.CommentBy != "" && p.forge != nil {
		ok, err := p.forge.IsCollaborator(parentCtx, t.Owner, t.Repo, t.CommentBy)
		if err != nil || !ok {
			msg := fmt.Sprintf("Refusing `/fix` command: `@%s` is not a repository collaborator.", t.CommentBy)
			_ = p.forge.PostComment(parentCtx, t.Owner, t.Repo, t.PRNumber, msg)
			p.metrics.RecordRun(t.Kind, "skipped", 0, 0, 0, time.Since(startedAt))
			return out, errors.New("unauthorized /fix command")
		}
	}

	// Hydrate PR metadata if missing (e.g. from an issue_comment webhook or CLI).
	var prAuthor string
	prIsDraft := false
	if t.HeadSHA == "" || t.CloneURL == "" || t.PRTitle == "" {
		if p.forge != nil {
			pr, err := p.forge.GetPullRequest(parentCtx, t.Owner, t.Repo, t.PRNumber)
			if err != nil {
				p.logger.Error("failed to hydrate PR", "pr", prKey, "err", err)
				p.finishReviewWithError(parentCtx, prKey, t, startedAt, 0, 0, 0, err, reviewStageHydrate, reviewReasonMetadataUnavailable)
				return out, err
			}
			prIsDraft = gitea.IsDraftPR(pr)
			if t.HeadSHA == "" {
				t.HeadSHA = pr.Head.SHA
			}
			if t.BaseRef == "" {
				t.BaseRef = pr.Base.Ref
			}
			if t.HeadRef == "" {
				t.HeadRef = pr.Head.Ref
			}
			if t.CloneURL == "" {
				t.CloneURL = pr.Base.Repo.CloneURL
			}
			if t.PRTitle == "" {
				t.PRTitle = pr.Title
			}
			if t.PRBody == "" {
				t.PRBody = pr.Body
			}
			if isForkPR(p.forge, pr, pr.Base.Repo) {
				t.IsFork = true
			}
			prAuthor = pr.User.Username
			if prAuthor == "" {
				prAuthor = pr.User.Login
			}
		}
		if t.HeadRemoteRef == "" {
			t.HeadRemoteRef = githubPullRef(p.forge, t.PRNumber)
		}
	}
	if !historyStarted {
		historyStarted = p.recordReviewOutcome(t, reviewStatusStarted, reviewStageReview, reviewReasonStarted)
	}
	if isAutomaticReview(t) && p.skipDrafts && prIsDraft {
		p.recordReviewOutcome(t, reviewStatusSkipped, reviewStageFilter, reviewReasonDraft)
		p.metrics.RecordRun(t.Kind, reviewStatusSkipped, 0, 0, 0, time.Since(startedAt))
		return out, nil
	}
	isCollaborator := false
	if !t.IsFork && t.CommentBy != "" && p.forge != nil {
		if ok, err := p.forge.IsCollaborator(parentCtx, t.Owner, t.Repo, t.CommentBy); err == nil {
			isCollaborator = ok
		}
	}

	p.mu.Lock()
	allowSameOwner := p.allowSameOwnerCrossRepo
	crossAllowlist := append([]string(nil), p.crossRepoAllowlist...)
	sandboxMode := p.sandboxMode
	p.mu.Unlock()

	perms := policy.EvaluatePermissions(policy.Input{
		Owner:                   t.Owner,
		IsFork:                  t.IsFork,
		IsCollaborator:          isCollaborator,
		DryRun:                  t.DryRun,
		EnableWrite:             p.enableWrite,
		TriggerCommand:          t.Command,
		SandboxMode:             sandboxMode,
		AllowSameOwnerCrossRepo: allowSameOwner,
		AllowedCrossRepos:       crossAllowlist,
	})
	if !t.DryRun {
		p.audit.Log(audit.Event{
			Actor:    t.CommentBy,
			PRKey:    prKey,
			Action:   "run_start",
			Decision: "allow",
			Reason:   fmt.Sprintf("trust=%s is_fork=%v", perms.Trust, t.IsFork),
		})
	}

	if !t.DryRun && t.Kind == "pr_review" && t.Command != "force_review" && t.Command != "redteam" && p.store != nil && p.store.IsAlreadyReviewed(prKey, t.HeadSHA) {
		p.logger.Info("skipping already reviewed commit", "pr", prKey, "sha", t.HeadSHA)
		p.recordReviewOutcome(t, reviewStatusSkipped, reviewStageGate, reviewReasonAlreadyReviewed)
		return out, nil
	}

	// Cancel any in-flight run for the same PR so newer commits supersede older ones.
	runCtx, cancelRun := context.WithCancelCause(parentCtx)
	jobCtx, timeoutCancel := context.WithTimeoutCause(runCtx, p.jobTimeout, errReviewTimeout)
	var jobID uint64
	if !t.DryRun {
		jobID = p.registerActive(prKey, func() { cancelRun(errReviewSuperseded) })
		defer func() {
			timeoutCancel()
			cancelRun(context.Canceled)
			p.clearActive(prKey, jobID)
		}()
	} else {
		defer func() {
			timeoutCancel()
			cancelRun(context.Canceled)
		}()
	}

	p.logger.Info("starting agent run", "worker_id", workerID, "pr", prKey, "kind", t.Kind, "command", t.Command, "dry_run", t.DryRun, "sha", t.HeadSHA)

	if !t.DryRun && p.forge != nil {
		if t.CommentID > 0 {
			_ = p.addCommentReaction(jobCtx, t, "eyes")
		} else if t.PRNumber > 0 {
			_ = p.forge.AddIssueReaction(jobCtx, t.Owner, t.Repo, t.PRNumber, "eyes")
		}
		if t.Kind == "pr_review" {
			p.setReviewCommitStatus(jobCtx, t, "pending", "CodeSpider review in progress")
		}
	}

	diff, err := p.forge.GetPullRequestDiff(jobCtx, t.Owner, t.Repo, t.PRNumber)
	if err != nil {
		if !t.DryRun {
			p.finishReviewWithError(jobCtx, prKey, t, startedAt, 0, 0, 0, fmt.Errorf("fetch diff: %w", err), reviewStageFetch, reviewReasonDiffUnavailable)
		}
		return out, fmt.Errorf("fetch diff: %w", err)
	}

	var wtDir string
	if p.workspace != nil && t.CloneURL != "" {
		var cleanup func()
		if t.DryRun {
			if t.HeadRemoteRef != "" {
				wtDir, cleanup, err = p.workspace.CheckoutPRReadOnlyWithRef(jobCtx, t.Owner, t.Repo, t.CloneURL, t.HeadSHA, t.HeadRemoteRef)
			} else {
				wtDir, cleanup, err = p.workspace.CheckoutPRReadOnly(jobCtx, t.Owner, t.Repo, t.CloneURL, t.HeadSHA)
			}
		} else {
			if t.HeadRemoteRef != "" {
				wtDir, cleanup, err = p.workspace.CheckoutPRWithRef(jobCtx, t.Owner, t.Repo, t.CloneURL, t.HeadSHA, t.HeadRemoteRef)
			} else {
				wtDir, cleanup, err = p.workspace.CheckoutPR(jobCtx, t.Owner, t.Repo, t.CloneURL, t.HeadSHA)
			}
		}
		if err != nil {
			p.logger.Warn("worktree checkout failed, continuing with diff-only tools", "pr", prKey, "err", err)
		} else {
			defer cleanup()
		}
	}

	// Load trusted policy (.codespider.yaml) from the repository's base branch when available
	// so untrusted PR heads cannot disable review gates or ignore_paths.
	var trustedBaseYAML []byte
	if p.workspace != nil && t.BaseRef != "" {
		for _, cfgName := range []string{".codespider.yaml", ".codespider.yml"} {
			if raw, rErr := p.workspace.ReadMirrorFile(jobCtx, t.Owner, t.Repo, t.BaseRef, cfgName); rErr == nil && len(raw) > 0 {
				trustedBaseYAML = raw
				break
			}
		}
	}
	var repoCfg repoconfig.Config
	if t.IsFork {
		// Untrusted fork PRs contribute no settings or prompt instructions: policy, AGENTS.md-style
		// instruction files, and path_instructions all come from the base branch.
		repoCfg = repoconfig.LoadFromBase(trustedBaseYAML, p.baseFileReader(jobCtx, t))
	} else {
		repoCfg = repoconfig.LoadWithTrustedBase(wtDir, trustedBaseYAML)
	}
	if !t.DryRun && t.Kind == "pr_review" && t.Command != "force_review" && t.Command != "redteam" && !repoCfg.Enabled {
		p.logger.Info("skipping PR review per .codespider.yaml", "pr", prKey)
		p.recordReviewOutcome(t, reviewStatusSkipped, reviewStageFilter, reviewReasonRepoDisabled)
		if p.forge != nil {
			p.setReviewCommitStatus(jobCtx, t, "success", "CodeSpider skipped by repository config")
		}
		p.metrics.RecordRun(t.Kind, reviewStatusSkipped, 0, 0, 0, time.Since(startedAt))
		return out, nil
	}
	if !t.DryRun && t.Kind == "pr_review" && t.Command != "force_review" && t.Command != "redteam" {
		if reason := repoCfg.SkipReason(t.BaseRef, t.PRTitle); reason != "" {
			p.logger.Info("skipping automatic PR review per .codespider.yaml", "pr", prKey, "reason", reason)
			p.recordReviewOutcome(t, reviewStatusSkipped, reviewStageFilter, reviewReasonRepoSkipRule)
			if p.forge != nil {
				p.setReviewCommitStatus(jobCtx, t, "success", "CodeSpider skipped by repository config")
			}
			p.metrics.RecordRun(t.Kind, reviewStatusSkipped, 0, 0, 0, time.Since(startedAt))
			return out, nil
		}
	}
	if len(repoCfg.IgnorePaths) > 0 {
		var skipped []string
		diff, skipped = repoconfig.FilterDiff(diff, repoCfg.IgnorePaths)
		if len(skipped) > 0 {
			p.logger.Info("filtered ignored paths from diff", "pr", prKey, "skipped_count", len(skipped))
		}
		if !t.DryRun && t.Kind == "pr_review" && strings.TrimSpace(diff) == "" {
			p.logger.Info("skipping PR review; all changed files matched ignore_paths", "pr", prKey)
			p.recordReviewOutcome(t, reviewStatusSkipped, reviewStageFilter, reviewReasonIgnoredPathsOnly)
			if p.forge != nil {
				p.setReviewCommitStatus(jobCtx, t, "success", "CodeSpider skipped (only ignored paths changed)")
			}
			p.metrics.RecordRun(t.Kind, reviewStatusSkipped, 0, 0, 0, time.Since(startedAt))
			return out, nil
		}
	}

	t.DiffLineCount = countDiffLines(diff)

	var incDiff string
	if p.store != nil && p.workspace != nil && wtDir != "" {
		prevSHA := p.store.LastReviewedSHA(prKey)
		if t.Kind == "pr_review" && prevSHA != "" && prevSHA != t.HeadSHA {
			if d, dErr := p.workspace.DiffCommits(jobCtx, wtDir, prevSHA, t.HeadSHA); dErr == nil && strings.TrimSpace(d) != "" {
				if len(repoCfg.IgnorePaths) > 0 {
					d, _ = repoconfig.FilterDiff(d, repoCfg.IgnorePaths)
				}
				if strings.TrimSpace(d) != "" {
					incDiff = d
					t.PreviousSHA = prevSHA
				}
			}
		}
	}

	// Scan intermediate commit patches + HEAD diff for leaked secrets (including deleted-before-HEAD).
	var secretFindings []security.Finding
	if wtDir != "" && p.workspace != nil && t.BaseRef != "" && t.HeadSHA != "" {
		patches, _ := p.workspace.CommitPatches(jobCtx, wtDir, t.BaseRef, t.HeadSHA)
		secretFindings = security.ScanPatches(patches, diff)
	} else {
		secretFindings = security.ScanPatches("", diff)
	}
	if len(secretFindings) > 0 {
		t.SecretAlerts = security.FormatMarkdownReport(secretFindings)
		p.events.Publish(events.Event{
			PRKey:   prKey,
			Type:    "secret_alert",
			Message: fmt.Sprintf("Detected %d secret finding(s) in PR commit history", len(secretFindings)),
		})
	}

	changedPaths := repoconfig.ExtractChangedPaths(diff)
	t.ChangedPaths = changedPaths
	t.RepoInstructions = repoCfg.Instructions
	if pathInstr := repoCfg.InstructionsForPaths(changedPaths); pathInstr != "" {
		t.RepoInstructions = strings.TrimSpace(t.RepoInstructions + "\n\n" + pathInstr)
	}
	if len(t.RepoSkills) == 0 {
		t.RepoSkills = repoCfg.Skills
	}
	t.RepoModel = repoCfg.Model

	// Checkout base branch worktree if available for differential AST/contract & sandbox comparison.
	var baseWtDir string
	if p.workspace != nil && t.CloneURL != "" && t.BaseRef != "" && wtDir != "" {
		var bw string
		var bClean func()
		var bErr error
		if t.DryRun {
			bw, bClean, bErr = p.workspace.CheckoutPRReadOnly(jobCtx, t.Owner, t.Repo, t.CloneURL, t.BaseRef)
		} else {
			bw, bClean, bErr = p.workspace.CheckoutPR(jobCtx, t.Owner, t.Repo, t.CloneURL, t.BaseRef)
		}
		if bErr == nil {
			baseWtDir = bw
			defer bClean()
		}
	}

	var stages []StageMetric
	detStart := time.Now()
	detReport := p.analysis.Run(analysis.Input{
		RepoSlug:      t.Owner + "/" + t.Repo,
		PRNumber:      t.PRNumber,
		BaseSHA:       t.BaseRef,
		HeadSHA:       t.HeadSHA,
		BaseWorktree:  baseWtDir,
		HeadWorktree:  wtDir,
		Diff:          diff,
		ChangedPaths:  changedPaths,
		ForbidImports: repoCfg.ForbidImports,
		DryRun:        t.DryRun,
	})
	detFindings, suppressedCount := p.memory.FilterFindings(t.Owner+"/"+t.Repo, detReport.Findings)
	out.SuppressedCount = suppressedCount

	var briefParts []string
	if detReport.SemanticDiff.FocusedBrief != "" {
		briefParts = append(briefParts, detReport.SemanticDiff.FocusedBrief)
	}
	if detReport.Brief != "" {
		briefParts = append(briefParts, detReport.Brief)
	}
	if p.opsIntel != nil {
		_, opsPrompt := p.opsIntel.Correlate(t.Owner+"/"+t.Repo, changedPaths)
		if opsPrompt != "" {
			briefParts = append(briefParts, opsPrompt)
		}
	}
	t.DeterministicBrief = strings.Join(briefParts, "\n")
	t.MemoryContext = p.memory.RelevantContext(t.Owner+"/"+t.Repo, changedPaths)
	recordStage(&stages, "deterministic_analysis", "completed", detStart, fmt.Sprintf("%d findings", len(detFindings)))

	// Deterministic short-circuit for trivial equivalent/docs-only automatic webhook PRs.
	if !t.Offline && !t.DryRun && t.Kind == "pr_review" && t.Command == "" &&
		detReport.SemanticDiff.OnlyEquivalentOrDocs && len(detFindings) == 0 && len(secretFindings) == 0 && t.DiffLineCount <= 30 {
		recordStage(&stages, "agent_investigation", "skipped", time.Now(), "short-circuited: equivalent/docs-only change")
		out.Model = "deterministic-short-circuit"
		out.Verdict = "COMMENT"
		out.Summary = "Automated check: changes are documentation/formatting-only with 0 deterministic or secret findings."
		out.Stages = stages
		out.DurationMs = time.Since(startedAt).Milliseconds()
		if p.forge != nil && policy.CheckSideEffectAllowed(policy.EffectSetCommitStatus, perms) == nil {
			p.setReviewCommitStatus(jobCtx, t, "success", "CodeSpider: equivalent/docs-only check passed")
		}
		p.metrics.RecordRun(t.Kind, "success", 0, 0, 0, time.Since(startedAt))
		if p.store != nil && validReviewHistoryMetadata(t) {
			_ = p.store.RecordRun(store.RunRecord{
				PRKey: prKey, Kind: t.Kind, HeadSHA: t.HeadSHA, Model: out.Model, Verdict: out.Verdict,
				Stages: stageNames(stages), DurationMs: out.DurationMs, Status: reviewStatusSuccess, Stage: reviewStageComplete,
				Reason: reviewReasonCompleted, FinishedAt: time.Now().UTC(),
			})
		}
		return out, nil
	}

	// Offline deterministic mode: skip LLM and return/submit deterministic evidence directly.
	if t.Offline {
		out.Model = "offline-deterministic"
		out.Findings = append(out.Findings, detFindings...)
		out.SecretFindings = secretFindings
		out.Verdict = "COMMENT"
		for _, f := range detFindings {
			out.InlineComments = append(out.InlineComments, gitea.ReviewComment{
				Path:       f.Path,
				NewLineNum: f.EndLine,
				Body:       f.RenderInlineBody(),
			})
			if f.Severity == "critical" {
				out.Verdict = "REQUEST_CHANGES"
			}
		}
		if len(secretFindings) > 0 {
			out.Verdict = "REQUEST_CHANGES"
		}
		out.Summary = detReport.Brief
		if out.Summary == "" {
			out.Summary = "Offline deterministic review completed with 0 issues."
		}
		out.DurationMs = time.Since(startedAt).Milliseconds()
		return out, nil
	}

	var auditPtr *audit.Logger
	if !t.DryRun {
		auditPtr = p.audit
	}

	reg := tools.NewRegistry(tools.Params{
		WorktreeDir:           wtDir,
		BaseWorktreeDir:       baseWtDir,
		Workspace:             p.workspace,
		Forge:                 p.forge,
		Sandbox:               p.sandbox,
		Audit:                 auditPtr,
		Permissions:           &perms,
		Trigger:               t,
		Diff:                  diff,
		IncrementalDiff:       incDiff,
		PreviousSHA:           t.PreviousSHA,
		MinSeverity:           repoCfg.MinSeverity,
		DeterministicFindings: detFindings,
		VerifyHeadSHA: func(vCtx context.Context) error {
			return p.verifyHeadUnchanged(vCtx, t)
		},
		EnableWrite:       p.enableWrite && !t.DryRun,
		EnableProofOfBug:  p.enableProofOfBug,
		DryRun:            t.DryRun,
		AuthorName:        p.authorName,
		DeduplicateReview: p.spool != nil && isAutomaticReview(t) && t.HeadSHA != "",
		OnToolCall: func(name, summary string) {
			p.events.Publish(events.Event{
				PRKey:   prKey,
				Type:    "tool_call",
				Tool:    name,
				Message: summary,
			})
		},
	})

	// Pre-agent SHA race check.
	if err := p.verifyHeadUnchanged(jobCtx, t); err != nil {
		p.logger.Warn("aborting stale review; remote PR head moved", "pr", prKey, "err", err)
		p.finishReviewWithError(jobCtx, prKey, t, startedAt, 0, 0, 0, err, reviewStageVerify, reviewReasonHeadChanged)
		return out, err
	}

	agentStart := time.Now()
	res, err := p.agent.Run(jobCtx, t, reg)
	out.TokensUsed = res.TokensUsed
	out.preventReplay = res.PreventAutomaticReplay
	if err != nil {
		if !t.DryRun {
			stage, reason := reviewStageAgent, reviewReasonReviewFailed
			if errors.Is(err, agent.ErrReviewPublication) {
				stage, reason = reviewStagePublication, reviewReasonPublicationFailed
			}
			p.finishReviewWithError(jobCtx, prKey, t, startedAt, res.StepsUsed, res.TokensUsed, res.InlineComments, err, stage, reason)
		}
		return out, err
	}
	recordStage(&stages, "agent_investigation", "completed", agentStart, fmt.Sprintf("%d steps, %d tokens", res.StepsUsed, res.TokensUsed))

	// Post-agent SHA race check before any fallback posting or automations.
	if err := p.verifyHeadUnchanged(jobCtx, t); err != nil {
		p.logger.Warn("aborting post-agent publication; remote PR head moved", "pr", prKey, "err", err)
		if !t.DryRun {
			p.finishReviewWithError(jobCtx, prKey, t, startedAt, res.StepsUsed, res.TokensUsed, res.InlineComments, err, reviewStageVerify, reviewReasonHeadChanged)
		}
		return out, err
	}

	// If the agent never called submit_review on a PR review with deterministic findings, consolidate & flush them now.
	if !res.Submitted && t.Kind == "pr_review" && len(detFindings) > 0 {
		summary := strings.TrimSpace(res.FinalText)
		if summary == "" {
			summary = detReport.Brief
		}
		reg.State.StageSummary(summary, "COMMENT")
		if flushErr := reg.FlushReview(jobCtx); flushErr != nil {
			if !t.DryRun {
				p.finishReviewWithError(jobCtx, prKey, t, startedAt, res.StepsUsed, res.TokensUsed, res.InlineComments, flushErr, reviewStagePublication, reviewReasonPublicationFailed)
			}
			return out, flushErr
		}
		res.Submitted = true
		res.InlineComments = len(reg.State.SnapshotComments())
		res.HasCritical = reg.State.HasCritical()
		res.Summary, res.Verdict = reg.State.FinalSummaryAndVerdict()
	}

	// Fallback: if the agent returned text without calling submit_review/reply_comment, post it.
	if !t.DryRun && !res.Submitted && res.FinalText != "" && p.forge != nil && policy.CheckSideEffectAllowed(policy.EffectPostComment, perms) == nil {
		var postErr error
		if p.spool != nil && isAutomaticReview(t) && t.HeadSHA != "" {
			marker := "<!-- codespider:summary:" + t.HeadSHA + " -->"
			postErr = p.forge.UpsertStickyComment(jobCtx, t.Owner, t.Repo, t.PRNumber, marker, marker+"\n"+res.FinalText)
		} else {
			postErr = p.forge.PostComment(jobCtx, t.Owner, t.Repo, t.PRNumber, res.FinalText)
		}
		if postErr != nil {
			p.finishReviewWithError(jobCtx, prKey, t, startedAt, res.StepsUsed, res.TokensUsed, res.InlineComments, postErr, reviewStagePublication, reviewReasonPublicationFailed)
			return out, postErr
		}
	}

	dur := time.Since(startedAt)
	out.Model = res.ModelUsed
	out.Verdict = res.Verdict
	out.Summary = res.Summary
	if out.Summary == "" {
		out.Summary = res.FinalText
	}
	out.InlineComments = reg.State.SnapshotComments()
	out.Findings = append(detFindings, reg.State.SnapshotFindings()...)
	out.SecretFindings = secretFindings
	out.Stages = stages
	out.StepsUsed = res.StepsUsed
	out.BlueTeamRefuted = res.BlueTeamRefuted
	out.DurationMs = dur.Milliseconds()

	if !t.DryRun {
		p.runPostReviewAutomations(jobCtx, t, perms, repoCfg, diff, wtDir, prAuthor, res, secretFindings)

		if t.Kind == "pr_review" && p.forge != nil && policy.CheckSideEffectAllowed(policy.EffectSetCommitStatus, perms) == nil {
			p.setReviewCommitStatus(jobCtx, t, "success",
				fmt.Sprintf("CodeSpider completed (%d inline comments)", res.InlineComments))
		}

		p.metrics.RecordRun(t.Kind, "success", res.StepsUsed, res.TokensUsed, res.InlineComments, dur)
		if p.store != nil && (!isAutomaticReview(t) || validReviewHistoryMetadata(t)) {
			_ = p.store.RecordRun(store.RunRecord{
				PRKey:          prKey,
				Kind:           t.Kind,
				HeadSHA:        t.HeadSHA,
				Model:          res.ModelUsed,
				Verdict:        out.Verdict,
				StepsUsed:      res.StepsUsed,
				TokensUsed:     res.TokensUsed,
				InlineComments: res.InlineComments,
				Findings:       out.Findings,
				Stages:         stageNames(stages),
				DurationMs:     dur.Milliseconds(),
				Status:         reviewStatusSuccess,
				Stage:          reviewStageComplete,
				Reason:         reviewReasonCompleted,
				FinishedAt:     time.Now().UTC(),
			})
		}
	}

	p.logger.Info("completed agent run",
		"pr", prKey,
		"model", res.ModelUsed,
		"steps", res.StepsUsed,
		"tokens", res.TokensUsed,
		"inline_comments", res.InlineComments,
		"blue_team_refuted", res.BlueTeamRefuted,
		"duration_ms", dur.Milliseconds(),
	)
	return out, nil
}

func (p *Pool) buildHelpMessage() string {
	bot := p.authorName
	if bot == "" {
		bot = "codespider"
	}
	return fmt.Sprintf(`### CodeSpider Commands

- `+"`@%s /review`"+` — Force a fresh pull request review on the current commit.
- `+"`@%s /redteam`"+` — Run an adversarial Red-Team/Blue-Team security audit.
- `+"`@%s /summary`"+` — Generate a structured walkthrough and change summary for this PR.
- `+"`@%s /ci`"+` — Diagnose failing CI / commit status checks for this PR.
- `+"`@%s /fix <instructions>`"+` — Propose (or commit, when collaborator + write mode) targeted code fixes.
- `+"`@%s <question>`"+` — Ask any question about the PR diff or surrounding codebase.
- `+"`@%s /pause`"+` — Pause automatic reviews on this PR (collaborators only); `+"`/review`"+` still works.
- `+"`@%s /resume`"+` — Resume automatic reviews and review the current commit (collaborators only).
- `+"`@%s /resolve`"+` — Resolve all open CodeSpider inline review threads on this PR (collaborators only).
- `+"`@%s /help`"+` — Show this command reference.`, bot, bot, bot, bot, bot, bot, bot, bot, bot, bot)
}

func (p *Pool) finishWithError(prKey string, t gitea.ReviewTrigger, startedAt time.Time, steps, tokens, comments int, err error) {
	p.finishReviewWithError(context.Background(), prKey, t, startedAt, steps, tokens, comments, err, reviewStageAgent, reviewReasonReviewFailed)
}

func (p *Pool) finishReviewWithError(ctx context.Context, prKey string, t gitea.ReviewTrigger, startedAt time.Time, steps, tokens, comments int, err error, stage, reason string) {
	status := reviewStatusFailed
	cause := context.Cause(ctx)
	switch {
	case errors.Is(err, ErrStaleHeadSHA):
		status, stage, reason = reviewStatusStale, reviewStageVerify, reviewReasonHeadChanged
	case errors.Is(cause, errReviewSuperseded):
		status, stage, reason = reviewStatusSuperseded, reviewStageReview, reviewReasonSuperseded
	case errors.Is(cause, errReviewTimeout) || errors.Is(cause, context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded):
		status, stage, reason = reviewStatusTimeout, reviewStageReview, reviewReasonTimeout
	case errors.Is(cause, context.Canceled) || errors.Is(err, context.Canceled):
		status, stage, reason = reviewStatusCanceled, reviewStageReview, reviewReasonCanceled
	}
	if (status == reviewStatusFailed || status == reviewStatusTimeout) && t.Kind == "pr_review" && p.forge != nil {
		p.setReviewCommitStatus(context.Background(), t, "error", "CodeSpider review failed")
	}

	dur := time.Since(startedAt)
	p.metrics.RecordRun(t.Kind, status, steps, tokens, comments, dur)
	p.logger.Error("agent run failed", "pr", prKey, "status", status, "err", err)
	if p.store != nil && (!isAutomaticReview(t) || validReviewHistoryMetadata(t)) {
		_ = p.store.RecordRun(store.RunRecord{
			PRKey:          prKey,
			Kind:           t.Kind,
			HeadSHA:        t.HeadSHA,
			StepsUsed:      steps,
			TokensUsed:     tokens,
			InlineComments: comments,
			DurationMs:     dur.Milliseconds(),
			Status:         status,
			Stage:          stage,
			Reason:         reason,
			FinishedAt:     time.Now().UTC(),
		})
	}
}

func (p *Pool) registerActive(prKey string, cancel context.CancelFunc) uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	if prev, ok := p.active[prKey]; ok {
		prev.cancel()
	}
	p.nextJobID++
	id := p.nextJobID
	p.active[prKey] = activeJob{id: id, cancel: cancel}
	return id
}

func (p *Pool) clearActive(prKey string, id uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if cur, ok := p.active[prKey]; ok && cur.id == id {
		delete(p.active, prKey)
	}
}
