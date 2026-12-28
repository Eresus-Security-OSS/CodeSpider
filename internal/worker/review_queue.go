package worker

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/gitea"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/llm"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/store"
)

const maxQueueRecordBytes = 16 << 10

type queuedReview struct {
	gitea.ReviewTrigger
	recovered        bool
	deadLetterReplay bool
	queuedAt         time.Time
}

type queueRecord struct {
	Owner  string `json:"owner"`
	Repo   string `json:"repo"`
	Number int64  `json:"number"`
	SHA    string `json:"sha"`
	Replay bool   `json:"replay,omitempty"`
}

type reviewSpool struct {
	dir     string
	lastID  uint64
	pending map[reviewQueueKey]uint64
}

// RestoreReviewQueue opens the disk queue and restores unfinished automatic reviews.
// Call once before starting workers or accepting requests.
func (p *Pool) RestoreReviewQueue(dataDir, forgeURL string) (int, error) {
	if p.forge == nil {
		return 0, errors.New("cannot restore review queue without a forge provider")
	}
	if p.spool != nil {
		return 0, errors.New("review queue is already initialized")
	}
	scope := sha256.Sum256([]byte(p.forge.Name() + "\x00" + forgeURL))
	dir := filepath.Join(dataDir, "review-queue", fmt.Sprintf("%x", scope))
	spool, restored, err := openReviewSpool(dir)
	if err != nil {
		return 0, err
	}
	for _, job := range restored {
		key, _ := queueKey(job.ReviewTrigger)
		p.inFlight[key] = struct{}{}
		p.waiting[job.queuedAt]++
		p.enqueueScheduled(job)
	}
	p.spool = spool
	return len(restored), nil
}

func openReviewSpool(dir string) (*reviewSpool, []queuedReview, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	spool := &reviewSpool{dir: dir, pending: make(map[reviewQueueKey]uint64)}
	var jobs []queuedReview
	for _, entry := range entries {
		name := entry.Name()
		if entry.Type().IsRegular() && strings.HasPrefix(name, ".pending-") {
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				return nil, nil, err
			}
			continue
		}
		stem, ok := strings.CutSuffix(name, ".json")
		if !ok {
			continue
		}
		id, err := strconv.ParseUint(stem, 10, 64)
		if err != nil || id == 0 || !entry.Type().IsRegular() || name != queueFilename(id) {
			return nil, nil, fmt.Errorf("invalid review queue file %q", name)
		}
		trigger, replay, err := readQueueRecord(filepath.Join(dir, name))
		if err != nil {
			return nil, nil, fmt.Errorf("restore review queue file %q: %w", name, err)
		}
		key, ok := queueKey(trigger)
		if !ok || spool.pending[key] != 0 {
			return nil, nil, fmt.Errorf("invalid or duplicate review queue record %q", name)
		}
		spool.pending[key] = id
		spool.lastID = id
		info, err := entry.Info()
		if err != nil {
			return nil, nil, err
		}
		jobs = append(jobs, queuedReview{ReviewTrigger: trigger, recovered: true, deadLetterReplay: replay, queuedAt: info.ModTime()})
	}
	return spool, jobs, nil
}

func readQueueRecord(path string) (gitea.ReviewTrigger, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return gitea.ReviewTrigger{}, false, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxQueueRecordBytes+1))
	if err != nil {
		return gitea.ReviewTrigger{}, false, err
	}
	var rec queueRecord
	if len(data) > maxQueueRecordBytes || json.Unmarshal(data, &rec) != nil {
		return gitea.ReviewTrigger{}, false, errors.New("invalid queue record")
	}
	return gitea.ReviewTrigger{
		Kind: "pr_review", Owner: rec.Owner, Repo: rec.Repo, PRNumber: rec.Number, HeadSHA: rec.SHA,
	}, rec.Replay, nil
}

func queueFilename(id uint64) string {
	return fmt.Sprintf("%020d.json", id)
}

func (s *reviewSpool) save(key reviewQueueKey, replay bool) error {
	if id := s.pending[key]; id != 0 {
		if replay {
			return s.markReplay(key, id)
		}
		return nil
	}
	id := s.lastID + 1
	if id == 0 {
		return errors.New("review queue sequence exhausted")
	}
	data, err := json.Marshal(queueRecord{Owner: key.owner, Repo: key.repo, Number: key.number, SHA: key.sha, Replay: replay})
	if err != nil {
		return err
	}
	if len(data) > maxQueueRecordBytes {
		return errors.New("review queue record is too large")
	}
	f, err := os.CreateTemp(s.dir, ".pending-")
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(f.Name())
		}
	}()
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
	if err := os.Rename(f.Name(), filepath.Join(s.dir, queueFilename(id))); err != nil {
		return err
	}
	committed = true
	s.lastID = id
	s.pending[key] = id
	return nil
}

func (s *reviewSpool) markReplay(key reviewQueueKey, id uint64) error {
	data, err := json.Marshal(queueRecord{Owner: key.owner, Repo: key.repo, Number: key.number, SHA: key.sha, Replay: true})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(s.dir, ".pending-")
	if err != nil {
		return err
	}
	name := f.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(name)
		}
	}()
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
	if err := os.Rename(name, filepath.Join(s.dir, queueFilename(id))); err != nil {
		return err
	}
	committed = true
	return nil
}

func (s *reviewSpool) complete(key reviewQueueKey) error {
	id := s.pending[key]
	if id == 0 {
		return nil
	}
	if err := os.Remove(filepath.Join(s.dir, queueFilename(id))); err != nil && !os.IsNotExist(err) {
		return err
	}
	delete(s.pending, key)
	return nil
}

func (p *Pool) refreshRecoveredReview(ctx context.Context, t *gitea.ReviewTrigger) (bool, error) {
	prKey := store.PRKey(t.Owner, t.Repo, t.PRNumber)
	if p.store.IsPaused(prKey) {
		p.recordReviewOutcome(*t, reviewStatusSkipped, reviewStageGate, reviewReasonPaused)
		return false, nil
	}
	if p.store != nil && p.store.IsAlreadyReviewed(prKey, t.HeadSHA) {
		p.recordReviewOutcome(*t, reviewStatusSkipped, reviewStageGate, reviewReasonAlreadyReviewed)
		return false, nil
	}
	pr, err := p.forge.GetPullRequest(ctx, t.Owner, t.Repo, t.PRNumber)
	if err != nil || pr.State == "" {
		p.recordReviewOutcome(*t, reviewStatusFailed, reviewStageHydrate, reviewReasonMetadataUnavailable)
		return false, err
	}
	if pr.State != "open" || pr.Merged {
		p.recordReviewOutcome(*t, reviewStatusSkipped, reviewStageFilter, reviewReasonPRClosed)
		return false, nil
	}
	if pr.Head.SHA != "" && !strings.EqualFold(pr.Head.SHA, t.HeadSHA) {
		p.recordReviewOutcome(*t, reviewStatusStale, reviewStageVerify, reviewReasonHeadChanged)
		return false, nil
	}
	if reason := p.automaticReviewSkip(pr); reason != "" {
		p.recordReviewOutcome(*t, reviewStatusSkipped, reviewStageFilter, reason)
		return false, nil
	}
	if pr.Head.SHA == "" || pr.Base.Repo.CloneURL == "" {
		p.recordReviewOutcome(*t, reviewStatusFailed, reviewStageHydrate, reviewReasonMetadataUnavailable)
		return false, nil
	}
	p.populateReviewTrigger(t, pr)
	return true, nil
}

func canReplayReview(result DryRunResult, err error) bool {
	return !result.preventReplay && retryableReviewError(err)
}

func retryableReviewError(err error) bool {
	var status *gitea.HTTPError
	if errors.As(err, &status) {
		return status.Code == 408 || status.Code == 429 || status.Code >= 500
	}
	var network net.Error
	return errors.Is(err, llm.ErrTransient) || errors.Is(err, io.ErrUnexpectedEOF) ||
		(errors.As(err, &network) && network.Timeout())
}
