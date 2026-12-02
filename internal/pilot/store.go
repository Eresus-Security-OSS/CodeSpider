// Package pilot stores bounded, local-only records for an explicitly opted-in review pilot.
package pilot

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	Duration = 7 * 24 * time.Hour

	maxRepos             = 32
	maxRecords           = 1000
	maxRecordsPerRepo    = 500
	maxFindingsPerRecord = 25
	maxFindingTotal      = 1_000_000
	maxRuleBytes         = 96
	maxPathBytes         = 512
	maxTitleBytes        = 120
	maxTitleWords        = 14
	maxDataFileBytes     = 32 << 20
)

var (
	ErrInvalidRepo     = errors.New("invalid repository")
	ErrNotEnrolled     = errors.New("repository is not enrolled")
	ErrInactive        = errors.New("pilot is not active")
	ErrExpired         = errors.New("pilot enrollment has expired")
	ErrInvalidRecord   = errors.New("invalid pilot record")
	ErrDuplicate       = errors.New("pilot record already exists")
	ErrNotFound        = errors.New("pilot record or finding not found")
	ErrInvalidFeedback = errors.New("invalid pilot feedback")
	ErrLimitExceeded   = errors.New("pilot storage limit exceeded")
	ErrCorruptState    = errors.New("invalid pilot state")
)

var (
	ruleCharRE         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:/-]*$`)
	findingIDRE        = regexp.MustCompile(`^[0-9a-f]{32}$`)
	credentialTitleRE  = regexp.MustCompile(`(?i)\b(?:api[ -]?key|access[ -]?token|token|password|secret|credential|private[ -]?key)\s*:\s*[A-Za-z0-9_./+-]{8,}`)
	knownSecretTitleRE = regexp.MustCompile(`(?i)\b(?:gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{24,})\b`)
)

// Enrollment is the persisted opt-in window for one canonical owner/name repository.
type Enrollment struct {
	Repo      string    `json:"repo"`
	StartedAt time.Time `json:"started_at"`
	EndsAt    time.Time `json:"ends_at"`
	Active    bool      `json:"active"`
}

// Finding contains only a stable identifier and safe finding metadata. IDs are assigned by Store.Record.
type Finding struct {
	ID       string `json:"id"`
	Rule     string `json:"rule"`
	Path     string `json:"path"`
	Title    string `json:"title"`
	Feedback string `json:"feedback,omitempty"`
}

// Record summarizes the latest review attempt for a PR commit.
type Record struct {
	PRKey        string    `json:"pr_key"`
	SHA          string    `json:"sha"`
	Result       string    `json:"result"`
	AnalyzedAt   time.Time `json:"analyzed_at"`
	Attempts     int       `json:"attempts,omitempty"`
	Retryable    bool      `json:"retryable,omitempty"`
	FindingTotal int       `json:"finding_total"`
	Findings     []Finding `json:"candidate_findings,omitempty"`
}

// Feedback identifies one candidate finding in one PR commit.
type Feedback struct {
	PRKey     string `json:"pr_key"`
	SHA       string `json:"sha"`
	FindingID string `json:"finding_id"`
	Feedback  string `json:"feedback"`
}

// Totals contains only aggregate counts; it carries no model-generated text.
type Totals struct {
	AnalyzedPRs int `json:"analyzed_prs"`
	Findings    int `json:"findings"`
}

// Report contains enrollment state and historical records for a known repo.
type Report struct {
	Enrollment
	Totals Totals   `json:"totals"`
	Runs   []Record `json:"runs"`
}

type savedEnrollment struct {
	Repo      string    `json:"repo"`
	StartedAt time.Time `json:"started_at"`
	EndsAt    time.Time `json:"ends_at"`
}

type persistedState struct {
	Enrollments map[string]savedEnrollment `json:"enrollments"`
	Runs        map[string][]Record        `json:"runs"`
}

// Store persists a bounded pilot state file and tracks in-flight commit claims.
type Store struct {
	mu     sync.Mutex
	path   string
	state  persistedState
	claims map[string]struct{}
	now    func() time.Time
}

// Open loads or initializes pilot.json under dataDir.
func Open(dataDir string) (*Store, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("pilot data directory is required")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create pilot data directory: %w", err)
	}

	filePath := filepath.Join(dataDir, "pilot.json")
	s := &Store{
		path:   filePath,
		state:  emptyState(),
		claims: make(map[string]struct{}),
		now:    time.Now,
	}
	f, err := os.Open(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, fmt.Errorf("open pilot state: %w", err)
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, maxDataFileBytes+1))
	closeErr := f.Close()
	if readErr != nil {
		return nil, fmt.Errorf("read pilot state: %w", readErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close pilot state: %w", closeErr)
	}
	if len(raw) > maxDataFileBytes {
		return nil, ErrLimitExceeded
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: empty state file", ErrCorruptState)
	}
	if err := json.Unmarshal(raw, &s.state); err != nil {
		return nil, fmt.Errorf("decode pilot state: %w", err)
	}
	if err := validateState(&s.state); err != nil {
		return nil, err
	}
	return s, nil
}

func emptyState() persistedState {
	return persistedState{
		Enrollments: make(map[string]savedEnrollment),
		Runs:        make(map[string][]Record),
	}
}

// Start explicitly opts one repository into a fixed seven-day window. Repeated
// calls are idempotent; an expired enrollment cannot be extended or restarted.
func (s *Store) Start(rawRepo string) (Enrollment, error) {
	if s == nil {
		return Enrollment{}, ErrNotEnrolled
	}
	repo, err := canonicalRepo(rawRepo)
	if err != nil {
		return Enrollment{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC().Round(0)
	if saved, ok := s.state.Enrollments[repo]; ok {
		if activeAt(saved, now) {
			return enrollmentView(saved, now), nil
		}
		return Enrollment{}, ErrExpired
	}
	if len(s.state.Enrollments) >= maxRepos {
		return Enrollment{}, ErrLimitExceeded
	}
	next := cloneState(s.state)
	saved := savedEnrollment{Repo: repo, StartedAt: now, EndsAt: now.Add(Duration)}
	next.Enrollments[repo] = saved
	if err := s.saveLocked(next); err != nil {
		return Enrollment{}, err
	}
	s.state = next
	return enrollmentView(saved, now), nil
}

// Active reports whether repo currently has an active explicit enrollment.
func (s *Store) Active(rawRepo string) bool {
	if s == nil {
		return false
	}
	repo, err := canonicalRepo(rawRepo)
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	saved, ok := s.state.Enrollments[repo]
	return ok && activeAt(saved, s.now())
}

// Record persists a terminal pilot result with sanitized finding metadata. A
// claim made while active may be recorded after the seven-day window ends.
func (s *Store) Record(rawRepo string, input Record) error {
	if s == nil {
		return ErrNotEnrolled
	}
	repo, err := canonicalRepo(rawRepo)
	if err != nil {
		return err
	}
	prKey, err := canonicalPRKey(repo, input.PRKey)
	if err != nil {
		return ErrInvalidRecord
	}
	sha, err := canonicalSHA(input.SHA)
	if err != nil {
		return ErrInvalidRecord
	}
	if input.FindingTotal < 0 || input.FindingTotal > maxFindingTotal {
		return ErrInvalidRecord
	}
	input.PRKey = prKey
	input.SHA = sha
	input.AnalyzedAt = s.now().UTC().Round(0)
	record, err := normalizeRecord(repo, input)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	saved, ok := s.state.Enrollments[repo]
	if !ok {
		return ErrNotEnrolled
	}
	claimKey := claimID(repo, prKey, sha)
	if !activeAt(saved, s.now()) {
		if _, claimed := s.claims[claimKey]; !claimed {
			return ErrInactive
		}
	}
	index := commitIndex(s.state, repo, prKey, sha)
	if index >= 0 {
		prior := s.state.Runs[repo][index]
		if _, claimed := s.claims[claimKey]; !claimed || !prior.Retryable || prior.Result != "failed" || prior.Attempts >= 3 {
			return ErrDuplicate
		}
		record.Attempts = max(1, prior.Attempts) + 1
	} else {
		if len(s.state.Runs[repo]) >= maxRecordsPerRepo || totalRecords(s.state) >= maxRecords {
			return ErrLimitExceeded
		}
		record.Attempts = 1
	}
	next := cloneState(s.state)
	if index >= 0 {
		next.Runs[repo][index] = record
	} else {
		next.Runs[repo] = append(next.Runs[repo], record)
	}
	if err := s.saveLocked(next); err != nil {
		return err
	}
	s.state = next
	delete(s.claims, claimKey)
	return nil
}

// Claim reserves an active repo/PR/commit tuple, including eligible retries.
func (s *Store) Claim(rawRepo, rawPRKey, rawSHA string) bool {
	if s == nil {
		return false
	}
	repo, err := canonicalRepo(rawRepo)
	if err != nil {
		return false
	}
	prKey, err := canonicalPRKey(repo, rawPRKey)
	if err != nil {
		return false
	}
	sha, err := canonicalSHA(rawSHA)
	if err != nil {
		return false
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	saved, ok := s.state.Enrollments[repo]
	now := s.now()
	if !ok || !activeAt(saved, now) || suppressesCommit(s.state, repo, prKey, sha, now) {
		return false
	}
	key := claimID(repo, prKey, sha)
	if _, exists := s.claims[key]; exists {
		return false
	}
	s.claims[key] = struct{}{}
	return true
}

// Release clears an in-flight claim when a review exits without a terminal record.
func (s *Store) Release(rawRepo, rawPRKey, rawSHA string) {
	if s == nil {
		return
	}
	repo, err := canonicalRepo(rawRepo)
	if err != nil {
		return
	}
	prKey, err := canonicalPRKey(repo, rawPRKey)
	if err != nil {
		return
	}
	sha, err := canonicalSHA(rawSHA)
	if err != nil {
		return
	}
	s.mu.Lock()
	delete(s.claims, claimID(repo, prKey, sha))
	s.mu.Unlock()
}

// HasCommit reports whether a recorded attempt suppresses an automatic review now.
func (s *Store) HasCommit(rawRepo, rawPRKey, rawSHA string) bool {
	if s == nil {
		return false
	}
	repo, err := canonicalRepo(rawRepo)
	if err != nil {
		return false
	}
	prKey, err := canonicalPRKey(repo, rawPRKey)
	if err != nil {
		return false
	}
	sha, err := canonicalSHA(rawSHA)
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return suppressesCommit(s.state, repo, prKey, sha, s.now())
}

// Report returns enrollment metadata, newest-first run records, and numeric totals, including after expiry.
func (s *Store) Report(rawRepo string) (Report, error) {
	if s == nil {
		return Report{}, ErrNotEnrolled
	}
	repo, err := canonicalRepo(rawRepo)
	if err != nil {
		return Report{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	saved, ok := s.state.Enrollments[repo]
	if !ok {
		return Report{}, ErrNotEnrolled
	}
	now := s.now()

	runs := s.state.Runs[repo]
	out := Report{
		Enrollment: enrollmentView(saved, now),
		Runs:       make([]Record, 0, len(runs)),
	}
	prSeen := make(map[string]struct{}, len(runs))
	for i := len(runs) - 1; i >= 0; i-- {
		run := cloneRecord(runs[i])
		out.Runs = append(out.Runs, run)
		prSeen[run.PRKey] = struct{}{}
		out.Totals.Findings += run.FindingTotal
	}
	out.Totals.AnalyzedPRs = len(prSeen)
	return out, nil
}

// SetFeedback updates one known candidate finding for an existing enrollment, including after expiry.
func (s *Store) SetFeedback(rawRepo string, input Feedback) error {
	if s == nil {
		return ErrNotEnrolled
	}
	repo, err := canonicalRepo(rawRepo)
	if err != nil {
		return err
	}
	prKey, err := canonicalPRKey(repo, input.PRKey)
	if err != nil {
		return ErrInvalidFeedback
	}
	sha, err := canonicalSHA(input.SHA)
	if err != nil || !findingIDRE.MatchString(input.FindingID) {
		return ErrInvalidFeedback
	}
	rating := strings.ToLower(strings.TrimSpace(input.Feedback))
	if rating != "useful" && rating != "noise" {
		return ErrInvalidFeedback
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.state.Enrollments[repo]
	if !ok {
		return ErrNotEnrolled
	}

	next := cloneState(s.state)
	for i := range next.Runs[repo] {
		run := &next.Runs[repo][i]
		if run.PRKey != prKey || run.SHA != sha {
			continue
		}
		for j := range run.Findings {
			if run.Findings[j].ID != input.FindingID {
				continue
			}
			run.Findings[j].Feedback = rating
			if err := s.saveLocked(next); err != nil {
				return err
			}
			s.state = next
			return nil
		}
	}
	return ErrNotFound
}

func (s *Store) saveLocked(next persistedState) error {
	raw, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return fmt.Errorf("encode pilot state: %w", err)
	}
	if len(raw) > maxDataFileBytes {
		return ErrLimitExceeded
	}
	tmp := s.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create pilot state temp file: %w", err)
	}
	removeTemp := true
	defer func() {
		if removeTemp {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("secure pilot state temp file: %w", err)
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return fmt.Errorf("write pilot state temp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync pilot state temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close pilot state temp file: %w", err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return fmt.Errorf("replace pilot state: %w", err)
	}
	removeTemp = false
	return nil
}

func validateState(state *persistedState) error {
	if state.Enrollments == nil {
		state.Enrollments = make(map[string]savedEnrollment)
	}
	if state.Runs == nil {
		state.Runs = make(map[string][]Record)
	}
	if len(state.Enrollments) > maxRepos {
		return ErrLimitExceeded
	}
	for repo, saved := range state.Enrollments {
		canonical, err := canonicalRepo(repo)
		if err != nil || canonical != repo || saved.Repo != repo || saved.StartedAt.IsZero() || saved.EndsAt.Sub(saved.StartedAt) != Duration {
			return ErrCorruptState
		}
	}

	total := 0
	for repo, runs := range state.Runs {
		if _, ok := state.Enrollments[repo]; !ok {
			return ErrCorruptState
		}
		if len(runs) > maxRecordsPerRepo {
			return ErrLimitExceeded
		}
		seen := make(map[string]struct{}, len(runs))
		for _, saved := range runs {
			prKey, err := canonicalPRKey(repo, saved.PRKey)
			if err != nil || prKey != saved.PRKey {
				return ErrCorruptState
			}
			sha, err := canonicalSHA(saved.SHA)
			if err != nil || sha != saved.SHA {
				return ErrCorruptState
			}
			if saved.AnalyzedAt.IsZero() {
				return ErrCorruptState
			}
			normalized, err := normalizeRecord(repo, saved)
			if err != nil || !sameRecord(saved, normalized) {
				return ErrCorruptState
			}
			key := claimID(repo, saved.PRKey, saved.SHA)
			if _, duplicate := seen[key]; duplicate {
				return ErrCorruptState
			}
			seen[key] = struct{}{}
			total++
		}
	}
	if total > maxRecords {
		return ErrLimitExceeded
	}
	return nil
}

func normalizeRecord(repo string, input Record) (Record, error) {
	result := strings.ToLower(strings.TrimSpace(input.Result))
	if result != "completed" && result != "failed" {
		return Record{}, ErrInvalidRecord
	}
	if input.Attempts < 0 || input.Attempts > 3 || (input.Retryable && result != "failed") {
		return Record{}, ErrInvalidRecord
	}
	if input.FindingTotal < 0 || input.FindingTotal > maxFindingTotal {
		return Record{}, ErrInvalidRecord
	}

	total := input.FindingTotal
	if total < len(input.Findings) {
		total = len(input.Findings)
	}
	if total > maxFindingTotal {
		return Record{}, ErrInvalidRecord
	}

	var safe []Finding
	occurrences := make(map[string]int)
	for _, candidate := range input.Findings {
		if len(safe) >= maxFindingsPerRecord {
			break
		}
		rule, ruleOK := safeRule(candidate.Rule)
		filePath, pathOK := safePath(candidate.Path)
		title, titleOK := safeTitle(candidate.Title)
		if !ruleOK || !pathOK || !titleOK {
			continue
		}
		candidate = Finding{Rule: rule, Path: filePath, Title: title}
		fingerprint := candidate.Rule + "\x00" + candidate.Path + "\x00" + candidate.Title
		ordinal := occurrences[fingerprint]
		occurrences[fingerprint] = ordinal + 1
		candidate.ID = findingID(repo, input.PRKey, input.SHA, fingerprint, ordinal)
		safe = append(safe, candidate)
	}
	if len(safe) == 0 {
		safe = nil
	}
	return Record{
		PRKey:        input.PRKey,
		SHA:          input.SHA,
		Result:       result,
		AnalyzedAt:   input.AnalyzedAt,
		Attempts:     input.Attempts,
		Retryable:    input.Retryable,
		FindingTotal: total,
		Findings:     safe,
	}, nil
}

func safeRule(raw string) (string, bool) {
	value := strings.TrimSpace(raw)
	return value, len(value) > 0 && len(value) <= maxRuleBytes && ruleCharRE.MatchString(value)
}

func safePath(raw string) (string, bool) {
	if !utf8.ValidString(raw) || len(raw) == 0 || len(raw) > maxPathBytes {
		return "", false
	}
	for _, r := range raw {
		if unicode.IsControl(r) || r == ':' {
			return "", false
		}
	}
	value := strings.TrimSpace(raw)
	if value == "" || strings.HasPrefix(value, "/") || strings.Contains(value, "\\") || strings.Contains(value, "://") {
		return "", false
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == ".." {
			return "", false
		}
	}
	clean := path.Clean(value)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", false
	}
	return clean, true
}

func safeTitle(raw string) (string, bool) {
	if !utf8.ValidString(raw) || len(raw) == 0 || len(raw) > maxTitleBytes {
		return "", false
	}
	for _, r := range raw {
		if unicode.IsControl(r) || (unicode.IsSpace(r) && r != ' ') {
			return "", false
		}
	}
	value := strings.TrimSpace(raw)
	if value == "" || strings.Contains(value, "://") || credentialTitleRE.MatchString(value) || knownSecretTitleRE.MatchString(value) {
		return "", false
	}
	for _, r := range value {
		if r == ' ' || unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(".,:/-", r) {
			continue
		}
		return "", false
	}
	words := strings.Fields(value)
	if len(words) == 0 || len(words) > maxTitleWords {
		return "", false
	}
	for _, word := range words {
		if len(word) > 32 {
			return "", false
		}
	}
	return strings.Join(words, " "), true
}

func canonicalRepo(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	parts := strings.Split(value, "/")
	if len(parts) != 2 {
		return "", ErrInvalidRepo
	}
	for _, part := range parts {
		if len(part) == 0 || len(part) > 100 || part == "." || part == ".." {
			return "", ErrInvalidRepo
		}
		for i, r := range part {
			allowed := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.'
			if !allowed || (i == 0 && !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9')) {
				return "", ErrInvalidRepo
			}
		}
	}
	return strings.ToLower(value), nil
}

func canonicalPRKey(repo, raw string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(raw))
	prefix := repo + "#"
	if !strings.HasPrefix(value, prefix) {
		return "", ErrInvalidRecord
	}
	numberText := strings.TrimPrefix(value, prefix)
	if numberText == "" {
		return "", ErrInvalidRecord
	}
	for _, r := range numberText {
		if r < '0' || r > '9' {
			return "", ErrInvalidRecord
		}
	}
	number, err := strconv.ParseInt(numberText, 10, 64)
	if err != nil || number <= 0 {
		return "", ErrInvalidRecord
	}
	return prefix + strconv.FormatInt(number, 10), nil
}

func canonicalSHA(raw string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(raw))
	if len(value) < 7 || len(value) > 64 {
		return "", ErrInvalidRecord
	}
	for _, r := range value {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return "", ErrInvalidRecord
		}
	}
	return value, nil
}

func findingID(repo, prKey, sha, fingerprint string, ordinal int) string {
	sum := sha256.Sum256([]byte(repo + "\x00" + prKey + "\x00" + sha + "\x00" + fingerprint + "\x00" + strconv.Itoa(ordinal)))
	return hex.EncodeToString(sum[:16])
}

func claimID(repo, prKey, sha string) string {
	return repo + "\x00" + prKey + "\x00" + sha
}

func activeAt(saved savedEnrollment, now time.Time) bool {
	return !now.Before(saved.StartedAt) && now.Before(saved.EndsAt)
}

func enrollmentView(saved savedEnrollment, now time.Time) Enrollment {
	return Enrollment{Repo: saved.Repo, StartedAt: saved.StartedAt, EndsAt: saved.EndsAt, Active: activeAt(saved, now)}
}

func commitIndex(state persistedState, repo, prKey, sha string) int {
	for i, run := range state.Runs[repo] {
		if run.PRKey == prKey && run.SHA == sha {
			return i
		}
	}
	return -1
}

func suppressesCommit(state persistedState, repo, prKey, sha string, now time.Time) bool {
	index := commitIndex(state, repo, prKey, sha)
	if index < 0 {
		return false
	}
	run := state.Runs[repo][index]
	return run.Result != "failed" || !run.Retryable || run.Attempts >= 3 ||
		!activeAt(state.Enrollments[repo], now) || now.Before(run.AnalyzedAt.Add(time.Minute))
}

func totalRecords(state persistedState) int {
	total := 0
	for _, runs := range state.Runs {
		total += len(runs)
	}
	return total
}

func cloneState(input persistedState) persistedState {
	out := persistedState{
		Enrollments: make(map[string]savedEnrollment, len(input.Enrollments)),
		Runs:        make(map[string][]Record, len(input.Runs)),
	}
	for repo, saved := range input.Enrollments {
		out.Enrollments[repo] = saved
	}
	for repo, runs := range input.Runs {
		clones := make([]Record, len(runs))
		for i := range runs {
			clones[i] = cloneRecord(runs[i])
		}
		out.Runs[repo] = clones
	}
	return out
}

func cloneRecord(input Record) Record {
	out := input
	if len(input.Findings) > 0 {
		out.Findings = append([]Finding(nil), input.Findings...)
	}
	return out
}

func sameRecord(a, b Record) bool {
	if a.PRKey != b.PRKey || a.SHA != b.SHA || a.Result != b.Result || a.Attempts != b.Attempts ||
		a.Retryable != b.Retryable || !a.AnalyzedAt.Equal(b.AnalyzedAt) || a.FindingTotal != b.FindingTotal || len(a.Findings) != len(b.Findings) {
		return false
	}
	for i := range a.Findings {
		saved := a.Findings[i]
		if saved.Feedback != "" && saved.Feedback != "useful" && saved.Feedback != "noise" {
			return false
		}
		saved.Feedback = ""
		if saved != b.Findings[i] {
			return false
		}
	}
	return true
}
