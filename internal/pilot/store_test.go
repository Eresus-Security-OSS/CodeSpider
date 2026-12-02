package pilot

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestEnrollmentRecordFeedbackAndExpiry(t *testing.T) {
	dataDir := t.TempDir()
	store, err := Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.December, 2, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }

	enrollment, err := store.Start("Acme/Payments")
	if err != nil {
		t.Fatal(err)
	}
	if !enrollment.Active || enrollment.Repo != "acme/payments" || enrollment.EndsAt.Sub(enrollment.StartedAt) != Duration {
		t.Fatalf("unexpected enrollment: %+v", enrollment)
	}
	startedAt := enrollment.StartedAt
	now = now.Add(time.Hour)
	repeated, err := store.Start("ACME/PAYMENTS")
	if err != nil || !repeated.StartedAt.Equal(startedAt) {
		t.Fatalf("repeated start must not extend enrollment: %+v, %v", repeated, err)
	}

	const sha = "abcdef0123456789abcdef0123456789abcdef01"
	if !store.Claim("ACME/PAYMENTS", "acme/payments#17", sha) {
		t.Fatal("active commit was not claimed")
	}
	if store.Claim("acme/payments", "acme/payments#17", sha) {
		t.Fatal("duplicate in-flight commit was claimed")
	}
	input := Record{
		PRKey:        "ACME/PAYMENTS#17",
		SHA:          strings.ToUpper(sha),
		Result:       "failed",
		FindingTotal: 11,
		Findings: []Finding{
			{Rule: "CWE-89", Path: "src/handler.go", Title: "Untrusted input reaches SQL query"},
			{Rule: "CWE-798", Path: "src/config.go", Title: "password = hunter2"},
			{Rule: "CWE-22", Path: "../../private.txt", Title: "Path traversal may escape repository"},
		},
	}
	if err := store.Record("acme/payments", input); err != nil {
		t.Fatal(err)
	}
	if !store.HasCommit("acme/payments", "acme/payments#17", sha) {
		t.Fatal("failed terminal result must be recorded for deduplication")
	}
	if store.Claim("acme/payments", "acme/payments#17", sha) {
		t.Fatal("recorded commit was claimed again")
	}
	if err := store.Record("acme/payments", input); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate record error = %v, want ErrDuplicate", err)
	}

	report, err := store.Report("acme/payments")
	if err != nil {
		t.Fatal(err)
	}
	if report.Totals.AnalyzedPRs != 1 || report.Totals.Findings != 11 || len(report.Runs) != 1 || len(report.Runs[0].Findings) != 1 {
		t.Fatalf("unexpected safe report: %+v", report)
	}
	finding := report.Runs[0].Findings[0]
	if finding.Title != "Untrusted input reaches SQL query" || finding.ID == "" || finding.Feedback != "" {
		t.Fatalf("unexpected candidate finding: %+v", finding)
	}
	if err := store.SetFeedback("acme/payments", Feedback{
		PRKey: "acme/payments#17", SHA: sha, FindingID: finding.ID, Feedback: "useful",
	}); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(filepath.Join(dataDir, "pilot.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "password = hunter2") || strings.Contains(string(raw), "../../private.txt") {
		t.Fatal("unsafe title or traversal path was persisted")
	}

	reopened, err := Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	reopened.now = func() time.Time { return now }
	if !reopened.HasCommit("acme/payments", "acme/payments#17", sha) {
		t.Fatal("persisted failed commit was not found after restart")
	}
	if reopened.Claim("acme/payments", "acme/payments#17", sha) {
		t.Fatal("persisted commit was claimed after restart")
	}
	report, err = reopened.Report("acme/payments")
	if err != nil {
		t.Fatal(err)
	}
	if got := report.Runs[0].Findings[0].Feedback; got != "useful" {
		t.Fatalf("feedback after reload = %q, want useful", got)
	}

	now = enrollment.EndsAt
	if reopened.Active("acme/payments") {
		t.Fatal("enrollment remained active at its expiry")
	}
	expiredReport, err := reopened.Report("acme/payments")
	if err != nil {
		t.Fatal(err)
	}
	if expiredReport.Active || len(expiredReport.Runs) != 1 {
		t.Fatalf("expired enrollment report = %+v, want inactive report with run history", expiredReport)
	}
	if err := reopened.SetFeedback("acme/payments", Feedback{
		PRKey: "acme/payments#17", SHA: sha, FindingID: finding.ID, Feedback: "noise",
	}); err != nil {
		t.Fatalf("feedback after expiry failed: %v", err)
	}
	expiredReport, err = reopened.Report("acme/payments")
	if err != nil {
		t.Fatal(err)
	}
	if got := expiredReport.Runs[0].Findings[0].Feedback; got != "noise" {
		t.Fatalf("feedback after expiry = %q, want noise", got)
	}
	if !reopened.HasCommit("acme/payments", "acme/payments#17", sha) {
		t.Fatal("expired enrollment lost its commit deduplication record")
	}
	if _, err := reopened.Start("acme/payments"); !errors.Is(err, ErrExpired) {
		t.Fatalf("restart after expiry error = %v, want ErrExpired", err)
	}
}

func TestConcurrentClaimAndRelease(t *testing.T) {
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Start("acme/api"); err != nil {
		t.Fatal(err)
	}

	var winners atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if store.Claim("acme/api", "acme/api#8", "0123456789abcdef0123456789abcdef01234567") {
				winners.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := winners.Load(); got != 1 {
		t.Fatalf("concurrent claim winners = %d, want 1", got)
	}
	store.Release("acme/api", "acme/api#8", "0123456789abcdef0123456789abcdef01234567")
	if !store.Claim("acme/api", "acme/api#8", "0123456789abcdef0123456789abcdef01234567") {
		t.Fatal("released commit could not be claimed again")
	}
}

func TestNilStoreAndInvalidRepository(t *testing.T) {
	var store *Store
	if store.Active("acme/api") || store.Claim("acme/api", "acme/api#1", "abcdef0") || store.HasCommit("acme/api", "acme/api#1", "abcdef0") {
		t.Fatal("nil store must be inactive and have no claims or records")
	}
	store.Release("acme/api", "acme/api#1", "abcdef0")
	if _, err := store.Start("acme/api"); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("nil store start error = %v, want ErrNotEnrolled", err)
	}

	valid, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := valid.Start("acme/api/extra"); !errors.Is(err, ErrInvalidRepo) {
		t.Fatalf("invalid repository error = %v, want ErrInvalidRepo", err)
	}
	if valid.Active("acme/api/extra") {
		t.Fatal("malformed repository must not be active")
	}
}

func TestPilotRetriesAfterCooldownAndStopsAfterSuccessLimitOrExpiry(t *testing.T) {
	for _, outcome := range []string{"completed", "failed", "expired"} {
		t.Run(outcome, func(t *testing.T) {
			dir := t.TempDir()
			now := time.Now().UTC()
			open := func() *Store {
				s, err := Open(dir)
				if err != nil {
					t.Fatal(err)
				}
				s.now = func() time.Time { return now }
				return s
			}
			s := open()
			const repo, pr, sha = "acme/api", "acme/api#1", "abcdef0"
			enrollment, err := s.Start(repo)
			if err != nil {
				t.Fatal(err)
			}
			fail := Record{PRKey: pr, SHA: sha, Result: "failed", Retryable: true}
			record := func(r Record) {
				t.Helper()
				if !s.Claim(repo, pr, sha) || s.Claim(repo, pr, sha) {
					t.Fatal("expected exactly one claim")
				}
				if err := s.Record(repo, r); err != nil {
					t.Fatal(err)
				}
			}
			record(fail)
			s = open()
			if !s.HasCommit(repo, pr, sha) || s.Claim(repo, pr, sha) {
				t.Fatal("failed attempt must suppress review during cooldown")
			}
			now = now.Add(time.Minute)
			if s.HasCommit(repo, pr, sha) {
				t.Fatal("automatic review did not become eligible for a silent retry")
			}
			switch outcome {
			case "completed":
				record(Record{PRKey: pr, SHA: sha, Result: outcome})
			case "failed":
				record(fail)
				now = now.Add(time.Minute)
				record(fail)
			case "expired":
				now = enrollment.EndsAt
			}
			now = now.Add(time.Minute)
			if !s.HasCommit(repo, pr, sha) || s.Claim(repo, pr, sha) {
				t.Fatalf("automatic review should remain suppressed after %s", outcome)
			}
			report, err := s.Report(repo)
			if err != nil || len(report.Runs) != 1 {
				t.Fatalf("expected one report row per commit: %+v, %v", report, err)
			}
		})
	}
}
