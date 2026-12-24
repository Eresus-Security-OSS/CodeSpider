package tools

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/evidence"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/gitea"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/policy"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/provider"
)

type reviewBudgetForge struct {
	provider.ForgeProvider
	reviews           []gitea.PullReview
	reviewComments    map[int64][]gitea.PullReviewComment
	submitted         []gitea.CreateReviewRequest
	listReviewsCalls  int
	listCommentsCalls int
}

func (f *reviewBudgetForge) SubmitReview(_ context.Context, _, _ string, _ int64, review gitea.CreateReviewRequest) error {
	f.submitted = append(f.submitted, review)
	return nil
}

func (f *reviewBudgetForge) ListPullReviews(context.Context, string, string, int64) ([]gitea.PullReview, error) {
	f.listReviewsCalls++
	return append([]gitea.PullReview(nil), f.reviews...), nil
}

func (f *reviewBudgetForge) ListPullReviewComments(_ context.Context, _, _ string, _, reviewID int64) ([]gitea.PullReviewComment, error) {
	f.listCommentsCalls++
	return append([]gitea.PullReviewComment(nil), f.reviewComments[reviewID]...), nil
}

func (f *reviewBudgetForge) ResolveReviewComment(context.Context, string, string, int64) error {
	return nil
}

func staticReviewFinding(ruleID, path string, line int64, symbol, severity string, state evidence.State) evidence.Finding {
	finding := evidence.Finding{
		RuleID:    ruleID,
		Category:  "security",
		Severity:  severity,
		State:     state,
		Path:      path,
		EndLine:   line,
		Symbol:    symbol,
		Body:      "A statically identified condition needs review.",
		Evidence:  []string{"deterministic rule matched the changed code"},
		CommitSHA: "old-head",
	}
	finding.Fingerprint = evidence.ComputeFingerprint(finding.RuleID, finding.Category, finding.Path, finding.Symbol)
	return finding
}

func stageModelComment(t *testing.T, reg *Registry, path string, line int64, body string) {
	t.Helper()
	args, err := json.Marshal(struct {
		Path     string `json:"path"`
		Line     int64  `json:"line"`
		Severity string `json:"severity"`
		Body     string `json:"body"`
	}{Path: path, Line: line, Severity: "warning", Body: body})
	if err != nil {
		t.Fatalf("marshal model comment: %v", err)
	}
	if _, err := reg.Execute(context.Background(), "add_inline_comment", string(args)); err != nil {
		t.Fatalf("stage model comment: %v", err)
	}
}

func TestReviewFlushRanksAndCapsInlineCommentsAcrossSubmissions(t *testing.T) {
	forge := &reviewBudgetForge{}
	var shaChecks int
	findings := []evidence.Finding{
		staticReviewFinding("CS-TEST-HUMAN", "pkg/human.go", 3, "humanFinding", "info", evidence.StateHumanConfirmed),
		staticReviewFinding("CS-TEST-DIFF", "pkg/diff.go", 5, "diffFinding", "warning", evidence.StateDifferentiallyReproduced),
		staticReviewFinding("CS-TEST-STATIC", "pkg/model.go", 8, "staticFinding", "critical", evidence.StateStaticallySupported),
		staticReviewFinding("CS-TEST-STATIC", "pkg/overflow-a.go", 12, "overflowA", "warning", evidence.StateStaticallySupported),
		staticReviewFinding("CS-TEST-STATIC", "pkg/overflow-b.go", 14, "overflowB", "info", evidence.StateStaticallySupported),
	}
	reg := NewRegistry(Params{
		Forge:                 forge,
		Trigger:               gitea.ReviewTrigger{Owner: "acme", Repo: "widget", PRNumber: 7, HeadSHA: "new-head"},
		AuthorName:            "codespider",
		DeterministicFindings: findings,
		VerifyHeadSHA: func(context.Context) error {
			shaChecks++
			return nil
		},
	})
	reg.SetDeferSubmit(true)
	stageModelComment(t, reg, "pkg/model.go", 8, "Model wording for a deterministic finding.")
	stageModelComment(t, reg, "pkg/model-only.go", 30, "This concern has no deterministic evidence.")

	for _, summary := range []string{"first staged summary", "second staged summary"} {
		if _, err := reg.Execute(context.Background(), "submit_review", `{"verdict":"COMMENT","summary":"`+summary+`"}`); err != nil {
			t.Fatalf("stage review submission: %v", err)
		}
	}
	if len(forge.submitted) != 0 {
		t.Fatalf("deferred submissions wrote before flush: %d", len(forge.submitted))
	}
	if err := reg.FlushReview(context.Background()); err != nil {
		t.Fatalf("flush review: %v", err)
	}
	if len(forge.submitted) != 1 {
		t.Fatalf("expected one review after repeated staged submits, got %d", len(forge.submitted))
	}
	request := forge.submitted[0]
	if len(request.Comments) != maxInlineReviewComments {
		t.Fatalf("expected at most %d inline comments, got %d", maxInlineReviewComments, len(request.Comments))
	}
	if request.Comments[0].Path != "pkg/human.go" || request.Comments[1].Path != "pkg/diff.go" || request.Comments[2].Path != "pkg/model.go" {
		t.Fatalf("inline comments were not evidence-ranked: %+v", request.Comments)
	}
	if !strings.Contains(request.Comments[2].Body, "[DETERMINISTIC EVIDENCE]") || strings.Contains(request.Comments[2].Body, "[MODEL INFERENCE]") {
		t.Fatalf("static evidence was not labeled distinctly: %s", request.Comments[2].Body)
	}
	if !strings.Contains(request.Comments[2].Body, findingMarker(findings[2])) || !strings.Contains(request.Body, findingMarker(findings[2])) {
		t.Fatalf("stable finding marker missing from inline comment or review summary: %+v", request)
	}
	if !strings.Contains(request.Body, "second staged summary") || !strings.Contains(request.Body, "MODEL INFERENCE — NOT INDEPENDENTLY VERIFIED") ||
		!strings.Contains(request.Body, "pkg/overflow-a.go") || !strings.Contains(request.Body, "pkg/overflow-b.go") {
		t.Fatalf("model and overflow findings were not retained in the latest review summary: %s", request.Body)
	}
	if shaChecks != 1 || reg.State.CommentCount() != maxInlineReviewComments {
		t.Fatalf("unexpected final state: SHA checks=%d inline=%d", shaChecks, reg.State.CommentCount())
	}
	if _, err := reg.Execute(context.Background(), "submit_review", `{"verdict":"COMMENT","summary":"late resubmit"}`); err != nil {
		t.Fatalf("repeat submit should be suppressed: %v", err)
	}
	if len(forge.submitted) != 1 {
		t.Fatalf("repeat submission bypassed run budget: %d reviews", len(forge.submitted))
	}
}

func TestPriorOwnedInlineFindingIsSuppressedAndReportedInSummary(t *testing.T) {
	oldFinding := staticReviewFinding("CS-OWNED", "pkg/file.go", 5, "stableFunction", "warning", evidence.StateStaticallySupported)
	newFinding := oldFinding
	newFinding.EndLine = 80
	newFinding.CommitSHA = "new-head"
	marker := findingMarker(oldFinding)
	forge := &reviewBudgetForge{
		reviews: []gitea.PullReview{{ID: 9, User: gitea.User{Login: "codespider"}, Body: "previous review"}},
		reviewComments: map[int64][]gitea.PullReviewComment{
			9: {{ID: 12, Body: "Previously reported.\n\n" + marker, Path: "pkg/file.go", User: gitea.User{Login: "codespider"}}},
		},
	}
	reg := NewRegistry(Params{
		Forge:                 forge,
		Trigger:               gitea.ReviewTrigger{Owner: "acme", Repo: "widget", PRNumber: 7, HeadSHA: "new-head"},
		AuthorName:            "codespider",
		DeterministicFindings: []evidence.Finding{newFinding},
	})
	reg.State.StageSummary("Updated findings for the new head.", "COMMENT")
	if err := reg.FlushReview(context.Background()); err != nil {
		t.Fatalf("flush review: %v", err)
	}
	if len(forge.submitted) != 1 || len(forge.submitted[0].Comments) != 0 {
		t.Fatalf("owned prior inline finding was reposted: %+v", forge.submitted)
	}
	if !strings.Contains(forge.submitted[0].Body, "ALREADY REPORTED") || !strings.Contains(forge.submitted[0].Body, "Updated findings for the new head.") {
		t.Fatalf("suppressed finding was not retained in the new summary: %s", forge.submitted[0].Body)
	}
	if forge.listReviewsCalls != 1 || forge.listCommentsCalls != 1 {
		t.Fatalf("provider review comments were not consulted: reviews=%d comments=%d", forge.listReviewsCalls, forge.listCommentsCalls)
	}
	if forge.reviewComments[9][0].Body != "Previously reported.\n\n"+marker {
		t.Fatal("existing owned comment was modified")
	}
}

func TestDurableReviewReplayReusesOwnedCommitReview(t *testing.T) {
	const marker = "<!-- codespider:review:current -->\n"
	for _, author := range []string{"codespider", "alice"} {
		t.Run(author, func(t *testing.T) {
			forge := &reviewBudgetForge{reviews: []gitea.PullReview{{
				ID: 1, CommitID: "current", Body: marker + "Original review", User: gitea.User{Login: author},
			}}}
			reg := NewRegistry(Params{
				Forge: forge, AuthorName: "codespider", DeduplicateReview: true,
				Trigger: gitea.ReviewTrigger{Owner: "acme", Repo: "widget", PRNumber: 7, HeadSHA: "current"},
			})
			reg.State.StageSummary("New review", "COMMENT")
			if err := reg.FlushReview(t.Context()); err != nil {
				t.Fatal(err)
			}
			if author == "codespider" {
				if len(forge.submitted) != 0 {
					t.Fatal("the same commit was published twice")
				}
			} else if len(forge.submitted) != 1 || !strings.HasPrefix(forge.submitted[0].Body, marker) {
				t.Fatalf("third-party comment interfered with publication: %+v", forge.submitted)
			}
		})
	}
}

func TestThirdPartyInlineMarkerDoesNotSuppressFinding(t *testing.T) {
	finding := staticReviewFinding("CS-THIRD-PARTY", "pkg/file.go", 5, "stableFunction", "warning", evidence.StateStaticallySupported)
	marker := findingMarker(finding)
	forge := &reviewBudgetForge{
		reviews: []gitea.PullReview{
			{ID: 1, User: gitea.User{Login: "codespider"}},
			{ID: 2, User: gitea.User{Login: "alice"}, Body: marker},
		},
		reviewComments: map[int64][]gitea.PullReviewComment{
			1: {{ID: 3, Body: marker, Path: finding.Path, User: gitea.User{Login: "alice"}}},
			2: {{ID: 4, Body: marker, Path: finding.Path, User: gitea.User{Login: "alice"}}},
		},
	}
	reg := NewRegistry(Params{
		Forge:                 forge,
		Trigger:               gitea.ReviewTrigger{Owner: "acme", Repo: "widget", PRNumber: 7, HeadSHA: "new-head"},
		AuthorName:            "codespider",
		DeterministicFindings: []evidence.Finding{finding},
	})
	reg.State.StageSummary("Current review.", "COMMENT")
	if err := reg.FlushReview(context.Background()); err != nil {
		t.Fatalf("flush review: %v", err)
	}
	if len(forge.submitted) != 1 || len(forge.submitted[0].Comments) != 1 {
		t.Fatalf("third-party marker suppressed an owned finding: %+v", forge.submitted)
	}
	if forge.listCommentsCalls != 1 || forge.reviewComments[1][0].Body != marker || forge.reviewComments[2][0].Body != marker {
		t.Fatal("third-party comments were changed or ownership was not checked")
	}
}

func TestDryRunDoesNotReadOrWriteForgeReviewData(t *testing.T) {
	forge := &reviewBudgetForge{}
	var shaChecks int
	reg := NewRegistry(Params{
		Forge:                 forge,
		Trigger:               gitea.ReviewTrigger{Owner: "acme", Repo: "widget", PRNumber: 7, HeadSHA: "head"},
		AuthorName:            "codespider",
		DeterministicFindings: []evidence.Finding{staticReviewFinding("CS-DRY-RUN", "pkg/file.go", 5, "stableFunction", "warning", evidence.StateStaticallySupported)},
		DryRun:                true,
		VerifyHeadSHA: func(context.Context) error {
			shaChecks++
			return nil
		},
	})
	reg.State.StageSummary("Dry-run summary.", "COMMENT")
	if err := reg.FlushReview(context.Background()); err != nil {
		t.Fatalf("dry-run flush: %v", err)
	}
	if len(forge.submitted) != 0 || forge.listReviewsCalls != 0 || forge.listCommentsCalls != 0 || shaChecks != 0 {
		t.Fatalf("dry run contacted forge or checked remote SHA: submits=%d reviews=%d comments=%d SHA=%d",
			len(forge.submitted), forge.listReviewsCalls, forge.listCommentsCalls, shaChecks)
	}
}

func TestFlushReviewKeepsPermissionAndHeadSHAChecks(t *testing.T) {
	t.Run("permission denied", func(t *testing.T) {
		forge := &reviewBudgetForge{}
		reg := NewRegistry(Params{
			Forge:                 forge,
			Trigger:               gitea.ReviewTrigger{Owner: "acme", Repo: "widget", PRNumber: 7},
			DeterministicFindings: []evidence.Finding{staticReviewFinding("CS-PERMISSION", "pkg/file.go", 5, "stableFunction", "warning", evidence.StateStaticallySupported)},
			Permissions:           &policy.PermissionSet{},
		})
		reg.State.StageSummary("Denied review.", "COMMENT")
		if err := reg.FlushReview(context.Background()); err == nil {
			t.Fatal("expected review permission denial")
		}
		if len(forge.submitted) != 0 || forge.listReviewsCalls != 0 {
			t.Fatalf("permission denial contacted forge: submissions=%d review reads=%d", len(forge.submitted), forge.listReviewsCalls)
		}
	})

	t.Run("stale head", func(t *testing.T) {
		forge := &reviewBudgetForge{}
		reg := NewRegistry(Params{
			Forge:                 forge,
			Trigger:               gitea.ReviewTrigger{Owner: "acme", Repo: "widget", PRNumber: 7},
			DeterministicFindings: []evidence.Finding{staticReviewFinding("CS-STALE", "pkg/file.go", 5, "stableFunction", "warning", evidence.StateStaticallySupported)},
			Permissions:           &policy.PermissionSet{Caps: policy.CapPostReview},
			VerifyHeadSHA: func(context.Context) error {
				return errors.New("head changed")
			},
		})
		reg.State.StageSummary("Stale review.", "COMMENT")
		if err := reg.FlushReview(context.Background()); err == nil {
			t.Fatal("expected stale-head rejection")
		}
		if len(forge.submitted) != 0 {
			t.Fatalf("stale review was submitted: %d", len(forge.submitted))
		}
	})
}

func TestConsolidationDoesNotDuplicateOutOfDiffNotes(t *testing.T) {
	diff := strings.Join([]string{
		"diff --git a/pkg/file.go b/pkg/file.go",
		"--- a/pkg/file.go",
		"+++ b/pkg/file.go",
		"@@ -1,1 +1,2 @@",
		" context",
		"+added",
	}, "\n")
	finding := staticReviewFinding("CS-OUTSIDE", "pkg/file.go", 99, "outsideFunction", "warning", evidence.StateStaticallySupported)
	reg := NewRegistry(Params{
		Diff:                  diff,
		DeterministicFindings: []evidence.Finding{finding},
	})
	reg.ConsolidateFindings([]evidence.Finding{finding}, "")
	reg.ConsolidateFindings([]evidence.Finding{finding}, "")
	reg.State.StageSummary("Review summary.", "COMMENT")
	if err := reg.FlushReview(context.Background()); err != nil {
		t.Fatalf("flush review: %v", err)
	}
	if len(reg.State.OutOfDiffNotes) != 1 || strings.Count(reg.State.Summary, "### Additional Findings (Outside Diff Hunks)") != 1 {
		t.Fatalf("out-of-diff finding was duplicated: notes=%v summary=%s", reg.State.OutOfDiffNotes, reg.State.Summary)
	}
}
func TestModelOnlyFindingIsPublishedInSummaryWithZeroInlineComments(t *testing.T) {
	forge := &reviewBudgetForge{}
	reg := NewRegistry(Params{
		Forge:      forge,
		Trigger:    gitea.ReviewTrigger{Owner: "acme", Repo: "widget", PRNumber: 7, HeadSHA: "head"},
		AuthorName: "codespider",
	})
	stageModelComment(t, reg, "pkg/model-only.go", 30, "This finding has no independent evidence.")
	reg.State.StageSummary("Review summary.", "REQUEST_CHANGES")
	if err := reg.FlushReview(context.Background()); err != nil {
		t.Fatalf("flush review: %v", err)
	}
	if len(forge.submitted) != 1 || len(forge.submitted[0].Comments) != 0 {
		t.Fatalf("model-only finding was posted inline: %+v", forge.submitted)
	}
	_, verdict := reg.State.FinalSummaryAndVerdict()
	if got := forge.submitted[0].Event; got != "COMMENT" || verdict != got {
		t.Fatalf("unverified finding must not block merging: forge=%q state=%q", got, verdict)
	}
	if !strings.Contains(forge.submitted[0].Body, "MODEL INFERENCE — NOT INDEPENDENTLY VERIFIED") ||
		!strings.Contains(forge.submitted[0].Body, "This finding has no independent evidence.") {
		t.Fatalf("model finding was not retained in the review summary: %s", forge.submitted[0].Body)
	}
}
