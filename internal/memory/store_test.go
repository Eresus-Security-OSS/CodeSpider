package memory

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/evidence"
)

func TestRecordFeedbackSaveFailureLeavesStateUnchanged(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st.path = t.TempDir() + "/missing/memory.json"

	if err := st.RecordFeedback(false, FeedbackRecord{Fingerprint: "denied", Status: "accepted"}); !errors.Is(err, ErrUnauthorizedMemoryMutation) {
		t.Fatalf("unauthorized feedback error = %v", err)
	}
	err = st.RecordFeedback(true, FeedbackRecord{Fingerprint: "new-finding", Status: "accepted"})
	if err == nil {
		t.Fatal("RecordFeedback succeeded with an unavailable parent directory")
	}
	if got := st.Export().Feedback; len(got) != 0 {
		t.Fatalf("feedback changed after failed save: %#v", got)
	}
}

func TestDeleteSaveFailureLeavesAllMatchingKindsUnchanged(t *testing.T) {
	st, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	for _, feedback := range []FeedbackRecord{
		{Fingerprint: "shared", Repo: "acme/api", Status: "accepted"},
		{Fingerprint: "other", Repo: "acme/api", Status: "accepted"},
	} {
		if err := st.RecordFeedback(true, feedback); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.UpsertRule(true, PolicyRule{ID: "shared", Instruction: "keep auth"}); err != nil {
		t.Fatal(err)
	}
	for _, incident := range []IncidentRecord{
		{ID: "shared", Summary: "matching"},
		{ID: "other", Summary: "preserve"},
	} {
		if err := st.RecordIncident(true, incident); err != nil {
			t.Fatal(err)
		}
	}
	st.path = t.TempDir() + "/missing/memory.json"

	removed, err := st.Delete(true, "shared")
	if err == nil || removed {
		t.Fatalf("Delete result = (%v, %v), want (false, error)", removed, err)
	}
	snapshot := st.Export()
	if len(snapshot.Feedback) != 2 || len(snapshot.Rules) != 1 || len(snapshot.Incidents) != 2 {
		t.Fatalf("state changed after failed delete: %#v", snapshot)
	}
	if _, ok := snapshot.Rules["shared"]; !ok {
		t.Fatal("matching rule disappeared after failed delete")
	}
	if _, ok := snapshot.Feedback[feedbackKey("acme/api", "shared")]; !ok {
		t.Fatal("matching feedback disappeared after failed delete")
	}
}
func TestRecordIncidentSaveFailureLeavesStateUnchanged(t *testing.T) {
	st, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RecordIncident(true, IncidentRecord{ID: "prior", Summary: "prior incident"}); err != nil {
		t.Fatal(err)
	}
	st.path = t.TempDir() + "/missing/memory.json"

	if err := st.RecordIncident(true, IncidentRecord{ID: "new", Summary: "new incident"}); err == nil {
		t.Fatal("RecordIncident succeeded with an unavailable parent directory")
	}
	incidents := st.Export().Incidents
	if len(incidents) != 1 || incidents[0].ID != "prior" {
		t.Fatalf("incidents changed after failed save: %#v", incidents)
	}
}
func TestUpsertRuleSaveFailureLeavesVersionUnchanged(t *testing.T) {
	st, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertRule(true, PolicyRule{ID: "review", Instruction: "check auth"}); err != nil {
		t.Fatal(err)
	}
	st.path = t.TempDir() + "/missing/memory.json"

	if err := st.UpsertRule(true, PolicyRule{ID: "review", Version: 1, Instruction: "check auth changes"}); err == nil {
		t.Fatal("UpsertRule succeeded with an unavailable parent directory")
	}
	rules := st.Export().Rules
	if len(rules) != 1 || rules["review"].Version != 1 || rules["review"].Instruction != "check auth" {
		t.Fatalf("rule changed after failed save: %#v", rules)
	}
}
func TestWriteSnapshotFailurePreservesExistingTarget(t *testing.T) {
	dir := t.TempDir()
	target := dir + "/memory.json"
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := target + "/sentinel"
	if err := os.WriteFile(sentinel, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := writeSnapshot(target, []byte("new")); err == nil {
		t.Fatal("writeSnapshot succeeded when rename target was a directory")
	}
	got, err := os.ReadFile(sentinel)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "old" {
		t.Fatalf("existing target data = %q, want old", got)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "memory.json" {
		t.Fatalf("temporary file was not removed after failure: %v", entries)
	}

	privateTarget := dir + "/private.json"
	if err := writeSnapshot(privateTarget, []byte("snapshot")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(privateTarget)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("snapshot permissions = %04o, want 0600", got)
	}
}
func TestRelevantContextIncidentPathPrefixBoundaries(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	for _, incident := range []IncidentRecord{
		{ID: "db", Repo: "acme/api", PathPrefix: "pkg/db", Summary: "database incident"},
		{ID: "empty", Repo: "acme/api", PathPrefix: "", Summary: "empty prefix incident"},
	} {
		if err := st.RecordIncident(true, incident); err != nil {
			t.Fatal(err)
		}
	}

	tests := []struct {
		name      string
		changed   string
		wantDB    bool
		wantEmpty bool
	}{
		{name: "sibling prefix is unrelated", changed: "pkg/dbbackup/file.go", wantEmpty: true},
		{name: "descendant matches", changed: "pkg/db/query.go", wantDB: true, wantEmpty: true},
		{name: "exact path matches", changed: "pkg/db", wantDB: true, wantEmpty: true},
		{name: "empty changed paths do not match empty prefix", wantDB: false, wantEmpty: false},
		{name: "empty prefix matches non-empty changed paths", changed: "pkg/other.go", wantEmpty: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var paths []string
			if tt.changed != "" {
				paths = []string{tt.changed}
			}
			ctx := st.RelevantContext("acme/api", paths)
			if got := strings.Contains(ctx, "[db @"); got != tt.wantDB {
				t.Errorf("db incident included = %v, want %v; context:\n%s", got, tt.wantDB, ctx)
			}
			if got := strings.Contains(ctx, "[empty @"); got != tt.wantEmpty {
				t.Errorf("empty-prefix incident included = %v, want %v; context:\n%s", got, tt.wantEmpty, ctx)
			}
		})
	}
}

func TestMemoryAuthorizationFilteringIncidentsAndSimulation(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// Untrusted caller cannot mutate memory
	err = st.RecordFeedback(false, FeedbackRecord{Fingerprint: "fp1", Status: "false_positive", RecordedBy: "forker"})
	if !errors.Is(err, ErrUnauthorizedMemoryMutation) {
		t.Fatalf("expected ErrUnauthorizedMemoryMutation, got %v", err)
	}

	// Authorized collaborator suppresses fp1 and records an incident
	if err := st.RecordFeedback(true, FeedbackRecord{
		Fingerprint: "fp1",
		Repo:        "acme/api",
		Status:      "false_positive",
		RecordedBy:  "alice",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertRule(true, PolicyRule{
		ID:          "R-1",
		Scope:       "repo",
		Repo:        "acme/api",
		Instruction: "Always validate tenant ID",
		ApprovedBy:  "alice",
	}); err != nil {
		t.Fatal(err)
	}
	expired := time.Now().UTC().Add(-time.Hour)
	if err := st.UpsertRule(true, PolicyRule{
		ID:          "R-EXP",
		Scope:       "repo",
		Repo:        "acme/api",
		Instruction: "Old expired rule",
		ApprovedBy:  "alice",
		ExpiresAt:   &expired,
	}); err != nil {
		t.Fatal(err)
	}
	for _, rule := range []PolicyRule{
		{ID: "R-3", Repo: "acme/api", Instruction: "Third rule"},
		{ID: "R-2", Repo: "acme/api", Instruction: "Second rule"},
		{ID: "R-OTHER", Repo: "other/repo", Instruction: "Other repository rule"},
	} {
		if err := st.UpsertRule(true, rule); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.RecordIncident(true, IncidentRecord{
		ID:         "INC-42",
		Repo:       "acme/api",
		PathPrefix: "internal/billing/",
		Summary:    "Deadlock during retry storm in 2026-09",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordIncident(true, IncidentRecord{
		ID:         "INC-43",
		Repo:       "acme/api",
		PathPrefix: "internal/billing/",
		Summary:    "Follow-up incident",
	}); err != nil {
		t.Fatal(err)
	}

	findings := []evidence.Finding{
		{Fingerprint: "fp1", Path: "a.go", Body: "noise"},
		{Fingerprint: "fp2", Path: "internal/billing/pay.go", Severity: "critical", State: evidence.StateStaticallySupported, Body: "real"},
	}
	kept, suppressed := st.FilterFindings("acme/api", findings)
	if suppressed != 1 || len(kept) != 1 || kept[0].Fingerprint != "fp2" {
		t.Fatalf("unexpected filter result: suppressed=%d kept=%+v", suppressed, kept)
	}

	ctxText := st.RelevantContext("acme/api", []string{"internal/billing/pay.go"})
	if !strings.Contains(ctxText, "INC-42") || !strings.Contains(ctxText, "R-1") || strings.Contains(ctxText, "R-EXP") || strings.Contains(ctxText, "R-OTHER") {
		t.Fatalf("unexpected memory context:\n%s", ctxText)
	}
	ruleOrder := []string{"R-1", "R-2", "R-3"}
	lastRuleIndex := -1
	for _, id := range ruleOrder {
		ruleIndex := strings.Index(ctxText, "["+id+" v")
		if ruleIndex <= lastRuleIndex {
			t.Fatalf("rules not rendered in ID order: %s\n%s", ruleOrder, ctxText)
		}
		lastRuleIndex = ruleIndex
	}
	firstIncidentIndex := strings.Index(ctxText, "[INC-42 @")
	secondIncidentIndex := strings.Index(ctxText, "[INC-43 @")
	if firstIncidentIndex < 0 || secondIncidentIndex <= firstIncidentIndex {
		t.Fatalf("incidents not rendered in insertion order:\n%s", ctxText)
	}

	sim := SimulatePolicy(PolicyRule{Pattern: "billing", Severity: "suppress"}, findings)
	if sim.MatchedCount != 1 || len(sim.SuppressedIDs) != 1 {
		t.Fatalf("unexpected simulation result: %+v", sim)
	}

	// Delete works for authorized caller
	removed, err := st.Delete(true, "R-1")
	if err != nil || !removed {
		t.Fatalf("expected Delete(R-1) to succeed, removed=%v err=%v", removed, err)
	}
	removed, err = st.Delete(true, "INC-42")
	if err != nil || !removed {
		t.Fatalf("expected Delete(INC-42) to succeed, removed=%v err=%v", removed, err)
	}
	if got := st.Export().Incidents; len(got) != 1 || got[0].ID != "INC-43" {
		t.Fatalf("delete did not preserve the other incident: %+v", got)
	}
}
