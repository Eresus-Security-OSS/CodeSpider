package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadRecentReturnsNewestValidEventsFirst(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	raw := `{"action":"first","decision":"info"}` + "\n" +
		"not json\n" +
		`{"action":"second","decision":"deny"}` + "\n" +
		"\n" +
		`{"action":"third","decision":"allow"}` + "\n"
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("write audit log: %v", err)
	}

	events, err := NewLogger(filepath.Dir(path)).ReadRecent(2)
	if err != nil {
		t.Fatalf("ReadRecent: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("ReadRecent returned %d events, want 2", len(events))
	}
	if events[0].Action != "third" || events[1].Action != "second" {
		t.Fatalf("ReadRecent actions = %q, %q; want newest-first third, second", events[0].Action, events[1].Action)
	}
}

func TestAuditLoggerWritesJSONL(t *testing.T) {
	dir := t.TempDir()
	l := NewLogger(dir)
	l.Log(Event{
		Actor:    "alice",
		PRKey:    "acme/api#1",
		Action:   "tool:search_org_repos",
		Decision: "deny",
		Reason:   "fork PR",
	})

	raw, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatalf("read audit.jsonl failed: %v", err)
	}
	if !strings.Contains(string(raw), `"decision":"deny"`) {
		t.Fatalf("unexpected audit log contents: %s", string(raw))
	}
}
