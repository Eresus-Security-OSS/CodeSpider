package repoconfig

import (
	"strings"
	"testing"
)

func TestPathInstructionsParseAndMatch(t *testing.T) {
	var cfg Config
	parseYAMLSubset(`review:
  path_instructions:
    - "internal/db/**: Check every tx has a deferred Rollback."
    - "*.sql: Flag destructive DDL without a rollback script."
    - "no-colon-item"
    - "empty/**: "
  instructions: general note
`, &cfg)

	if len(cfg.PathInstructions) != 2 {
		t.Fatalf("expected 2 valid path instructions, got %+v", cfg.PathInstructions)
	}
	if cfg.Instructions != "general note" {
		t.Fatalf("list parsing must not leak into later keys, got %q", cfg.Instructions)
	}

	got := cfg.InstructionsForPaths([]string{"internal/db/store.go", "internal/db/tx.go", "README.md"})
	if !strings.Contains(got, "deferred Rollback") || strings.Contains(got, "destructive DDL") {
		t.Fatalf("expected only the db instruction, got %q", got)
	}
	if !strings.Contains(got, "internal/db/store.go, internal/db/tx.go") {
		t.Fatalf("expected matched paths to be listed, got %q", got)
	}

	if cfg.InstructionsForPaths([]string{"main.go"}) != "" {
		t.Fatal("expected no instructions when nothing matches")
	}
	if got := cfg.InstructionsForPaths([]string{"migrations/001.sql"}); !strings.Contains(got, "destructive DDL") {
		t.Fatalf("expected basename glob to match nested .sql, got %q", got)
	}
}

func TestParsePathInstructionTruncatesAtRuneBoundary(t *testing.T) {
	text := strings.Repeat("a", maxPathInstructionBytes-1) + "ğ" + "ignored"
	instruction, ok := parsePathInstruction("**: " + text)
	if !ok {
		t.Fatal("expected valid path instruction")
	}
	if len(instruction.Text) != maxPathInstructionBytes-1 {
		t.Fatalf("expected a rune-safe %d-byte prefix, got %d bytes", maxPathInstructionBytes-1, len(instruction.Text))
	}
	if strings.Contains(instruction.Text, "ğ") {
		t.Fatalf("expected incomplete trailing rune to be omitted, got %q", instruction.Text[len(instruction.Text)-4:])
	}
}

func TestInstructionsForPathsShowsThreeAndCountsRemaining(t *testing.T) {
	cfg := Config{
		PathInstructions: []PathInstruction{{Pattern: "**", Text: "Check the files."}},
	}
	paths := []string{"one.go", "two.go", "three.go", "four.go", "five.go"}

	got := cfg.InstructionsForPaths(paths)
	want := "- For files matching `**` (one.go, two.go, three.go and 2 more): Check the files."
	if !strings.Contains(got, want) {
		t.Fatalf("expected %q in output, got %q", want, got)
	}
}
