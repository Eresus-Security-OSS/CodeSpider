package repoconfig

import (
	"reflect"
	"testing"
)

func TestMatchCodeOwnersDeduplicatesCaseInsensitively(t *testing.T) {
	rules := []OwnerRule{
		{Pattern: "src/*", Owners: []string{"@Alice", "@zoe"}},
		{Pattern: "docs/*", Owners: []string{"@alice", "@Bob"}},
		{Pattern: "tests/*", Owners: []string{"@ALICE"}},
	}

	got := MatchCodeOwners(rules, []string{"src/main.go", "docs/readme.md", "tests/unit.go"})
	want := []string{"@Alice", "@Bob", "@zoe"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("MatchCodeOwners() = %#v, want %#v", got, want)
	}
}

func TestMatchCodeOwnersExcludesCaseVariants(t *testing.T) {
	rules := []OwnerRule{
		{Pattern: "src/*", Owners: []string{"@Alice", "@zoe"}},
		{Pattern: "docs/*", Owners: []string{"@alice", "@Bob"}},
	}

	got := MatchCodeOwners(rules, []string{"src/main.go", "docs/readme.md"}, "@ALICE")
	want := []string{"@Bob", "@zoe"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("MatchCodeOwners() = %#v, want %#v", got, want)
	}
}
