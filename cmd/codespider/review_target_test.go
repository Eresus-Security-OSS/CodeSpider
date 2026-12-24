package main

import "testing"

func TestParseReviewTarget(t *testing.T) {
	tests := []struct {
		name        string
		repoFlag    string
		prFlag      int64
		positional  []string
		wantOwner   string
		wantRepo    string
		wantPR      int64
		wantSuccess bool
	}{
		{name: "positional syntax", positional: []string{"acme/api#42"}, wantOwner: "acme", wantRepo: "api", wantPR: 42, wantSuccess: true},
		{name: "flag syntax", repoFlag: "acme/api", prFlag: 42, wantOwner: "acme", wantRepo: "api", wantPR: 42, wantSuccess: true},
		{name: "extra repository segment", positional: []string{"acme/api/extra#42"}},
		{name: "extra repository flag segment", repoFlag: "acme/api/extra", prFlag: 42},
		{name: "leading slug whitespace", positional: []string{" acme/api#42"}},
		{name: "internal slug whitespace", positional: []string{"acme/my api#42"}},
		{name: "empty owner", positional: []string{"/api#42"}},
		{name: "empty repository", positional: []string{"acme/#42"}},
		{name: "dot owner", positional: []string{"./api#42"}},
		{name: "dot-dot repository", positional: []string{"acme/..#42"}},
		{name: "non-positive PR", positional: []string{"acme/api#0"}},
		{name: "negative PR flag", repoFlag: "acme/api", prFlag: -1},
		{name: "partial repository flags", repoFlag: "acme/api", positional: []string{"other/repo#42"}},
		{name: "partial PR flag", prFlag: 42, positional: []string{"acme/api#42"}},
		{name: "mixed flag and positional", repoFlag: "acme/api", prFlag: 42, positional: []string{"acme/api#42"}},
		{name: "multiple positional targets", positional: []string{"acme/api#42", "other/repo#7"}},
		{name: "extra target separator", positional: []string{"acme/api#42#7"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			owner, repo, pr, err := parseReviewTarget(tt.repoFlag, tt.prFlag, tt.positional)
			if gotSuccess := err == nil; gotSuccess != tt.wantSuccess {
				t.Fatalf("parseReviewTarget() error = %v, wantSuccess %v", err, tt.wantSuccess)
			}
			if tt.wantSuccess && (owner != tt.wantOwner || repo != tt.wantRepo || pr != tt.wantPR) {
				t.Fatalf("parseReviewTarget() = %s/%s#%d, want %s/%s#%d", owner, repo, pr, tt.wantOwner, tt.wantRepo, tt.wantPR)
			}
		})
	}
}

func TestRunReviewCLIRejectsAmbiguousTargetFlags(t *testing.T) {
	for _, args := range [][]string{
		{"--repo=", "--pr=42", "acme/api#42"},
		{"--repo=acme/api", "acme/api#42"},
		{"--pr=42", "acme/api#42"},
		{"--repo=acme/api"},
		{"--pr=42"},
	} {
		t.Run(args[0], func(t *testing.T) {
			if code := runReviewCLI(args); code != 2 {
				t.Fatalf("runReviewCLI(%q) returned %d, want usage error 2", args, code)
			}
		})
	}
}
