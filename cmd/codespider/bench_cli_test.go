package main

import "testing"

func TestBenchCLIUsage(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want int
	}{
		{"help", []string{"-h"}, 0},
		{"positional dataset", []string{"-dataset", "missing.jsonl", "holdout.jsonl"}, 2},
		{"unsupported live mode", []string{"-offline=false"}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := runBenchCLI(tc.args); got != tc.want {
				t.Fatalf("bench %v: exit=%d, want %d", tc.args, got, tc.want)
			}
		})
	}
}
