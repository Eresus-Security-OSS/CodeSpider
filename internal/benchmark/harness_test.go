package benchmark

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/evidence"
)

func TestLoadJSONLDecodeErrorHasPhysicalLineContext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cases.jsonl")
	const fixtureBody = `{"id":"fixture-body-must-not-leak",}`

	if err := os.WriteFile(path, []byte("\n# ignored\n"+fixtureBody+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := LoadJSONL(path)
	if err == nil {
		t.Fatal("expected LoadJSONL to reject invalid JSON")
	}
	if !strings.Contains(err.Error(), path+":3:") {
		t.Fatalf("expected physical line context %q:3, got %v", path, err)
	}
	if strings.Contains(err.Error(), fixtureBody) {
		t.Fatalf("error includes fixture contents: %v", err)
	}
}

func TestLoadJSONLScannerErrorHasPhysicalLineContext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cases.jsonl")
	fixtureBody := strings.Repeat("x", 4*1024*1024+1)

	if err := os.WriteFile(path, []byte("\n# ignored\n"+fixtureBody), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := LoadJSONL(path)
	if err == nil {
		t.Fatal("expected scanner to reject overlong line")
	}
	if !strings.Contains(err.Error(), path+":3:") {
		t.Fatalf("expected physical line context %q:3, got %v", path, err)
	}
	if strings.Contains(err.Error(), fixtureBody) {
		t.Fatalf("error includes fixture contents: %v", err)
	}
}

func TestRunWithModeUsesCaseSplitMetadata(t *testing.T) {
	predictor := func(Case) []evidence.Finding { return nil }
	sum, err := RunWithMode("renamed.jsonl", "llm-only", []Case{{ID: "explicit", Split: "holdout"}}, predictor)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Split != "holdout" {
		t.Fatalf("summary split = %q, want case metadata holdout", sum.Split)
	}

	_, err = RunWithMode("renamed.jsonl", "llm-only", []Case{
		{ID: "one", Split: "dev"},
		{ID: "two", Split: "validation"},
	}, predictor)
	if err == nil || !strings.Contains(err.Error(), "conflicting split metadata") {
		t.Fatalf("conflicting case split metadata error = %v", err)
	}
}

func TestRunWithModeReportsAllocatedBytes(t *testing.T) {
	predictor := func(Case) []evidence.Finding {
		return []evidence.Finding{{Path: "main.go", Body: strings.Repeat("finding", 100)}}
	}
	sum, err := RunWithMode("empty.jsonl", "llm-only", []Case{{ID: "allocation"}}, predictor)
	if err != nil {
		t.Fatal(err)
	}
	if sum.AllocatedBytes == 0 {
		t.Fatal("allocated_bytes should report the measured TotalAlloc delta")
	}
	if sum.PeakAllocBytes != sum.AllocatedBytes {
		t.Fatalf("legacy peak_alloc_bytes value = %d, want compatibility value %d", sum.PeakAllocBytes, sum.AllocatedBytes)
	}
	payload, err := json.Marshal(sum)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(payload), `"allocated_bytes":`) || !strings.Contains(string(payload), `"peak_alloc_bytes":`) {
		t.Fatalf("allocation fields missing from JSON summary: %s", payload)
	}
}

func TestRunWithModeMaximizesInToleranceMatches(t *testing.T) {
	exp := Case{
		ID: "adversarial-line-order",
		Expected: []ExpectedIssue{
			{File: "main.go", Line: 10, Category: "api", Severity: "high"},
			{File: "main.go", Line: 14, Category: "api", Severity: "low"},
		},
	}
	predictor := func(Case) []evidence.Finding {
		return []evidence.Finding{
			{Path: "main.go", EndLine: 7, Category: "api", Severity: "high"},
			{Path: "main.go", EndLine: 11, Category: "api", Severity: "low"},
		}
	}

	sum, err := RunWithMode("adversarial.jsonl", "llm-only", []Case{exp}, predictor)
	if err != nil {
		t.Fatal(err)
	}
	if sum.TruePositives != 2 || sum.FalsePositives != 0 || sum.FalseNegatives != 0 {
		t.Fatalf("unexpected finding counts: %+v", sum)
	}
	if sum.LineAccuracy != 1 || sum.SeverityAccuracy != 1 {
		t.Fatalf("expected both predictions to be assigned within tolerance with matching severity: %+v", sum)
	}
}

func TestRunWithModeKeepsExactCategoryMatchesAheadOfFuzzyAliases(t *testing.T) {
	exp := Case{
		ID: "mixed-category-matching",
		Expected: []ExpectedIssue{
			{File: "main.go", Line: 10, Category: "api"},
			{File: "main.go", Line: 14, Category: "contract"},
		},
	}
	predictor := func(Case) []evidence.Finding {
		return []evidence.Finding{
			{Path: "main.go", EndLine: 11, Category: "contract"},
			{Path: "main.go", EndLine: 7, Category: "api"},
		}
	}
	sum, err := RunWithMode("mixed-category.jsonl", "llm-only", []Case{exp}, predictor)
	if err != nil {
		t.Fatal(err)
	}
	if sum.TruePositives != 2 || sum.FalsePositives != 0 || sum.FalseNegatives != 0 || sum.LineAccuracy != 1 {
		t.Fatalf("exact-category predictions were not preserved: %+v", sum)
	}
}

func TestRunWithModeMatchesNearestFinding(t *testing.T) {
	exp := Case{
		ID:       "nearest",
		Expected: []ExpectedIssue{{File: "main.go", Line: 40, Category: "api", Severity: "high"}},
	}
	predictor := func(Case) []evidence.Finding {
		return []evidence.Finding{
			{Path: "main.go", EndLine: 4, Category: "api", Severity: "low"},
			{Path: "main.go", EndLine: 40, Category: "api", Severity: "high"},
		}
	}

	sum, err := RunWithMode("nearest.jsonl", "llm-only", []Case{exp}, predictor)
	if err != nil {
		t.Fatal(err)
	}
	if sum.TruePositives != 1 || sum.FalsePositives != 1 || sum.FalseNegatives != 0 {
		t.Fatalf("unexpected finding counts: %+v", sum)
	}
	if sum.LineAccuracy != 1 || sum.SeverityAccuracy != 1 {
		t.Fatalf("nearest finding was not used for accuracy: %+v", sum)
	}
}

func TestMaterializeFilesRejectsUnsafeAndAliasedPaths(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{name: "parent traversal", files: map[string]string{"../outside.go": "package outside"}, want: `benchmark file path "../outside.go" is not local`},
		{name: "directory root", files: map[string]string{".": "not a file"}, want: `benchmark file path "." is not local`},
		{name: "absolute", files: map[string]string{filepath.Join(string(filepath.Separator), "outside.go"): "package outside"}, want: "is not local"},
		{name: "normalized alias", files: map[string]string{"pkg/../main.go": "package main", "main.go": "package main"}, want: `resolve to the same location`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := materializeFiles(tc.files)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("materializeFiles error = %v, want substring %q", err, tc.want)
			}
			if dir != "" {
				t.Fatalf("materializeFiles returned directory %q on error", dir)
			}
		})
	}
}

func TestMaterializeFilesAllowsDistinctCaseSensitivePaths(t *testing.T) {
	probe := t.TempDir()
	first, err := os.OpenFile(filepath.Join(probe, "Case.go"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second, err := os.OpenFile(filepath.Join(probe, "case.go"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	caseSensitive := err == nil
	if second != nil {
		if err := second.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err != nil && !os.IsExist(err) {
		t.Fatalf("probe case-sensitive filename behavior: %v", err)
	}

	files := map[string]string{"Case.go": "package first", "case.go": "package second"}
	dir, err := materializeFiles(files)
	if caseSensitive {
		if err != nil {
			t.Fatalf("case-sensitive filesystem rejected distinct paths: %v", err)
		}
		defer os.RemoveAll(dir)
		for path, want := range files {
			got, err := os.ReadFile(filepath.Join(dir, path))
			if err != nil || string(got) != want {
				t.Fatalf("materialized %q = %q, %v; want %q", path, got, err, want)
			}
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), "create benchmark file") {
		t.Fatalf("case-insensitive filesystem error = %v, want exclusive-create collision", err)
	}
	if dir != "" {
		t.Fatalf("materializeFiles returned directory %q on collision", dir)
	}
}

func TestRunWithModeRejectsUnsupportedAndMissingPredictor(t *testing.T) {
	cases := []struct {
		name      string
		mode      string
		predictor PredictorFunc
		want      string
	}{
		{name: "unknown mode", mode: "mystery", want: `unsupported benchmark mode "mystery"`},
		{name: "llm-only without predictor", mode: "llm-only", want: `benchmark mode "llm-only" requires a predictor`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := RunWithMode("fixture.jsonl", tc.mode, nil, tc.predictor)
			if err == nil || err.Error() != tc.want {
				t.Fatalf("RunWithMode error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestRunOfflineBenchmarkSuite(t *testing.T) {
	path := filepath.Join("..", "..", "testdata", "benchmarks", "local_suite.jsonl")
	cases, err := LoadJSONL(path)
	if err != nil {
		t.Fatalf("LoadJSONL failed: %v", err)
	}
	if len(cases) != 8 {
		t.Fatalf("expected 8 cases, got %d", len(cases))
	}

	sum, err := RunOffline("local_suite", cases)
	if err != nil {
		t.Fatalf("RunOffline failed: %v", err)
	}
	if sum.Recall < 0.9 || sum.Precision < 0.9 || sum.FalsePositiveRate != 0 {
		t.Fatalf("unexpected offline benchmark metrics: %+v", sum)
	}
}

func TestSplitBenchmarksNoLeakageAndWilsonCIs(t *testing.T) {
	splits := map[string][]Case{}
	for _, name := range []string{"dev", "validation", "holdout"} {
		p := filepath.Join("..", "..", "testdata", "benchmarks", name+".jsonl")
		cases, err := LoadJSONL(p)
		if err != nil {
			t.Fatalf("LoadJSONL(%s): %v", name, err)
		}
		if len(cases) < 20 {
			t.Fatalf("expected >= 20 cases in %s, got %d", name, len(cases))
		}
		if err := ValidateDataset(cases); err != nil {
			t.Fatalf("ValidateDataset(%s): %v", name, err)
		}
		splits[name] = cases

		sum, err := RunOffline(p, cases)
		if err != nil {
			t.Fatalf("RunOffline(%s): %v", name, err)
		}
		if sum.Precision < 0.9 || sum.Recall < 0.9 || sum.FalsePositiveRate > 0.05 {
			t.Fatalf("unexpected %s split metrics: %+v", name, sum)
		}
		if sum.PrecisionCI.Upper <= sum.PrecisionCI.Lower || sum.RecallCI.Upper <= sum.RecallCI.Lower {
			t.Fatalf("expected non-degenerate 95%% Wilson CIs for %s, got P=%+v R=%+v", name, sum.PrecisionCI, sum.RecallCI)
		}
	}
	if err := CheckNoSplitLeakage(splits); err != nil {
		t.Fatalf("split leakage detected: %v", err)
	}

	modes, err := CompareModes("dev", splits["dev"][:3], func(c Case) []evidence.Finding { return nil })
	if err != nil || len(modes) != 3 {
		t.Fatalf("CompareModes failed: len=%d err=%v", len(modes), err)
	}
}
