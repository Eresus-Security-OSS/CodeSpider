package sarif

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/evidence"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/security"
)

func TestMarshalSARIFLocationURIsAndRanges(t *testing.T) {
	findings := []evidence.Finding{
		{RuleID: "space", Path: "src/a file.go", StartLine: 3, EndLine: 5},
		{RuleID: "hash", Path: "src/a#b.go", StartLine: 4, EndLine: 4},
		{RuleID: "percent", Path: "src/100%.go", StartLine: 5, EndLine: 6},
		{RuleID: "unicode", Path: "src/café.go", StartLine: 6, EndLine: 8},
		{RuleID: "colon", Path: "C:repo/file.go", StartLine: 7, EndLine: 7},
		{RuleID: "bad-range", Path: "src/range.go", StartLine: 9, EndLine: 7},
		{RuleID: "valid-range", Path: "src/valid.go", StartLine: 10, EndLine: 12},
		{RuleID: "pathless", StartLine: 2, EndLine: 3},
	}
	secrets := []security.Finding{{Kind: "key"}, {File: "src/secret key", Kind: "key", Line: 2}}

	raw, err := Marshal(findings, secrets)
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}

	var doc struct {
		Runs []struct {
			Results []struct {
				RuleID    string `json:"ruleId"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region *struct {
							StartLine int64  `json:"startLine"`
							EndLine   *int64 `json:"endLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	results := doc.Runs[0].Results
	wantURIs := map[int]string{
		0: "src/a%20file.go",
		1: "src/a%23b.go",
		2: "src/100%25.go",
		3: "src/caf%C3%A9.go",
		4: "./C:repo/file.go",
		5: "src/range.go",
		6: "src/valid.go",
		9: "src/secret%20key",
	}
	for i, got := range results {
		wantURI, hasLocation := wantURIs[i]
		if !hasLocation {
			if len(got.Locations) != 0 {
				t.Errorf("%s unexpectedly has a location: %+v", got.RuleID, got.Locations)
			}
			continue
		}
		if len(got.Locations) != 1 {
			t.Errorf("%s has %d locations, want 1", got.RuleID, len(got.Locations))
			continue
		}
		physical := got.Locations[0].PhysicalLocation
		if physical.ArtifactLocation.URI != wantURI {
			t.Errorf("%s URI = %q, want %q", got.RuleID, physical.ArtifactLocation.URI, wantURI)
		}
	}
	for _, got := range results {
		if got.RuleID == "bad-range" && len(got.Locations) == 1 {
			region := got.Locations[0].PhysicalLocation.Region
			if region == nil || region.StartLine != 9 || region.EndLine != nil {
				t.Errorf("bad range = %+v, want start 9 with omitted end", region)
			}
		}
		if got.RuleID == "valid-range" && len(got.Locations) == 1 {
			region := got.Locations[0].PhysicalLocation.Region
			if region == nil || region.StartLine != 10 || region.EndLine == nil || *region.EndLine != 12 {
				t.Errorf("valid range = %+v, want 10-12", region)
			}
		}
	}
}

func TestMarshalSARIFInvocationMetadata(t *testing.T) {
	raw, err := MarshalWithMetadata(nil, nil, ExportMetadata{
		Version: "v1.2.3",
		Repo:    "owner/repo",
		PR:      42,
		Offline: true,
		DryRun:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Version string `json:"version"`
				} `json:"driver"`
			} `json:"tool"`
			Invocations []struct {
				ExecutionSuccessful bool           `json:"executionSuccessful"`
				Properties          map[string]any `json:"properties"`
			} `json:"invocations"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	run := doc.Runs[0]
	if run.Tool.Driver.Version != "v1.2.3" || len(run.Invocations) != 1 || !run.Invocations[0].ExecutionSuccessful {
		t.Fatalf("unexpected metadata: %+v", run)
	}
	properties := run.Invocations[0].Properties
	if properties["repository"] != "owner/repo" || properties["pullRequest"] != float64(42) || properties["offline"] != true || properties["dryRun"] != true {
		t.Fatalf("invocation properties = %#v", properties)
	}
}
func TestMarshalSARIFMessagesNeverEmpty(t *testing.T) {
	raw, err := Marshal([]evidence.Finding{
		{RuleID: "CS-EMPTY"},
		{RuleID: "CS-TITLE", Title: "Title is fallback"},
	}, []security.Finding{{}})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				RuleID  string `json:"ruleId"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"CS-EMPTY":      "CodeSpider finding (CS-EMPTY)",
		"CS-TITLE":      "Title is fallback",
		"CS-SECRET-001": "Secret detected in commit history",
	}
	for _, result := range doc.Runs[0].Results {
		if result.Message.Text != want[result.RuleID] {
			t.Errorf("%s message = %q, want %q", result.RuleID, result.Message.Text, want[result.RuleID])
		}
	}
}

func TestMarshalSARIFKnownPathWithoutLineOmitsRegion(t *testing.T) {
	raw, err := Marshal([]evidence.Finding{{RuleID: "CS-NOLINE", Path: "src/unknown.go"}}, []security.Finding{{File: "src/secret.go", Kind: "key"}})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				RuleID    string `json:"ruleId"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region *struct {
							StartLine int64 `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, result := range doc.Runs[0].Results {
		if len(result.Locations) != 1 || result.Locations[0].PhysicalLocation.Region != nil {
			t.Errorf("%s should have a URI without an invented region: %+v", result.RuleID, result.Locations)
		}
	}
}

func TestMarshalSARIFReportingDescriptors(t *testing.T) {
	raw, err := Marshal([]evidence.Finding{
		{RuleID: "CS-B", Body: "first"},
		{RuleID: "CS-A", Body: "second"},
		{RuleID: "CS-B", Body: "third"},
	}, []security.Finding{{Kind: "key"}})
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}
	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID               string `json:"id"`
						ShortDescription struct {
							Text string `json:"text"`
						} `json:"shortDescription"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				RuleIndex int    `json:"ruleIndex"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	rules := doc.Runs[0].Tool.Driver.Rules
	if len(rules) != 3 || rules[0].ID != "CS-A" || rules[1].ID != "CS-B" || rules[2].ID != "CS-SECRET-001" {
		t.Fatalf("rules = %+v", rules)
	}
	for i, result := range doc.Runs[0].Results {
		if result.RuleIndex < 0 || result.RuleIndex >= len(rules) || rules[result.RuleIndex].ID != result.RuleID {
			t.Errorf("result %d has invalid rule reference: %+v", i, result)
		}
	}
	for _, rule := range rules {
		if rule.ShortDescription.Text == "" {
			t.Errorf("rule %q has empty description", rule.ID)
		}
	}
}

func TestMarshalSARIF(t *testing.T) {
	raw, err := Marshal([]evidence.Finding{{
		RuleID:      "CS-SEC-001",
		Fingerprint: "abcd1234",
		Severity:    "critical",
		State:       evidence.StateStaticallySupported,
		Path:        "api/handler.go",
		StartLine:   12,
		EndLine:     12,
		Body:        "Command injection",
		Evidence:    []string{"exec.Command(sh, -c)"},
	}}, []security.Finding{{
		File:          "cfg.go",
		Line:          3,
		Kind:          "AWS Access Key",
		MaskedPreview: "AKIA...MP",
		InHistoryOnly: true,
	}})
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if doc["version"] != "2.1.0" || !strings.Contains(string(raw), "statically_supported") || !strings.Contains(string(raw), "CS-SECRET-001") {
		t.Fatalf("unexpected SARIF output:\n%s", string(raw))
	}
}
