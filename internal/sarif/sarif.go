// Package sarif exports CodeSpider evidence and secret-scan findings in SARIF 2.1.0 format.
package sarif

import (
	"encoding/json"
	"net/url"
	"sort"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/evidence"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/security"
)

type logDoc struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []run  `json:"runs"`
}

type run struct {
	Tool        tool         `json:"tool"`
	Results     []result     `json:"results"`
	Invocations []invocation `json:"invocations,omitempty"`
}

type invocation struct {
	ExecutionSuccessful bool           `json:"executionSuccessful"`
	Properties          map[string]any `json:"properties,omitempty"`
}

type ExportMetadata struct {
	Version string
	Repo    string
	PR      int64
	Offline bool
	DryRun  bool
}

type tool struct {
	Driver driver `json:"driver"`
}

type driver struct {
	Name           string                `json:"name"`
	InformationURI string                `json:"informationUri"`
	Version        string                `json:"version,omitempty"`
	Rules          []reportingDescriptor `json:"rules,omitempty"`
}

type reportingDescriptor struct {
	ID               string  `json:"id"`
	ShortDescription message `json:"shortDescription"`
}

type result struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             message           `json:"message"`
	Locations           []location        `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type message struct {
	Text string `json:"text"`
}

type location struct {
	PhysicalLocation physicalLocation `json:"physicalLocation"`
}

type physicalLocation struct {
	ArtifactLocation artifactLocation `json:"artifactLocation"`
	Region           *region          `json:"region,omitempty"`
}

type artifactLocation struct {
	URI string `json:"uri"`
}

type region struct {
	StartLine int64 `json:"startLine"`
	EndLine   int64 `json:"endLine,omitempty"`
}

// Marshal serializes findings and secret scan alerts as SARIF 2.1.0 JSON.
func Marshal(findings []evidence.Finding, secrets []security.Finding) ([]byte, error) {
	return MarshalWithMetadata(findings, secrets, ExportMetadata{})
}

// MarshalWithMetadata serializes findings and records the producing CLI context.
func MarshalWithMetadata(findings []evidence.Finding, secrets []security.Finding, metadata ExportMetadata) ([]byte, error) {
	results := make([]result, 0, len(findings)+len(secrets))
	ruleIndexes := make(map[string]int, len(findings)+len(secrets))
	ruleIDs := make([]string, 0, len(findings)+len(secrets))
	addRule := func(id string) int {
		if index, ok := ruleIndexes[id]; ok {
			return index
		}
		index := len(ruleIDs)
		ruleIndexes[id] = index
		ruleIDs = append(ruleIDs, id)
		return index
	}

	for _, f := range findings {
		ruleID := f.RuleID
		if ruleID == "" {
			ruleID = "CS-AGENT-001"
		}
		start := f.StartLine
		if start <= 0 {
			start = f.EndLine
		}
		res := result{
			RuleID:    ruleID,
			RuleIndex: addRule(ruleID),
			Level:     sarifLevel(f.Severity),
			Message:   message{Text: findingMessage(f.Title, f.Body, ruleID)},
			Properties: map[string]any{
				"evidenceState":   f.State,
				"evidence":        f.Evidence,
				"counterEvidence": f.CounterEvidence,
				"limitations":     f.Limitations,
			},
		}
		if f.Path != "" {
			physical := physicalLocation{ArtifactLocation: artifactLocation{URI: artifactURI(f.Path)}}
			if start > 0 {
				end := f.EndLine
				if end < start {
					end = 0
				}
				physical.Region = &region{StartLine: start, EndLine: end}
			}
			res.Locations = []location{{PhysicalLocation: physical}}
		}
		if f.Fingerprint != "" {
			res.PartialFingerprints = map[string]string{"codespider/v1": f.Fingerprint}
		}
		results = append(results, res)
	}

	for _, s := range secrets {
		line := int64(s.Line)
		res := result{
			RuleID:    "CS-SECRET-001",
			RuleIndex: addRule("CS-SECRET-001"),
			Level:     "error",
			Message:   message{Text: secretMessage(s)},
			Properties: map[string]any{
				"evidenceState": evidence.StateStaticallySupported,
				"inHistoryOnly": s.InHistoryOnly,
				"commitSHA":     s.CommitSHA,
			},
		}
		if s.File != "" {
			physical := physicalLocation{ArtifactLocation: artifactLocation{URI: artifactURI(s.File)}}
			if line > 0 {
				physical.Region = &region{StartLine: line}
			}
			res.Locations = []location{{PhysicalLocation: physical}}
		}
		results = append(results, res)
	}

	sort.Strings(ruleIDs)
	for index, id := range ruleIDs {
		ruleIndexes[id] = index
	}
	for index := range results {
		results[index].RuleIndex = ruleIndexes[results[index].RuleID]
	}

	doc := logDoc{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []run{{
			Tool: tool{
				Driver: driver{
					Name:           "CodeSpider",
					InformationURI: "https://github.com/Eresus-Security-OSS/CodeSpider",
					Version:        metadata.Version,
					Rules:          reportingDescriptors(ruleIDs),
				},
			},
			Results: results,
			Invocations: []invocation{{
				ExecutionSuccessful: true,
				Properties:          invocationProperties(metadata),
			}},
		}},
	}
	return json.MarshalIndent(doc, "", "  ")
}

func invocationProperties(metadata ExportMetadata) map[string]any {
	properties := make(map[string]any, 4)
	if metadata.Repo != "" {
		properties["repository"] = metadata.Repo
	}
	if metadata.PR > 0 {
		properties["pullRequest"] = metadata.PR
	}
	properties["offline"] = metadata.Offline
	properties["dryRun"] = metadata.DryRun
	return properties
}

func findingMessage(title, body, ruleID string) string {
	if body != "" {
		return body
	}
	if title != "" {
		return title
	}
	return "CodeSpider finding (" + ruleID + ")"
}

func secretMessage(f security.Finding) string {
	kind := f.Kind
	if kind == "" {
		kind = "Secret"
	}
	if f.MaskedPreview == "" {
		return kind + " detected in commit history"
	}
	return kind + " (" + f.MaskedPreview + ") detected in commit history"
}

func reportingDescriptors(ruleIDs []string) []reportingDescriptor {
	rules := make([]reportingDescriptor, 0, len(ruleIDs))
	for _, id := range ruleIDs {
		rules = append(rules, reportingDescriptor{
			ID:               id,
			ShortDescription: message{Text: id},
		})
	}
	return rules
}

func artifactURI(path string) string {
	return (&url.URL{Path: path}).String()
}

func sarifLevel(sev string) string {
	switch sev {
	case "critical":
		return "error"
	case "warning":
		return "warning"
	default:
		return "note"
	}
}
