package opsintel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCorrelatorMatchesPathBoundariesWithLLMSharing(t *testing.T) {
	tests := []struct {
		name       string
		prefix     string
		changed    string
		wantMatch  bool
	}{
		{name: "sibling prefix is not a match", prefix: "pkg/db", changed: "pkg/dbbackup/store.go"},
		{name: "exact file", prefix: "pkg/db", changed: "pkg/db", wantMatch: true},
		{name: "rooted path", prefix: "pkg/db", changed: "pkg/db/file.go", wantMatch: true},
		{name: "nested descendant", prefix: "pkg/db", changed: "pkg/db/migrations/001.sql", wantMatch: true},
		{name: "trailing slash prefix", prefix: "pkg/db/", changed: "pkg/db/store.go", wantMatch: true},
		{name: "empty prefix matches globally", prefix: "", changed: "pkg/other/file.go", wantMatch: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Correlator{
				signals:         []Signal{{Source: "sentry", PathPrefix: tt.prefix, Summary: "failure"}},
				allowLLMSharing: true,
			}
			changedPaths := []string{tt.changed}
			annotations, prompt := c.Correlate("acme/api", changedPaths)
			if (len(annotations) == 1) != tt.wantMatch {
				t.Fatalf("match = %t, want %t; annotations: %+v", len(annotations) == 1, tt.wantMatch, annotations)
			}
			if tt.wantMatch {
				if !strings.Contains(prompt, "[sentry]") || !strings.Contains(prompt, tt.changed) {
					t.Fatalf("expected matched path in opt-in prompt, got %q", prompt)
				}
			} else if prompt != "" {
				t.Fatalf("expected no prompt for sibling prefix, got %q", prompt)
			}
			if changedPaths[0] != tt.changed {
				t.Fatalf("Correlate modified caller-owned path: got %q, want %q", changedPaths[0], tt.changed)
			}
		})
	}
}

func TestLoadTelemetryFileSizeLimit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "telemetry.json")

	t.Run("missing file remains optional", func(t *testing.T) {
		c, err := Load(filepath.Join(dir, "missing.json"), false)
		if err != nil || c == nil {
			t.Fatalf("Load() = (%v, %v), want non-nil correlator and no error", c, err)
		}
		annotations, prompt := c.Correlate("acme/api", []string{"internal/auth/file.go"})
		if len(annotations) != 0 || prompt != "" {
			t.Fatalf("missing file produced telemetry: annotations=%+v prompt=%q", annotations, prompt)
		}
	})

	t.Run("exact limit accepted", func(t *testing.T) {
		raw := []byte("[]" + strings.Repeat(" ", MaxTelemetryFileSize-2))
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path, false); err != nil {
			t.Fatalf("Load() rejected %d-byte file: %v", len(raw), err)
		}
	})

	t.Run("over limit rejected", func(t *testing.T) {
		raw := []byte("[]" + strings.Repeat(" ", MaxTelemetryFileSize-1))
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path, false); err == nil || !strings.Contains(err.Error(), "maximum size") {
			t.Fatalf("Load() error = %v, want maximum-size error", err)
		}
	})
}

func TestCorrelatorRedactsAndGatesLLMSharing(t *testing.T) {
	p := filepath.Join(t.TempDir(), "telemetry.json")
	raw := `[{"source":"sentry","repo":"acme/api","path_prefix":"internal/auth","metric":"exception","summary":"panic with Bearer ghp_1234567890abcdef1234"}]`
	if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	// Default allowLLMSharing=false must return annotations for deterministic summary but empty LLM prompt.
	cOff, err := Load(p, false)
	if err != nil {
		t.Fatal(err)
	}
	anns, prompt := cOff.Correlate("acme/api", []string{"internal/auth/jwt.go"})
	if len(anns) != 1 {
		t.Fatalf("expected 1 annotation, got %+v", anns)
	}
	if strings.Contains(anns[0].Summary, "ghp_") {
		t.Fatalf("expected token to be redacted in annotation: %q", anns[0].Summary)
	}
	if prompt != "" {
		t.Fatalf("expected empty LLM prompt when allowLLMSharing=false, got %q", prompt)
	}

	// Explicit allowLLMSharing=true populates redacted LLM prompt.
	cOn, err := Load(p, true)
	if err != nil {
		t.Fatal(err)
	}
	_, promptOn := cOn.Correlate("acme/api", []string{"internal/auth/jwt.go"})
	if !strings.Contains(promptOn, "[sentry]") || strings.Contains(promptOn, "ghp_") {
		t.Fatalf("unexpected LLM prompt: %q", promptOn)
	}
}
