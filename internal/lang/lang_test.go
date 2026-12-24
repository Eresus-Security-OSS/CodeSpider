package lang

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestDefaultRegistryPolyglotAnalysis(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nfunc Hello(name string) string { return name }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "app.py"), []byte("import os\n\ndef handle_user(uid: int) -> str:\n    return str(uid)\n\ndef test_handle_user():\n    assert handle_user(1) == '1'\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "api.ts"), []byte("import { req } from './http';\nexport interface User { id: string }\nexport function getUser(id: string): User { return { id }; }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "lib.rs"), []byte("use std::fmt;\npub struct Token { pub id: String }\npub fn verify(t: &Token) -> bool { true }\n#[test]\nfn works() {}\n"), 0o644)

	reg := NewDefaultRegistry()
	statuses := reg.Statuses()
	if len(statuses) != 4 {
		t.Fatalf("expected 4 language statuses, got %d", len(statuses))
	}

	results, err := reg.AnalyzeFiles(context.Background(), dir, []string{"main.go", "app.py", "api.ts", "lib.rs"})
	if err != nil {
		t.Fatalf("AnalyzeFiles failed: %v", err)
	}
	if len(results) != 4 {
		t.Fatalf("expected 4 file analyses, got %d", len(results))
	}

	byFile := make(map[string]FileAnalysis)
	for _, r := range results {
		byFile[r.File] = r
	}
	if len(byFile["main.go"].Contracts) == 0 || !byFile["main.go"].Capabilities.Has(CapTypes) {
		t.Fatalf("unexpected Go analysis: %+v", byFile["main.go"])
	}
	if len(byFile["app.py"].Tests) != 1 || byFile["app.py"].Capabilities.Has(CapTypes) {
		t.Fatalf("unexpected Python analysis (must report tests and NOT claim CapTypes): %+v", byFile["app.py"])
	}
	if len(byFile["api.ts"].Contracts) < 2 {
		t.Fatalf("unexpected TS analysis: %+v", byFile["api.ts"])
	}
	if len(byFile["lib.rs"].Tests) != 1 || len(byFile["lib.rs"].Contracts) < 2 {
		t.Fatalf("unexpected Rust analysis: %+v", byFile["lib.rs"])
	}
}

type orderedAnalyzer struct {
	language string
	seen     *[]string
	err      error
}

func (a orderedAnalyzer) Language() string       { return a.language }
func (orderedAnalyzer) Version() string          { return InterfaceVersion }
func (orderedAnalyzer) Status() AnalyzerStatus   { return AnalyzerStatus{} }
func (a orderedAnalyzer) SupportsFile(path string) bool {
	return DetectLanguage(path) == a.language
}

func (a orderedAnalyzer) AnalyzeFiles(_ context.Context, _ string, files []string) ([]FileAnalysis, error) {
	*a.seen = append(*a.seen, a.language+":"+strings.Join(files, ","))
	if a.err != nil {
		return nil, a.err
	}
	results := make([]FileAnalysis, 0, len(files))
	for _, file := range files {
		results = append(results, FileAnalysis{Language: a.language, File: file})
	}
	return results, nil
}

func TestRegistryAnalyzeFilesUsesRegistryOrder(t *testing.T) {
	seen := []string{}
	reg := &Registry{analyzers: []Analyzer{
		orderedAnalyzer{language: "python", seen: &seen},
		orderedAnalyzer{language: "go", seen: &seen},
	}}

	got, err := reg.AnalyzeFiles(context.Background(), ".", []string{
		"second.go", "first.py", "first.go", "second.py",
	})
	if err != nil {
		t.Fatalf("AnalyzeFiles failed: %v", err)
	}
	if want := []string{"python:first.py,second.py", "go:second.go,first.go"}; !reflect.DeepEqual(seen, want) {
		t.Fatalf("analyzer calls = %v, want %v", seen, want)
	}
	if want := []string{"first.py", "second.py", "second.go", "first.go"}; !reflect.DeepEqual(filesOf(got), want) {
		t.Fatalf("result files = %v, want %v", filesOf(got), want)
	}
}

func TestRegistryAnalyzeFilesReturnsDeterministicPartialResultsAndError(t *testing.T) {
	failure := errors.New("go analyzer failed")
	seen := []string{}
	reg := &Registry{analyzers: []Analyzer{
		orderedAnalyzer{language: "python", seen: &seen},
		orderedAnalyzer{language: "go", seen: &seen, err: failure},
		orderedAnalyzer{language: "rust", seen: &seen},
	}}

	got, err := reg.AnalyzeFiles(context.Background(), ".", []string{"third.rs", "second.go", "first.py"})
	if want := "go analyzer: go analyzer failed"; err == nil || err.Error() != want {
		t.Fatalf("error = %v, want %q", err, want)
	}
	if !errors.Is(err, failure) {
		t.Fatalf("error = %v, want wrapped %v", err, failure)
	}
	if want := []string{"first.py"}; !reflect.DeepEqual(filesOf(got), want) {
		t.Fatalf("partial result files = %v, want %v", filesOf(got), want)
	}
	if want := []string{"python:first.py", "go:second.go"}; !reflect.DeepEqual(seen, want) {
		t.Fatalf("analyzer calls = %v, want %v", seen, want)
	}
}

func filesOf(results []FileAnalysis) []string {
	files := make([]string, 0, len(results))
	for _, result := range results {
		files = append(files, result.File)
	}
	return files
}
