package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteSARIFFileReplacesCompleteOutput(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.sarif")
	if err := os.WriteFile(path, []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}
	want := []byte("{\"version\":\"2.1.0\"}\n")
	if err := writeSARIFFile(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("output = %q, want %q", got, want)
	}
	matches, err := filepath.Glob(filepath.Join(dir, ".codespider-sarif-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("temporary SARIF files remain: %v", matches)
	}
}
