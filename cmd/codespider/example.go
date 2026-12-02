package main

import (
	"embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/analysis"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/codeintel"
)

//go:embed examplepr/base examplepr/head examplepr/change.diff
var examplePR embed.FS

func runExampleCLI(args []string, out, stderr io.Writer) int {
	fs := flag.NewFlagSet("example", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: codespider example")
		return 2
	}
	if err := reviewExample(out); err != nil {
		fmt.Fprintf(stderr, "example: %v\n", err)
		return 1
	}
	return 0
}

func reviewExample(out io.Writer) error {
	dir, err := os.MkdirTemp("", "codespider-example-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if err := os.CopyFS(dir, examplePR); err != nil {
		return err
	}
	index := codeintel.NewIndexer()
	base, err := index.IndexWorktree(filepath.Join(dir, "examplepr", "base"), "base")
	if err != nil {
		return err
	}
	head, err := index.IndexWorktree(filepath.Join(dir, "examplepr", "head"), "head")
	if err != nil {
		return err
	}
	diff, err := examplePR.ReadFile("examplepr/change.diff")
	if err != nil {
		return err
	}
	findings := analysis.AnalyzeContracts(base, head, head.CommitSHA)
	fmt.Fprintln(out, "Example PR #1: change the exported Total API (offline Go contract analysis)")
	fmt.Fprintf(out, "\n%s\nFindings (%d):\n", diff, len(findings))
	for _, finding := range findings {
		fmt.Fprintf(out, "  %s:%d [%s · %s] %s\n    %s\n", finding.Path, finding.StartLine, finding.RuleID, finding.State, finding.Title, finding.Body)
	}
	fmt.Fprintln(out, "\nNo forge, model, or account was used. For a real installation, run: codespider doctor -f codespider.yaml -repo owner/repo")
	return nil
}
