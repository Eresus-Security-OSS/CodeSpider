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

//go:embed examplepr/base examplepr/head
var examplePR embed.FS

//go:embed examplepr/change.diff
var exampleDiff string

func runExampleCLI(args []string, out, stderr io.Writer) int {
	fs := flag.NewFlagSet("example", flag.ContinueOnError)
	fs.SetOutput(stderr)
	showDiff := fs.Bool("diff", false, "Print the example's unified diff before the findings")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: codespider example [-diff]")
		return 2
	}
	if err := reviewExample(out, *showDiff); err != nil {
		fmt.Fprintf(stderr, "example: %v\n", err)
		return 1
	}
	return 0
}

func reviewExample(out io.Writer, showDiff bool) error {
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
	if showDiff {
		fmt.Fprintln(out, "Example patch (- old line, + new line):")
		fmt.Fprintln(out, exampleDiff)
	}
	findings := analysis.AnalyzeContracts(base, head, head.CommitSHA)
	fmt.Fprintln(out, "Example PR #1: a new required argument for Total")
	fmt.Fprintln(out, "Callers that pass only cents no longer compile.")
	fmt.Fprintf(out, "\nFindings (%d):\n", len(findings))
	for _, finding := range findings {
		fmt.Fprintf(out, "  %s:%d [%s · %s] %s\n    %s\n", finding.Path, finding.StartLine, finding.RuleID, finding.State, finding.Title, finding.Body)
	}
	fmt.Fprintln(out, "\nNo forge, model, or account was used. For a real installation, run: codespider doctor -f codespider.yaml -repo owner/repo")
	return nil
}
