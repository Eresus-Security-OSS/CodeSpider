package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/agent"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/benchmark"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/config"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/gitea"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/llm"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/memory"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/metrics"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/sandbox"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/sarif"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/skills"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/store"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/worker"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/workspace"
)

func runReviewCLI(args []string) int {
	fs := flag.NewFlagSet("review", flag.ContinueOnError)
	cfgFlag := fs.String("f", "", "Path to codespider.yaml config file")
	repoFlag := fs.String("repo", "", "Repository slug (owner/repo)")
	prFlag := fs.Int64("pr", 0, "Pull request number")
	dryRun := fs.Bool("dry-run", false, "Run review without posting comments or mutating local state")
	offline := fs.Bool("offline", false, "Run deterministic analyzers only without calling an LLM")
	sarifPath := fs.String("sarif", "", "Optional output path to write SARIF 2.1.0 report")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	repoProvided, prProvided := false, false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "repo":
			repoProvided = true
		case "pr":
			prProvided = true
		}
	})
	positional := fs.Args()
	if repoProvided != prProvided || (repoProvided && len(positional) != 0) {
		fmt.Fprintln(os.Stderr, "error: use either <owner/repo#pr> or both --repo <owner/repo> and --pr <number>, not both")
		return 2
	}
	owner, repo, prNum, err := parseReviewTarget(*repoFlag, *prFlag, positional)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\nusage: codespider review [-f codespider.yaml] [--dry-run] [--offline] [--sarif out.sarif] <owner/repo#pr>\n", err)
		return 2
	}

	cfgPath := config.ResolvePath(*cfgFlag)
	cfg, err := config.LoadFromFile(cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "configuration error (%s): %v\n", cfgPath, err)
		return 1
	}

	logger := newLogger(cfg.LogLevel)
	loadedSkills, _ := skills.LoadSelected(cfg.AgentSkillsDir, cfg.AgentDefaultSkills)

	// In --dry-run mode, avoid creating/mutating data/state.json.
	var st *store.Store
	if !*dryRun {
		st, err = store.Open(cfg.DataDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "state store error: %v\n", err)
			return 1
		}
	}
	memStore, _ := memory.Open(cfg.DataDir)

	forgeClient, gitToken, err := newForgeProvider(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "forge configuration error: %v\n", err)
		return 1
	}
	wsManager := workspace.NewManager(cfg.DataDir, "").WithTokenProvider(gitToken).WithGitUsername(forgeGitUsername(cfg)).WithAllowedOrigin(forgeAPIURL(cfg))
	llmClient, err := cfg.NewLLMClient()
	if err != nil {
		fmt.Fprintf(os.Stderr, "LLM provider configuration error: %v\n", err)
		return 1
	}

	runner := agent.NewRunner(llmClient, agent.Options{
		MaxSteps:            cfg.AgentMaxSteps,
		MaxTokens:           cfg.AgentMaxTokens,
		EnableWrite:         cfg.AgentEnableWrite,
		AdversarialSecurity: cfg.AgentAdversarialSecurity,
		FastModel:           cfg.LLMFastModel,
		SkillsDir:           cfg.AgentSkillsDir,
		Skills:              loadedSkills,
		Logger:              logger,
	})

	pool := worker.NewPool(worker.Config{
		Workers:                   1,
		EnableWrite:               cfg.AgentEnableWrite,
		EnableProofOfBug:          cfg.AgentEnableProofOfBug,
		AuthorName:                forgeBotUsername(cfg),
		SkipDrafts:                cfg.SkipDraftPRs,
		IgnoreBots:                cfg.IgnoreBotPRs,
		StickySummary:             cfg.StickySummary,
		RequireCollaboratorForFix: cfg.RequireCollaboratorForFix,
		AllowSameOwnerCrossRepo:   cfg.AllowSameOwnerCrossRepo,
		CrossRepoAllowlist:        cfg.CrossRepoAllowlist,
		SandboxMode:               cfg.SandboxMode,
		JobTimeout:                cfg.AgentJobTimeout,
		AlertWebhookURL:           cfg.AlertWebhookURL,
		Forge:                     forgeClient,
		Workspace:                 wsManager,
		Agent:                     runner,
		Store:                     st,
		Metrics:                   metrics.NewCollector(),
		Memory:                    memStore,
		Sandbox: sandbox.NewExecutor(sandbox.Config{
			Mode:               cfg.SandboxMode,
			Runtime:            cfg.SandboxRuntime,
			Image:              cfg.SandboxImage,
			RequireImageDigest: cfg.SandboxRequireImageDigest,
		}),
		Logger: logger,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	res, err := pool.ExecuteSync(ctx, gitea.ReviewTrigger{
		Kind:     "pr_review",
		Command:  "force_review",
		DryRun:   *dryRun,
		Offline:  *offline,
		Owner:    owner,
		Repo:     repo,
		PRNumber: prNum,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "review failed: %v\n", err)
		return 1
	}

	if *sarifPath != "" {
		rawSarif, sErr := sarif.MarshalWithMetadata(res.Findings, res.SecretFindings, sarif.ExportMetadata{
			Version: buildVersion(),
			Repo:    owner + "/" + repo,
			PR:      prNum,
			Offline: *offline,
			DryRun:  *dryRun,
		})
		if sErr != nil {
			fmt.Fprintf(os.Stderr, "sarif marshal error: %v\n", sErr)
			return 1
		}
		if wErr := writeSARIFFile(*sarifPath, rawSarif); wErr != nil {
			fmt.Fprintf(os.Stderr, "write sarif error (%s): %v\n", *sarifPath, wErr)
			return 1
		}
	}

	fmt.Printf("PR: %s | Model: %s | Verdict: %s | Steps: %d | Tokens: %d | Refuted: %d | Suppressed: %d\n",
		res.PRKey, res.Model, res.Verdict, res.StepsUsed, res.TokensUsed, res.BlueTeamRefuted, res.SuppressedCount)
	if cfg.LLMProvider == llm.InfistarID && !*offline {
		stats := llmClient.InfistarStats()
		count := func(tokens, samples int64) string {
			if samples == 0 {
				return "not reported"
			}
			return strconv.FormatInt(tokens, 10)
		}
		fmt.Printf("Infistar token usage: input %s, output %s, total %s\n",
			count(stats.PromptTokens, stats.PromptTokenSamples),
			count(stats.CompletionTokens, stats.CompletionTokenSamples),
			count(stats.TotalTokens, stats.TotalTokenSamples))
		if stats.UnknownUsageResponses > 0 {
			fmt.Printf("Infistar responses without reported usage: %d\n", stats.UnknownUsageResponses)
		}
		if stats.CacheHitResponses+stats.CacheMissResponses > 0 {
			fmt.Printf("Infistar cached input: %d tokens (%d hits, %d misses with reported cache usage)\n", stats.CachedTokens, stats.CacheHitResponses, stats.CacheMissResponses)
		}
	}
	if len(res.SecretFindings) > 0 {
		fmt.Printf("\nSecret Scan Alerts (%d):\n", len(res.SecretFindings))
		for _, f := range res.SecretFindings {
			fmt.Printf("  - [%s] %s at %s:%d (history_only=%v)\n", f.Kind, f.MaskedPreview, f.File, f.Line, f.InHistoryOnly)
		}
	}
	if len(res.InlineComments) > 0 {
		fmt.Printf("\nInline Comments (%d):\n", len(res.InlineComments))
		for _, c := range res.InlineComments {
			fmt.Printf("  - %s:%d: %s\n", c.Path, c.NewLineNum, c.Body)
		}
	}
	if res.Summary != "" {
		fmt.Printf("\nSummary:\n%s\n", res.Summary)
	}
	return 0
}

func runBenchCLI(args []string) int {
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	dataset := fs.String("dataset", "testdata/benchmarks/local_suite.jsonl", "Path to JSONL benchmark dataset")
	split := fs.String("split", "", "Split to run: dev, validation, holdout, or all (overrides -dataset)")
	jsonOut := fs.Bool("json", false, "Output benchmark summary as JSON")
	offline := fs.Bool("offline", true, "Run deterministic offline benchmark")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "bench: positional arguments are not supported; use -dataset or -split")
		return 2
	}
	if !*offline {
		fmt.Fprintln(os.Stderr, "bench: live model evaluation is not supported by this command; use -offline=true")
		return 2
	}

	var paths []string
	switch strings.ToLower(strings.TrimSpace(*split)) {
	case "":
		paths = []string{*dataset}
	case "dev", "validation", "holdout":
		paths = []string{"testdata/benchmarks/" + strings.ToLower(*split) + ".jsonl"}
	case "all":
		paths = []string{
			"testdata/benchmarks/dev.jsonl",
			"testdata/benchmarks/validation.jsonl",
			"testdata/benchmarks/holdout.jsonl",
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown split %q (use dev, validation, holdout, or all)\n", *split)
		return 2
	}

	var summaries []benchmark.Summary
	for _, p := range paths {
		cases, err := benchmark.LoadJSONL(p)
		if err != nil {
			fmt.Fprintf(os.Stderr, "load dataset %s: %v\n", p, err)
			return 1
		}
		if err := benchmark.ValidateDataset(cases); err != nil {
			fmt.Fprintf(os.Stderr, "invalid dataset %s: %v\n", p, err)
			return 1
		}
		sum, err := benchmark.RunOffline(p, cases)
		if err != nil {
			fmt.Fprintf(os.Stderr, "benchmark failed: %v\n", err)
			return 1
		}
		summaries = append(summaries, sum)
	}

	if *jsonOut {
		if err := json.NewEncoder(os.Stdout).Encode(summaries); err != nil {
			fmt.Fprintf(os.Stderr, "bench: write JSON result: %v\n", err)
			return 1
		}
		return 0
	}
	out := bufio.NewWriter(os.Stdout)
	for _, sum := range summaries {
		fmt.Fprintf(out, "Benchmark: %s (%s)\n", sum.Dataset, sum.Mode)
		fmt.Fprintf(out, "Cases: %d | TP: %d | FP: %d | FN: %d | FP/PR: %.3f\n",
			sum.Cases, sum.TruePositives, sum.FalsePositives, sum.FalseNegatives, sum.FalsePositivesPerPR)
		fmt.Fprintf(out, "Precision: %.3f [%.3f..%.3f] | Recall: %.3f [%.3f..%.3f] | F1: %.3f\n",
			sum.Precision, sum.PrecisionCI.Lower, sum.PrecisionCI.Upper,
			sum.Recall, sum.RecallCI.Lower, sum.RecallCI.Upper, sum.F1)
		fmt.Fprintf(out, "FPR: %.3f [%.3f..%.3f] | LineAcc: %.3f | SevAcc: %.3f | AvgLatencyMs: %.2f\n\n",
			sum.FalsePositiveRate, sum.FPRateCI.Lower, sum.FPRateCI.Upper,
			sum.LineAccuracy, sum.SeverityAccuracy, sum.AvgLatencyMs)
	}
	if err := out.Flush(); err != nil {
		fmt.Fprintf(os.Stderr, "bench: write text result: %v\n", err)
		return 1
	}
	return 0
}

func runHealthcheckCLI(args []string) int {
	return runHealthcheckCLIWithWriters(args, os.Stdout, os.Stderr)
}

func runHealthcheckCLIWithWriters(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("addr", "http://127.0.0.1:8080/healthz", "Healthcheck URL")
	verbose := fs.Bool("verbose", false, "Print a concise result to stderr")
	jsonOut := fs.Bool("json", false, "Print a machine-readable result to stdout")
	timeout := fs.Duration("timeout", 3*time.Second, "Request timeout (must be >0 and <=5m)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "healthcheck: positional arguments are not supported; use -addr")
		return 2
	}
	if *timeout <= 0 || *timeout > 5*time.Minute {
		fmt.Fprintln(stderr, "healthcheck: -timeout must be greater than zero and at most 5m")
		return 2
	}
	client := &http.Client{
		Timeout: *timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get(*addr)
	status := 0
	reason := ""
	if err != nil {
		reason = "transport error"
	} else {
		defer resp.Body.Close()
		status = resp.StatusCode
		if status < http.StatusOK || status >= http.StatusMultipleChoices {
			reason = "unhealthy HTTP status"
		}
	}
	ok := reason == ""
	if *jsonOut {
		if err := json.NewEncoder(stdout).Encode(struct {
			OK     bool   `json:"ok"`
			Status int    `json:"status,omitempty"`
			Error  string `json:"error,omitempty"`
		}{OK: ok, Status: status, Error: reason}); err != nil {
			fmt.Fprintln(stderr, "healthcheck: could not write JSON result")
			return 1
		}
	} else if *verbose {
		if ok {
			fmt.Fprintf(stderr, "healthcheck: healthy (HTTP %d)\n", status)
		} else if status != 0 {
			fmt.Fprintf(stderr, "healthcheck: unhealthy (HTTP %d)\n", status)
		} else {
			fmt.Fprintln(stderr, "healthcheck: unhealthy (transport error)")
		}
	}
	if ok {
		return 0
	}
	return 1
}

func parseReviewTarget(repoFlag string, prFlag int64, positional []string) (owner, repo string, prNum int64, err error) {
	if repoFlag != "" || prFlag != 0 {
		if repoFlag == "" || prFlag <= 0 || len(positional) != 0 {
			return "", "", 0, reviewTargetError()
		}
		owner, repo, ok := parseRepositorySlug(repoFlag)
		if !ok {
			return "", "", 0, reviewTargetError()
		}
		return owner, repo, prFlag, nil
	}
	if len(positional) != 1 {
		return "", "", 0, reviewTargetError()
	}
	slug, numStr, ok := strings.Cut(positional[0], "#")
	if !ok || strings.Contains(numStr, "#") {
		return "", "", 0, reviewTargetError()
	}
	owner, repo, ok = parseRepositorySlug(slug)
	if !ok {
		return "", "", 0, reviewTargetError()
	}
	n, parseErr := strconv.ParseInt(numStr, 10, 64)
	if parseErr != nil || n <= 0 {
		return "", "", 0, reviewTargetError()
	}
	return owner, repo, n, nil
}

func parseRepositorySlug(slug string) (owner, repo string, ok bool) {
	if slug == "" || strings.IndexFunc(slug, func(r rune) bool {
		return unicode.IsSpace(r) || r == '\\'
	}) >= 0 {
		return "", "", false
	}
	owner, repo, ok = strings.Cut(slug, "/")
	if !ok || owner == "" || repo == "" || strings.Contains(repo, "/") ||
		owner == "." || owner == ".." || repo == "." || repo == ".." {
		return "", "", false
	}
	return owner, repo, true
}

func reviewTargetError() error {
	return fmt.Errorf("expected <owner/repo#pr> or --repo <owner/repo> --pr <number>")
}
