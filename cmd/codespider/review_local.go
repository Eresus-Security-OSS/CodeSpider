package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/analysis"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/evidence"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/security"
)

const (
	reviewLocalCommandTimeout = 2 * time.Minute
	reviewLocalMaxGitStderr   = 64 << 10
	reviewLocalMaxTreeOutput  = 32 << 20
	reviewLocalMaxTreeEntries = 50000
	reviewLocalMaxSourceFiles = 2000
	reviewLocalMaxSourceFile  = 2 << 20
	reviewLocalMaxSourceBytes = 64 << 20
	reviewLocalMaxChanged     = 256
	reviewLocalMaxPathspec    = 128 << 10
	reviewLocalMaxDiff        = 5 << 20
)

var errReviewLocalOutputLimit = errors.New("output limit exceeded")

// runReviewLocalCLI reviews committed source changes against the merge base without
// checking out a revision, loading CodeSpider configuration, or executing repository code.
func runReviewLocalCLI(args []string, out, stderr io.Writer) int {
	out = reviewLocalWriter(out)
	stderr = reviewLocalWriter(stderr)

	fs := flag.NewFlagSet("review-local", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: codespider review-local --base <ref>")
		fmt.Fprintln(stderr, "Reviews committed HEAD against the merge base using bounded, offline static analysis.")
	}
	baseRef := fs.String("base", "", "Base branch, tag, or commit to compare with HEAD")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if extra := fs.Args(); len(extra) != 0 {
		fmt.Fprintf(stderr, "review-local: unexpected argument %q\n", extra[0])
		fs.Usage()
		return 2
	}
	if strings.TrimSpace(*baseRef) == "" {
		fmt.Fprintln(stderr, "review-local: --base is required")
		fs.Usage()
		return 2
	}
	if len(*baseRef) > 1024 {
		fmt.Fprintln(stderr, "review-local: --base reference is too long (maximum 1024 bytes)")
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), reviewLocalCommandTimeout)
	defer cancel()

	rootOutput, err := runReviewLocalGit(ctx, "", 4096, nil, "rev-parse", "--path-format=absolute", "--show-toplevel")
	if err != nil {
		return reviewLocalFailure(stderr, err)
	}
	root := strings.TrimSuffix(string(rootOutput), "\n")
	root = strings.TrimSuffix(root, "\r")
	if root == "" || !filepath.IsAbs(root) || strings.ContainsAny(root, "\r\n\x00") || !utf8.ValidString(root) {
		return reviewLocalFailure(stderr, errors.New("git returned an invalid repository path"))
	}

	baseSHA, err := reviewLocalResolveCommit(ctx, root, *baseRef)
	if err != nil {
		return reviewLocalFailure(stderr, fmt.Errorf("resolve base %q: %w", *baseRef, err))
	}
	headSHA, err := reviewLocalResolveCommit(ctx, root, "HEAD")
	if err != nil {
		return reviewLocalFailure(stderr, fmt.Errorf("resolve HEAD: %w", err))
	}
	mergeBase, err := runReviewLocalGit(ctx, root, 256, nil, "merge-base", baseSHA, headSHA)
	if err != nil {
		return reviewLocalFailure(stderr, fmt.Errorf("find merge base: %w", err))
	}
	mergeBaseSHA, err := reviewLocalParseSHA(mergeBase)
	if err != nil {
		return reviewLocalFailure(stderr, fmt.Errorf("find merge base: %w", err))
	}

	baseFiles, err := reviewLocalTree(ctx, root, mergeBaseSHA)
	if err != nil {
		return reviewLocalFailure(stderr, fmt.Errorf("read merge-base tree: %w", err))
	}
	headFiles, err := reviewLocalTree(ctx, root, headSHA)
	if err != nil {
		return reviewLocalFailure(stderr, fmt.Errorf("read HEAD tree: %w", err))
	}
	changedNames, err := reviewLocalChangedNames(ctx, root, mergeBaseSHA, headSHA)
	if err != nil {
		return reviewLocalFailure(stderr, err)
	}
	changedPaths, err := reviewLocalSourceChanges(changedNames, baseFiles, headFiles)
	if err != nil {
		return reviewLocalFailure(stderr, err)
	}

	fmt.Fprintln(out, "Local review (offline, deterministic)")
	fmt.Fprintf(out, "Base: %s (%s)\n", *baseRef, baseSHA)
	fmt.Fprintf(out, "Merge base: %s\n", mergeBaseSHA)
	fmt.Fprintf(out, "HEAD: %s\n", headSHA)
	fmt.Fprintf(out, "Changed source files: %d\n", len(changedPaths))
	for _, file := range changedPaths {
		fmt.Fprintf(out, "  - %s\n", file)
	}
	fmt.Fprintln(out, "Limits: 50,000 tree entries/32 MiB; 2,000 source files/64 MiB per snapshot (2 MiB each); 256 changed paths/128 KiB; 5 MiB diff; 2-minute Git deadline.")
	fmt.Fprintln(out, "No project config is loaded and no forge or model calls are made. Git hooks, external diff/textconv helpers, repository code, and tests are never run.")
	if len(changedPaths) == 0 {
		fmt.Fprintln(out, "No eligible regular source files changed; documentation, configuration, assets, symlinks, and submodules are skipped.")
		return 0
	}

	pathBytes := 0
	diffArgs := []string{
		"diff", "--no-ext-diff", "--no-textconv", "--no-renames",
		"--no-color", "--text", "--default-prefix", "--no-relative",
		"--diff-algorithm=myers", "--inter-hunk-context=0", "--unified=3",
		"--no-indent-heuristic", mergeBaseSHA, headSHA, "--",
	}
	for _, file := range changedPaths {
		pathBytes += len(file) + 1
		if pathBytes > reviewLocalMaxPathspec {
			return reviewLocalFailure(stderr, fmt.Errorf("changed source paths exceed the %d-byte path limit", reviewLocalMaxPathspec))
		}
		diffArgs = append(diffArgs, file)
	}
	diff, err := runReviewLocalGit(ctx, root, reviewLocalMaxDiff, nil, diffArgs...)
	if err != nil {
		return reviewLocalFailure(stderr, fmt.Errorf("read source diff: %w", err))
	}

	tempRoot, err := os.MkdirTemp("", "codespider-review-local-")
	if err != nil {
		return reviewLocalFailure(stderr, fmt.Errorf("create temporary source snapshot: %w", err))
	}
	defer os.RemoveAll(tempRoot)
	baseRoot := filepath.Join(tempRoot, "base")
	headRoot := filepath.Join(tempRoot, "head")
	if err := os.Mkdir(baseRoot, 0o700); err != nil {
		return reviewLocalFailure(stderr, fmt.Errorf("create base snapshot: %w", err))
	}
	if err := os.Mkdir(headRoot, 0o700); err != nil {
		return reviewLocalFailure(stderr, fmt.Errorf("create HEAD snapshot: %w", err))
	}
	if err := reviewLocalExtractTree(ctx, root, baseRoot, baseFiles); err != nil {
		return reviewLocalFailure(stderr, fmt.Errorf("extract merge-base source: %w", err))
	}
	if err := reviewLocalExtractTree(ctx, root, headRoot, headFiles); err != nil {
		return reviewLocalFailure(stderr, fmt.Errorf("extract HEAD source: %w", err))
	}

	report := analysis.NewPipeline().Run(analysis.Input{
		BaseSHA:      mergeBaseSHA,
		HeadSHA:      headSHA,
		BaseWorktree: baseRoot,
		HeadWorktree: headRoot,
		Diff:         string(diff),
		ChangedPaths: changedPaths,
		DryRun:       true,
	})
	reviewLocalPrintReport(out, report)
	return 0
}

func reviewLocalWriter(w io.Writer) io.Writer {
	if w == nil {
		return io.Discard
	}
	return w
}

func reviewLocalFailure(stderr io.Writer, err error) int {
	fmt.Fprintf(stderr, "review-local: %v\n", err)
	return 1
}

func reviewLocalResolveCommit(ctx context.Context, root, ref string) (string, error) {
	out, err := runReviewLocalGit(ctx, root, 256, nil, "rev-parse", "--verify", "--end-of-options", ref+"^{commit}")
	if err != nil {
		return "", err
	}
	return reviewLocalParseSHA(out)
}

func reviewLocalParseSHA(raw []byte) (string, error) {
	sha := strings.TrimSuffix(string(raw), "\n")
	if (len(sha) != 40 && len(sha) != 64) || !isHexString(sha) {
		return "", errors.New("git returned an invalid commit id")
	}
	return sha, nil
}

func runReviewLocalGit(ctx context.Context, root string, maxOutput int64, stdin []byte, args ...string) ([]byte, error) {
	gitArgs := make([]string, 0, len(args)+16)
	if root != "" {
		gitArgs = append(gitArgs, "-C", root)
	}
	gitArgs = append(gitArgs,
		"--no-pager", "--literal-pathspecs",
		"-c", "core.hooksPath="+os.DevNull,
		"-c", "core.attributesFile="+os.DevNull,
		"-c", "core.fsmonitor=false",
		"-c", "core.pager=cat",
		"-c", "diff.external=",
		"-c", "gc.auto=0",
		"-c", "submodule.recurse=false",
	)
	gitArgs = append(gitArgs, args...)
	cmd := exec.CommandContext(ctx, "git", gitArgs...)
	cmd.Env = reviewLocalGitEnv()
	cmd.Stdin = bytes.NewReader(stdin)
	stdout := &reviewLocalLimitedBuffer{max: maxOutput}
	stderr := &reviewLocalLimitedBuffer{max: reviewLocalMaxGitStderr}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	if stdout.exceeded {
		return nil, fmt.Errorf("git %s output exceeded %d bytes", args[0], maxOutput)
	}
	if stderr.exceeded {
		return nil, fmt.Errorf("git %s produced more than %d bytes of diagnostics", args[0], reviewLocalMaxGitStderr)
	}
	if err != nil {
		detail := strings.TrimSpace(string(stderr.buf.Bytes()))
		if detail == "" {
			return nil, fmt.Errorf("git %s: %w", args[0], err)
		}
		return nil, fmt.Errorf("git %s: %w: %s", args[0], err, detail)
	}
	return stdout.buf.Bytes(), nil
}

func reviewLocalGitEnv() []string {
	inherited := security.SubprocessEnv()
	env := make([]string, 0, len(inherited)+11)
	for _, value := range inherited {
		key, _, ok := strings.Cut(value, "=")
		if ok && strings.HasPrefix(strings.ToUpper(key), "GIT_") {
			continue
		}
		env = append(env, value)
	}
	return append(env,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_PAGER=cat",
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_NO_LAZY_FETCH=1",
		"GIT_ALLOW_PROTOCOL=",
		"LC_ALL=C",
	)
}

type reviewLocalLimitedBuffer struct {
	buf      bytes.Buffer
	max      int64
	exceeded bool
}

func (b *reviewLocalLimitedBuffer) Write(p []byte) (int, error) {
	remaining := b.max - int64(b.buf.Len())
	if remaining < int64(len(p)) {
		if remaining > 0 {
			_, _ = b.buf.Write(p[:int(remaining)])
		}
		b.exceeded = true
		return int(max(remaining, 0)), errReviewLocalOutputLimit
	}
	return b.buf.Write(p)
}

type reviewLocalSourceFile struct {
	path string
	oid  string
	size int64
}

func reviewLocalTree(ctx context.Context, root, commit string) (map[string]reviewLocalSourceFile, error) {
	out, err := runReviewLocalGit(ctx, root, reviewLocalMaxTreeOutput, nil, "ls-tree", "-r", "-l", "-z", "--full-tree", commit)
	if err != nil {
		return nil, err
	}
	files := make(map[string]reviewLocalSourceFile)
	var totalSourceBytes int64
	entries := 0
	for len(out) != 0 {
		end := bytes.IndexByte(out, 0)
		if end < 0 {
			return nil, errors.New("git returned a malformed tree listing")
		}
		entries++
		if entries > reviewLocalMaxTreeEntries {
			return nil, fmt.Errorf("tree contains more than %d entries", reviewLocalMaxTreeEntries)
		}
		record := out[:end]
		out = out[end+1:]
		tab := bytes.IndexByte(record, '\t')
		if tab < 0 {
			return nil, errors.New("git returned a malformed tree entry")
		}
		fields := strings.Fields(string(record[:tab]))
		if len(fields) != 4 || fields[1] != "blob" || (fields[0] != "100644" && fields[0] != "100755") {
			continue
		}
		filePath := string(record[tab+1:])
		if !reviewLocalHasSourceExtension(filePath) || reviewLocalExcludedSourcePath(filePath) {
			continue
		}
		if !reviewLocalSafePath(filePath) {
			return nil, fmt.Errorf("unsafe source path in Git tree: %q", filePath)
		}
		if len(fields[2]) != 40 && len(fields[2]) != 64 || !isHexString(fields[2]) {
			return nil, fmt.Errorf("invalid object id for %q", filePath)
		}
		size, parseErr := strconv.ParseInt(fields[3], 10, 64)
		if parseErr != nil || size < 0 || size > reviewLocalMaxSourceFile {
			return nil, fmt.Errorf("source file %q exceeds the %d-byte file limit", filePath, reviewLocalMaxSourceFile)
		}
		if len(files) >= reviewLocalMaxSourceFiles {
			return nil, fmt.Errorf("tree contains more than %d source files", reviewLocalMaxSourceFiles)
		}
		totalSourceBytes += size
		if totalSourceBytes > reviewLocalMaxSourceBytes {
			return nil, fmt.Errorf("source files exceed the %d-byte snapshot limit", reviewLocalMaxSourceBytes)
		}
		if _, exists := files[filePath]; exists {
			return nil, fmt.Errorf("duplicate source path in Git tree: %q", filePath)
		}
		files[filePath] = reviewLocalSourceFile{path: filePath, oid: fields[2], size: size}
	}
	return files, nil
}

func reviewLocalChangedNames(ctx context.Context, root, base, head string) ([]string, error) {
	out, err := runReviewLocalGit(ctx, root, reviewLocalMaxTreeOutput, nil,
		"diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--name-only", "-z", base, head, "--")
	if err != nil {
		return nil, fmt.Errorf("list changed paths: %w", err)
	}
	if len(out) == 0 {
		return nil, nil
	}
	if out[len(out)-1] != 0 {
		return nil, errors.New("git returned a malformed changed-path list")
	}
	paths := make([]string, 0)
	for len(out) > 0 {
		end := bytes.IndexByte(out, 0)
		if end < 0 {
			return nil, errors.New("git returned a malformed changed-path list")
		}
		paths = append(paths, string(out[:end]))
		if len(paths) > reviewLocalMaxTreeEntries {
			return nil, fmt.Errorf("diff contains more than %d changed paths", reviewLocalMaxTreeEntries)
		}
		out = out[end+1:]
	}
	return paths, nil
}

func reviewLocalSourceChanges(names []string, base, head map[string]reviewLocalSourceFile) ([]string, error) {
	changed := make([]string, 0)
	seen := make(map[string]bool)
	pathBytes := 0
	for _, file := range names {
		if !reviewLocalHasSourceExtension(file) || reviewLocalExcludedSourcePath(file) {
			continue
		}
		if !reviewLocalSafePath(file) {
			return nil, fmt.Errorf("unsafe source path in diff: %q", file)
		}
		if _, inBase := base[file]; !inBase {
			if _, inHead := head[file]; !inHead {
				continue // Symlinks, submodules, and other non-regular entries are not read.
			}
		}
		if seen[file] {
			continue
		}
		seen[file] = true
		changed = append(changed, file)
		pathBytes += len(file) + 1
		if len(changed) > reviewLocalMaxChanged {
			return nil, fmt.Errorf("diff contains more than %d changed source files", reviewLocalMaxChanged)
		}
		if pathBytes > reviewLocalMaxPathspec {
			return nil, fmt.Errorf("changed source paths exceed the %d-byte path limit", reviewLocalMaxPathspec)
		}
	}
	sort.Strings(changed)
	return changed, nil
}

func reviewLocalExtractTree(ctx context.Context, gitRoot, destination string, files map[string]reviewLocalSourceFile) error {
	ordered := make([]reviewLocalSourceFile, 0, len(files))
	for _, file := range files {
		ordered = append(ordered, file)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].path < ordered[j].path })
	if len(ordered) == 0 {
		return nil
	}
	var input bytes.Buffer
	for _, file := range ordered {
		input.WriteString(file.oid)
		input.WriteByte('\n')
	}
	maxOutput := reviewLocalMaxSourceBytes + int64(len(ordered))*128
	out, err := runReviewLocalGit(ctx, gitRoot, maxOutput, input.Bytes(), "cat-file", "--batch")
	if err != nil {
		return err
	}
	reader := bufio.NewReader(bytes.NewReader(out))
	for _, file := range ordered {
		header, err := reader.ReadString('\n')
		if err != nil {
			return errors.New("git returned a malformed object batch")
		}
		fields := strings.Fields(strings.TrimSuffix(header, "\n"))
		if len(fields) != 3 || fields[0] != file.oid || fields[1] != "blob" {
			return fmt.Errorf("unexpected Git object for %q", file.path)
		}
		size, parseErr := strconv.ParseInt(fields[2], 10, 64)
		if parseErr != nil || size != file.size {
			return fmt.Errorf("Git object size mismatch for %q", file.path)
		}
		content := make([]byte, int(size))
		if _, err := io.ReadFull(reader, content); err != nil {
			return errors.New("git returned a truncated source object")
		}
		separator, err := reader.ReadByte()
		if err != nil || separator != '\n' {
			return errors.New("git returned a malformed source object")
		}
		fullPath := filepath.Join(destination, filepath.FromSlash(file.path))
		if err := os.MkdirAll(filepath.Dir(fullPath), 0o700); err != nil {
			return fmt.Errorf("create source directory for %q: %w", file.path, err)
		}
		f, err := os.OpenFile(fullPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return fmt.Errorf("create source file %q: %w", file.path, err)
		}
		_, writeErr := f.Write(content)
		closeErr := f.Close()
		if writeErr != nil {
			return fmt.Errorf("write source file %q: %w", file.path, writeErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close source file %q: %w", file.path, closeErr)
		}
	}
	if _, err := reader.ReadByte(); err != io.EOF {
		return errors.New("git returned extra data after the source batch")
	}
	return nil
}

func reviewLocalHasSourceExtension(file string) bool {
	switch strings.ToLower(path.Ext(file)) {
	case ".go", ".py", ".pyi", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx",
		".java", ".kt", ".kts", ".rs", ".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx",
		".cs", ".swift", ".rb", ".php", ".scala", ".sql", ".sh":
		return true
	default:
		return false
	}
}

func reviewLocalExcludedSourcePath(file string) bool {
	for _, segment := range strings.Split(file, "/") {
		if segment == "vendor" || segment == "node_modules" || strings.EqualFold(segment, ".git") {
			return true
		}
	}
	return false
}

func reviewLocalSafePath(file string) bool {
	if file == "" ||
		len(file) > 4096 ||
		!utf8.ValidString(file) ||
		strings.Contains(file, "\\") ||
		strings.ContainsRune(file, 0) ||
		strings.HasPrefix(file, "/") ||
		path.Clean(file) != file {
		return false
	}
	local := filepath.FromSlash(file)
	if filepath.IsAbs(local) || filepath.VolumeName(local) != "" {
		return false
	}
	for _, segment := range strings.Split(file, "/") {
		if segment == "" || segment == "." || segment == ".." || len(segment) > 255 || strings.EqualFold(segment, ".git") {
			return false
		}
		for _, r := range segment {
			if unicode.IsControl(r) {
				return false
			}
		}
	}
	return true
}

func reviewLocalPrintReport(out io.Writer, report analysis.Report) {
	sort.Slice(report.Findings, func(i, j int) bool {
		a, b := report.Findings[i], report.Findings[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.StartLine != b.StartLine {
			return a.StartLine < b.StartLine
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.Fingerprint != b.Fingerprint {
			return a.Fingerprint < b.Fingerprint
		}
		if a.Severity != b.Severity {
			return a.Severity < b.Severity
		}
		if a.Title != b.Title {
			return a.Title < b.Title
		}
		return a.Body < b.Body
	})
	sort.Slice(report.SemanticDiff.Changes, func(i, j int) bool {
		a, b := report.SemanticDiff.Changes[i], report.SemanticDiff.Changes[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.DiffStartLine != b.DiffStartLine {
			return a.DiffStartLine < b.DiffStartLine
		}
		if a.Risk != b.Risk {
			return a.Risk < b.Risk
		}
		return a.Summary < b.Summary
	})
	fmt.Fprintf(out, "Semantic changes: %d (high risk: %d)\n", len(report.SemanticDiff.Changes), report.SemanticDiff.HighRiskCount)
	for _, change := range report.SemanticDiff.Changes {
		line := ""
		if change.DiffStartLine > 0 {
			line = fmt.Sprintf(":%d", change.DiffStartLine)
		}
		fmt.Fprintf(out, "  [%s] %s%s: %s\n", change.Risk, change.Path, line, change.Summary)
	}
	fmt.Fprintf(out, "Static findings: %d\n", len(report.Findings))
	for _, finding := range report.Findings {
		reviewLocalPrintFinding(out, finding)
	}
	if len(report.Findings) == 0 {
		fmt.Fprintln(out, "  No deterministic findings from the available analyzers.")
	}
	if len(report.ImpactedTests) > 0 {
		tests := append([]string(nil), report.ImpactedTests...)
		sort.Strings(tests)
		fmt.Fprintf(out, "Potentially impacted tests (not run): %d\n", len(tests))
		for _, test := range tests {
			fmt.Fprintf(out, "  - %s\n", test)
		}
	}
}

func reviewLocalPrintFinding(out io.Writer, finding evidence.Finding) {
	location := finding.Path
	if finding.StartLine > 0 {
		location += fmt.Sprintf(":%d", finding.StartLine)
	}
	fmt.Fprintf(out, "  [%s] %s (%s): %s\n", finding.Severity, finding.RuleID, location, finding.Title)
	if finding.Body != "" {
		fmt.Fprintf(out, "    %s\n", strings.ReplaceAll(finding.Body, "\n", "\n    "))
	}
}

// isHexString is shared with local review's strict object-id validation.
func isHexString(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') {
			return false
		}
	}
	return true
}
