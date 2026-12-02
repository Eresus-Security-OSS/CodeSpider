package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type reviewLocalTestResult struct {
	Status     int    `json:"status"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	FlagStatus int    `json:"flag_status"`
	FlagStderr string `json:"flag_stderr"`
}

func TestReviewLocalCLIUsesCommittedMergeBaseSafely(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	testGit(t, tmp, "init", "-q", "-b", "main", repo)
	testGit(t, repo, "config", "user.name", "Review Test")
	testGit(t, repo, "config", "user.email", "review@example.invalid")

	writeReviewLocalTestFile(t, repo, ".gitattributes", "*.go diff=review-local-test\n")
	writeReviewLocalTestFile(t, repo, "codespider.yaml", "this is deliberately invalid [\n")
	writeReviewLocalTestFile(t, repo, "app.go", "package app\nfunc Value() string { return \"base\" }\n")
	testGit(t, repo, "add", "-A")
	testGit(t, repo, "commit", "-q", "-m", "base")
	mergeBase := strings.TrimSpace(testGit(t, repo, "rev-parse", "HEAD"))

	testGit(t, repo, "checkout", "-q", "-b", "topic")
	writeReviewLocalTestFile(t, repo, "app.go", "package app\nfunc Value() string { return \"head\" }\n")
	writeReviewLocalTestFile(t, repo, "repo_test.go", "package app\nfunc init() { panic(\"repository test was executed\") }\n")
	outside := filepath.Join(tmp, "outside.go")
	writeReviewLocalTestFile(t, tmp, "outside.go", "package outside\nfunc Secret() {}\n")
	if err := os.Symlink("../outside.go", filepath.Join(repo, "unsafe.go")); err != nil {
		t.Fatal(err)
	}
	testGit(t, repo, "add", "-A")
	testGit(t, repo, "commit", "-q", "-m", "topic source changes")

	testGit(t, repo, "checkout", "-q", "main")
	writeReviewLocalTestFile(t, repo, "README.md", "base branch only\n")
	testGit(t, repo, "add", "README.md")
	testGit(t, repo, "commit", "-q", "-m", "base-only commit")
	testGit(t, repo, "checkout", "-q", "topic")
	writeReviewLocalTestFile(t, repo, "dirty.go", "package dirty\n")

	marker := filepath.Join(tmp, "git-helper-ran")
	t.Setenv("CODESPIDER_REVIEW_LOCAL_MARKER", marker)
	hookDir := filepath.Join(repo, ".git", "review-hooks")
	if err := os.MkdirAll(hookDir, 0o700); err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(tmp, "git-helper.sh")
	writeReviewLocalTestFile(t, tmp, "git-helper.sh", "#!/bin/sh\nprintf x > \"$CODESPIDER_REVIEW_LOCAL_MARKER\"\n")
	if err := os.Chmod(helper, 0o700); err != nil {
		t.Fatal(err)
	}
	writeReviewLocalTestFile(t, hookDir, "post-checkout", "#!/bin/sh\nprintf x > \"$CODESPIDER_REVIEW_LOCAL_MARKER\"\n")
	if err := os.Chmod(filepath.Join(hookDir, "post-checkout"), 0o700); err != nil {
		t.Fatal(err)
	}
	testGit(t, repo, "config", "core.hooksPath", hookDir)
	testGit(t, repo, "config", "diff.external", helper)
	testGit(t, repo, "config", "diff.review-local-test.textconv", helper)

	beforeStatus := testGit(t, repo, "status", "--porcelain")
	resultPath := filepath.Join(tmp, "result.json")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestReviewLocalCLISubprocessHelper$")
	cmd.Dir = repo
	cmd.Env = reviewLocalTestEnv("CODESPIDER_REVIEW_LOCAL_TEST_HELPER=1", "CODESPIDER_REVIEW_LOCAL_TEST_RESULT="+resultPath,
		"CODESPIDER_REVIEW_LOCAL_MARKER="+marker, "CODESPIDER_CONFIG_PATH="+filepath.Join(repo, "codespider.yaml"))
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("local review helper failed: %v\n%s", err, output)
	}
	raw, err := os.ReadFile(resultPath)
	if err != nil {
		t.Fatal(err)
	}
	var result reviewLocalTestResult
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	if result.Status != 0 {
		t.Fatalf("review-local status = %d, stderr: %s", result.Status, result.Stderr)
	}
	if result.Stderr != "" {
		t.Fatalf("unexpected stderr: %s", result.Stderr)
	}
	for _, expected := range []string{
		"Base: main (", "Merge base: " + mergeBase, "Changed source files: 2", "app.go", "repo_test.go",
		"no forge or model calls are made", "external diff/textconv",
	} {
		if !strings.Contains(result.Stdout, expected) {
			t.Errorf("review output missing %q:\n%s", expected, result.Stdout)
		}
	}
	for _, excluded := range []string{"unsafe.go", "dirty.go", "README.md"} {
		if strings.Contains(result.Stdout, excluded) {
			t.Errorf("review output included excluded path %q:\n%s", excluded, result.Stdout)
		}
	}
	if result.FlagStatus != 1 || !strings.Contains(result.FlagStderr, "resolve base") {
		t.Errorf("flag-like base was not rejected safely: status=%d stderr=%q", result.FlagStatus, result.FlagStderr)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Errorf("Git hook, external diff, or textconv helper ran: stat error = %v", err)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("outside symlink target unexpectedly disappeared: %v", err)
	}
	if _, err := os.Stat(filepath.Join(repo, "data")); !os.IsNotExist(err) {
		t.Errorf("review created project state: stat error = %v", err)
	}
	if afterStatus := testGit(t, repo, "status", "--porcelain"); afterStatus != beforeStatus {
		t.Errorf("review changed the working tree status: before %q, after %q", beforeStatus, afterStatus)
	}
}

func TestReviewLocalCLISubprocessHelper(t *testing.T) {
	if os.Getenv("CODESPIDER_REVIEW_LOCAL_TEST_HELPER") != "1" {
		return
	}
	var result reviewLocalTestResult
	var out, stderr bytes.Buffer
	result.Status = runReviewLocalCLI([]string{"--base", "main"}, &out, &stderr)
	result.Stdout, result.Stderr = out.String(), stderr.String()
	out.Reset()
	stderr.Reset()
	result.FlagStatus = runReviewLocalCLI([]string{"--base=--git-dir=/"}, &out, &stderr)
	result.FlagStderr = stderr.String()
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("CODESPIDER_REVIEW_LOCAL_TEST_RESULT"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestReviewLocalPathAndSourceLimits(t *testing.T) {
	for _, file := range []string{"../escape.go", "pkg/../../escape.go", "/tmp/escape.go", "pkg\\escape.go", "pkg/.git/config"} {
		if reviewLocalSafePath(file) {
			t.Errorf("unsafe path accepted: %q", file)
		}
	}
	if !reviewLocalSafePath("internal/pkg/file.go") {
		t.Fatal("valid source path rejected")
	}
	for _, file := range []string{"README.md", "codespider.yaml", "image.png"} {
		if reviewLocalHasSourceExtension(file) {
			t.Errorf("non-source path accepted: %q", file)
		}
	}
	for _, file := range []string{"main.go", "src/module.ts", "src/handler.py"} {
		if !reviewLocalHasSourceExtension(file) {
			t.Errorf("source path rejected: %q", file)
		}
	}
}

func testGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = reviewLocalTestEnv()
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, output)
	}
	return string(output)
}

func reviewLocalTestEnv(extra ...string) []string {
	env := make([]string, 0, len(os.Environ())+len(extra)+8)
	for _, value := range os.Environ() {
		key, _, ok := strings.Cut(value, "=")
		if ok && strings.HasPrefix(strings.ToUpper(key), "GIT_") {
			continue
		}
		env = append(env, value)
	}
	env = append(env,
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_DATE=2026-01-01T00:00:00Z", "GIT_COMMITTER_DATE=2026-01-01T00:00:00Z")
	return append(env, extra...)
}

func writeReviewLocalTestFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
