package store

import (
	"os"
	"path/filepath"
	"testing"
)

func blockStateFile(t *testing.T, dir string) {
	t.Helper()
	if err := os.Mkdir(filepath.Join(dir, "state.json"), 0o700); err != nil {
		t.Fatal(err)
	}
}

func unblockStateFile(t *testing.T, dir string) {
	t.Helper()
	if err := os.Remove(filepath.Join(dir, "state.json")); err != nil {
		t.Fatal(err)
	}
}

func TestRecordRunFailedWriteDoesNotMutateStateAndCanRetry(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	key := PRKey("acme", "api", 1)
	rec := RunRecord{PRKey: key, Kind: "pr_review", HeadSHA: "sha1", Status: "success"}

	blockStateFile(t, dir)
	if err := st.RecordRun(rec); err == nil {
		t.Fatal("expected RecordRun to fail while state.json is a directory")
	}
	if got := st.LastReviewedSHA(key); got != "" {
		t.Fatalf("failed write changed reviewed SHA: got %q", got)
	}
	if got := st.RecentRuns(); len(got) != 0 {
		t.Fatalf("failed write changed recent runs: %+v", got)
	}

	unblockStateFile(t, dir)
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RecordRun(rec); err != nil {
		t.Fatalf("retry RecordRun failed: %v", err)
	}
	reopened, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := reopened.LastReviewedSHA(key); got != "sha1" {
		t.Fatalf("retry did not persist reviewed SHA: got %q", got)
	}
	if got := reopened.RecentRuns(); len(got) != 1 || got[0].HeadSHA != "sha1" {
		t.Fatalf("retry did not persist run: %+v", got)
	}
}

func TestSetPausedFailedWriteDoesNotMutateStateAndCanRetry(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	key := PRKey("acme", "api", 1)

	blockStateFile(t, dir)
	if changed, err := st.SetPaused(key, true); err == nil || changed {
		t.Fatalf("expected failed pause write, changed=%v err=%v", changed, err)
	}
	if st.IsPaused(key) {
		t.Fatal("failed write changed in-memory pause state")
	}

	unblockStateFile(t, dir)
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.IsPaused(key) {
		t.Fatal("failed write changed persisted pause state")
	}
	if changed, err := st.SetPaused(key, true); err != nil || !changed {
		t.Fatalf("retry pause failed, changed=%v err=%v", changed, err)
	}
	reopened, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !reopened.IsPaused(key) {
		t.Fatal("retry did not persist pause state")
	}
}
