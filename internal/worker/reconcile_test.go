package worker

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/gitea"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/metrics"
)

func TestReconcileStopsScanningRepositoriesWhenQueueIsFull(t *testing.T) {
	var repoCalls [3]atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("unexpected request method %s", r.Method)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		for i, repo := range []string{"first", "second", "third"} {
			if r.URL.Path == "/api/v1/repos/acme/"+repo+"/pulls" {
				repoCalls[i].Add(1)
				prs := []gitea.PullRequest{{
					Number: int64(i*10 + 1),
					Head:   gitea.BranchRef{SHA: "sha-" + repo},
				}}
				if i == 0 {
					prs = append(prs, gitea.PullRequest{
						Number: 2,
						Head:   gitea.BranchRef{SHA: "sha-full"},
					})
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(prs)
				return
			}
		}
		t.Errorf("unexpected request path %s", r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	mc := metrics.NewCollector()
	pool := NewPool(Config{
		QueueSize: 1,
		Gitea:     gitea.NewClient(server.URL, "test-token"),
		Metrics:   mc,
	})

	if got := pool.ReconcileOnce(context.Background(), []string{"acme/first", "acme/second", "acme/third"}); got != 1 {
		t.Fatalf("ReconcileOnce enqueued %d PRs, want 1", got)
	}
	if got := pool.QueueDepth(); got != 1 {
		t.Fatalf("queue depth = %d, want 1", got)
	}
	if got := repoCalls[0].Load(); got != 1 {
		t.Errorf("first repository scanned %d times, want 1", got)
	}
	for i, repo := range []string{"second", "third"} {
		if got := repoCalls[i+1].Load(); got != 0 {
			t.Errorf("%s repository scanned %d times after queue admission was full, want 0", repo, got)
		}
	}

	var exposition strings.Builder
	mc.WritePrometheus(&exposition, 0, 0, 1, 0)
	if !strings.Contains(exposition.String(), `codespider_reconcile_runs_total{status="success"} 1`) {
		t.Errorf("queue saturation should record reconcile success; metrics:\n%s", exposition.String())
	}
	if !strings.Contains(exposition.String(), `codespider_reconcile_runs_total{status="error"} 0`) {
		t.Errorf("queue saturation should not record reconcile error; metrics:\n%s", exposition.String())
	}
}
