package worker

import (
	"context"
	"testing"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/events"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/gitea"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/metrics"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/pilot"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/store"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/testgitea"
	"github.com/Eresus-Security-OSS/CodeSpider/internal/workspace"
)

func TestSilentPilotCollectsWithoutForgeWritesOrModel(t *testing.T) {
	srv := testgitea.NewServer(t, "", "")
	clone := srv.InitRepo(t, "acme", "invoice", map[string]string{
		"invoice.go": "package invoice\nfunc Total(cents int) int { return cents }\n",
	})
	pr := srv.CreatePR(t, "acme", "invoice", "quantity", "Quantity support", "", "alice", false, []map[string]string{{
		"invoice.go": "package invoice\nfunc Total(cents, quantity int) int { return cents * quantity }\n",
	}})
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	pilots, err := pilot.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pilots.Start("acme/invoice"); err != nil {
		t.Fatal(err)
	}
	pool := NewPool(Config{
		Pilot: pilots, Store: st, Metrics: metrics.NewCollector(), Events: events.NewBroker(10),
		Gitea: gitea.NewClient(srv.URL, ""), Workspace: workspace.NewManager(dir, "").WithAllowedOrigin(srv.URL),
	})
	trigger := gitea.ReviewTrigger{Kind: "pr_review", Owner: "acme", Repo: "invoice", CloneURL: clone,
		PRNumber: pr.Number, PRTitle: pr.Title, BaseRef: "main", HeadRef: pr.Head.Ref, HeadSHA: pr.Head.SHA}
	for range 2 {
		if _, err := pool.ExecuteSync(context.Background(), trigger); err != nil {
			t.Fatal(err)
		}
	}
	report, err := pilots.Report("acme/invoice")
	if err != nil || len(report.Runs) != 1 || report.Runs[0].Result != "completed" || report.Runs[0].FindingTotal < 1 {
		t.Fatalf("expected one pilot result with a finding: %+v; %v", report, err)
	}
	if len(srv.Comments)+len(srv.Reviews)+len(srv.Statuses) != 0 || st.IsAlreadyReviewed("acme/invoice#1", pr.Head.SHA) {
		t.Fatal("silent pilot published or marked the commit reviewed")
	}
}
