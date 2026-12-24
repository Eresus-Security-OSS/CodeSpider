package worker

import (
	"errors"
	"testing"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/gitea"
)

func TestDrainingPoolRejectsNewWork(t *testing.T) {
	pool := NewPool(Config{Workers: 1, QueueSize: 1})
	pool.SetDraining()
	if err := pool.Enqueue(gitea.ReviewTrigger{Owner: "team", Repo: "service", PRNumber: 4, HeadSHA: "abc"}); !errors.Is(err, ErrPoolDraining) {
		t.Fatalf("enqueue error = %v, want ErrPoolDraining", err)
	}
	if got := pool.QueueDepth(); got != 0 {
		t.Fatalf("queue depth = %d, want 0", got)
	}
}
