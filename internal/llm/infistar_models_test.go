package llm

import (
	"context"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const fixtureInfistarCatalog = `{"object":"list","data":[{"id":"route/Exact:Cased","owned_by":"fixture","capabilities":["unverified"]},{"id":" route/alias "}]}`

func verifyInfistarModelsRequest(t *testing.T, r *http.Request) {
	t.Helper()
	if r.Method != http.MethodGet || r.URL.Path != "/v1/models" || r.URL.RawQuery != "" ||
		r.Header.Get("Authorization") != "Bearer "+fixtureInfistarKey || r.Header.Get("Accept") != "application/json" || r.ContentLength != 0 {
		t.Errorf("unexpected catalog request: %s %s", r.Method, r.URL)
	}
}

type catalogWaitContext struct {
	context.Context
	waiting chan struct{}
	once    sync.Once
}

func (c *catalogWaitContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

func TestInfistarModelDiscoverySharesFlightWithoutSharingCallerCancellation(t *testing.T) {
	arrived, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	var attempts atomic.Int32
	client := newInfistarFixtureClient(t, 2*time.Second, InfistarOptions{}, func(w http.ResponseWriter, r *http.Request) {
		verifyInfistarModelsRequest(t, r)
		if attempts.Add(1) == 1 {
			close(arrived)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			_, _ = io.WriteString(w, fixtureInfistarCatalog)
			return
		}
		_, _ = io.WriteString(w, `{"data":[{"id":"another"}]}`)
	})
	defer releaseOnce.Do(func() { close(release) })
	firstCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := make(chan error, 1)
	go func() {
		_, err := client.Models(firstCtx)
		first <- err
	}()
	awaitInfistarSignal(t, arrived)
	copyClient := client.WithModel("other")
	secondCtx := &catalogWaitContext{Context: context.Background(), waiting: make(chan struct{})}
	type discovery struct {
		models []string
		err    error
	}
	second := make(chan discovery, 1)
	go func() {
		models, err := copyClient.Models(secondCtx)
		second <- discovery{models, err}
	}()
	awaitInfistarSignal(t, secondCtx.waiting)
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatalf("initiating waiter cancellation failed: %v", err)
	}
	releaseOnce.Do(func() { close(release) })
	want := []string{"route/Exact:Cased", " route/alias "}
	got := <-second
	if got.err != nil || !reflect.DeepEqual(got.models, want) || attempts.Load() != 1 {
		t.Fatalf("shared discovery returned %v (%v), attempts=%d", got.models, got.err, attempts.Load())
	}
	got.models[0] = "changed"
	cached, err := client.Models(context.Background())
	if err != nil || !reflect.DeepEqual(cached, want) || attempts.Load() != 1 {
		t.Fatalf("cached discovery mutated or sent another request: %v (%v), attempts=%d", cached, err, attempts.Load())
	}
	client.infistar.mu.Lock()
	client.infistar.expires = time.Now().Add(-time.Second)
	client.infistar.mu.Unlock()
	refreshed, err := copyClient.Models(context.Background())
	if err != nil || !reflect.DeepEqual(refreshed, []string{"another"}) || attempts.Load() != 2 {
		t.Fatalf("expired discovery returned %v (%v), attempts=%d", refreshed, err, attempts.Load())
	}
}

func TestInfistarModelDiscoveryCancelsAbandonedFlightAndDoesNotCacheErrors(t *testing.T) {
	arrived, cancelled := make(chan struct{}), make(chan struct{})
	var attempts atomic.Int32
	client := newInfistarFixtureClient(t, 2*time.Second, InfistarOptions{}, func(w http.ResponseWriter, r *http.Request) {
		verifyInfistarModelsRequest(t, r)
		switch attempts.Add(1) {
		case 1:
			close(arrived)
			<-r.Context().Done()
			close(cancelled)
		case 2:
			_, _ = io.WriteString(w, `{"data":[{"id":"`+fixtureInfistarKey+`"}]}`)
		case 3:
			_, _ = io.WriteString(w, `{"data":[{"id":"unprintable\u001b[2J"}]}`)
		case 4:
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, fixtureInfistarKey)
		default:
			_, _ = io.WriteString(w, `{"data":[]}`)
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := client.Models(ctx)
		done <- err
	}()
	awaitInfistarSignal(t, arrived)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected abandon cancellation: %v", err)
	}
	awaitInfistarSignal(t, cancelled)
	if models, err := client.Models(context.Background()); models != nil || !errors.Is(err, errInfistarCredential) {
		t.Fatal("reflected credential escaped catalog metadata")
	}
	if models, err := client.Models(context.Background()); models != nil || !errors.Is(err, errInfistarModel) {
		t.Fatal("unprintable model escaped catalog metadata")
	}
	if models, err := client.Models(context.Background()); models != nil || err == nil || strings.Contains(err.Error(), fixtureInfistarKey) {
		t.Fatal("upstream catalog error was not sanitized")
	} else {
		var status *InfistarHTTPError
		if !errors.As(err, &status) || status.StatusCode != http.StatusForbidden {
			t.Fatalf("wrong catalog error classification: %v", err)
		}
	}
	for range 2 {
		if models, err := client.Models(context.Background()); err != nil || models == nil || len(models) != 0 {
			t.Fatalf("valid empty catalog was not returned: %v (%v)", models, err)
		}
	}
	if _, err := client.Models(ctx); !errors.Is(err, context.Canceled) || attempts.Load() != 5 {
		t.Fatalf("empty catalog was not cached or ignored caller cancellation: %v, attempts=%d", err, attempts.Load())
	}
}
