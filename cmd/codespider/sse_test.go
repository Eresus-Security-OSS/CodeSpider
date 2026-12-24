package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Eresus-Security-OSS/CodeSpider/internal/events"
)

type sseTestWriter struct {
	header  http.Header
	body    bytes.Buffer
	mu      sync.Mutex
	flush   func(int)
	flushes int
}

func newSSETestWriter(flush func(int)) *sseTestWriter {
	return &sseTestWriter{header: make(http.Header), flush: flush}
}

func (w *sseTestWriter) Header() http.Header { return w.header }

func (w *sseTestWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.body.Write(p)
}

func (w *sseTestWriter) WriteHeader(int) {}

func (w *sseTestWriter) Flush() {
	w.mu.Lock()
	w.flushes++
	n := w.flushes
	w.mu.Unlock()
	if w.flush != nil {
		w.flush(n)
	}
}

func (w *sseTestWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.body.String()
}

func TestServeSSEWritesInjectedKeepalive(t *testing.T) {
	broker := events.NewBroker(1)
	ctx, cancel := context.WithCancel(context.Background())
	writer := newSSETestWriter(func(flush int) {
		if flush == 2 {
			cancel()
		}
	})
	heartbeats := make(chan time.Time, 1)
	heartbeats <- time.Unix(1, 0)
	req := httptest.NewRequest("GET", "/events", nil).WithContext(ctx)

	serveSSEWithHeartbeat(writer, req, broker, heartbeats)

	if got := writer.String(); !strings.Contains(got, ": keep-alive\n\n") {
		t.Fatalf("keepalive comment missing from stream: %q", got)
	}
}
func TestServeSSEDeliversEventPublishedDuringInitialFlush(t *testing.T) {
	broker := events.NewBroker(10)
	broker.Publish(events.Event{Type: "existing", Message: "replayed"})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	delivered := make(chan struct{})
	writer := newSSETestWriter(func(flush int) {
		switch flush {
		case 1:
			broker.Publish(events.Event{Type: "live", Message: "published during flush"})
		case 2:
			close(delivered)
		}
	})
	req := httptest.NewRequest("GET", "/events", nil).WithContext(ctx)
	done := make(chan struct{})
	go func() {
		serveSSE(writer, req, broker)
		close(done)
	}()

	select {
	case <-delivered:
	case <-done:
		t.Fatal("SSE handler stopped before delivering event emitted during initial flush")
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for event emitted during initial flush")
	}
	cancel()
	<-done

	body := writer.String()
	if !strings.Contains(body, `"type":"existing"`) {
		t.Fatalf("replay history missing from stream: %q", body)
	}
	if !strings.Contains(body, `"type":"live"`) {
		t.Fatalf("event published during initial flush missing from stream: %q", body)
	}
}
