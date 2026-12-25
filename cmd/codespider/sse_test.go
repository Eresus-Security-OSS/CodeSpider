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
	header   http.Header
	body     bytes.Buffer
	mu       sync.Mutex
	flush    func(int)
	flushes  int
	writeErr error
	status   int
}

func newSSETestWriter(flush func(int)) *sseTestWriter {
	return &sseTestWriter{header: make(http.Header), flush: flush}
}

func (w *sseTestWriter) Header() http.Header { return w.header }

func (w *sseTestWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.writeErr != nil {
		return 0, w.writeErr
	}
	return w.body.Write(p)
}

func (w *sseTestWriter) WriteHeader(status int) { w.status = status }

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

type deadlineSSEWriter struct {
	*sseTestWriter
	deadline  time.Time
	err       error
	deadlines []time.Time
	flushErr  error
	flushedAt []time.Time
}

func (w *deadlineSSEWriter) SetWriteDeadline(deadline time.Time) error {
	w.deadline = deadline
	w.deadlines = append(w.deadlines, deadline)
	return w.err
}

func (w *deadlineSSEWriter) FlushError() error {
	w.flushedAt = append(w.flushedAt, w.deadline)
	return w.flushErr
}

func TestServeSSERequiresGETAndDisablesBuffering(t *testing.T) {
	writer := newSSETestWriter(nil)
	req := httptest.NewRequest(http.MethodHead, "/events", nil)

	serveSSEWithHeartbeat(writer, req, events.NewBroker(1), make(chan time.Time))

	if writer.status != http.StatusMethodNotAllowed || writer.header.Get("Allow") != http.MethodGet {
		t.Fatalf("HEAD should be rejected with Allow: GET; status=%d headers=%v", writer.status, writer.header)
	}

	writer = newSSETestWriter(nil)
	req = httptest.NewRequest(http.MethodGet, "/events?once=1", nil)
	serveSSEWithHeartbeat(writer, req, events.NewBroker(1), make(chan time.Time))
	if writer.header.Get("Content-Type") != "text/event-stream" ||
		writer.header.Get("Cache-Control") != "no-cache, no-transform" ||
		writer.header.Get("X-Accel-Buffering") != "no" {
		t.Fatalf("SSE transport headers missing: %v", writer.header)
	}
}
func TestServeSSEPRKeyFilterCoversReplayAndLive(t *testing.T) {
	broker := events.NewBroker(4)
	broker.Publish(events.Event{PRKey: "repo#7", Type: "replay-match", Message: "keep"})
	broker.Publish(events.Event{PRKey: "repo#8", Type: "replay-other", Message: "drop"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	writer := newSSETestWriter(func(flush int) {
		switch flush {
		case 1:
			broker.Publish(events.Event{PRKey: "repo#7", Type: "live-match", Message: "keep"})
			broker.Publish(events.Event{PRKey: "repo#70", Type: "live-prefix", Message: "drop"})
		case 2:
			cancel()
		}
	})
	req := httptest.NewRequest("GET", "/events?pr_key=repo%237", nil).WithContext(ctx)
	done := make(chan struct{})
	go func() {
		serveSSEWithHeartbeat(writer, req, broker, make(chan time.Time))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		cancel()
		<-done
		t.Fatal("timed out waiting for filtered live events")
	}
	body := writer.String()
	if !strings.Contains(body, `"type":"replay-match"`) || !strings.Contains(body, `"type":"live-match"`) {
		t.Fatalf("matching replay/live events missing: %q", body)
	}
	for _, excluded := range []string{`"type":"replay-other"`, `"type":"live-prefix"`} {
		if strings.Contains(body, excluded) {
			t.Fatalf("nonmatching PR event leaked: %q", body)
		}
	}
}

func TestServeSSESnapshotFlushesOnlyUnderDeadline(t *testing.T) {
	broker := events.NewBroker(1)
	broker.Publish(events.Event{PRKey: "repo#7", Type: "snapshot"})
	for _, url := range []string{"/events?once=1", "/events?once=1&pr_key=other"} {
		writer := &deadlineSSEWriter{sseTestWriter: newSSETestWriter(nil)}
		req := httptest.NewRequest(http.MethodGet, url, nil)
		serveSSEWithHeartbeat(writer, req, broker, nil)
		if len(writer.deadlines) != 2 || writer.deadlines[0].IsZero() || !writer.deadlines[1].IsZero() {
			t.Fatalf("%s: expected one bounded flush, got deadlines %v", url, writer.deadlines)
		}
		if writer.flushes != 0 {
			t.Fatalf("%s: unexpected unbounded flush: %d", url, writer.flushes)
		}
	}
}

func TestServeSSEOncePRKeyFilterIsExact(t *testing.T) {
	broker := events.NewBroker(3)
	broker.Publish(events.Event{PRKey: "repo#7", Type: "match"})
	broker.Publish(events.Event{PRKey: "repo#70", Type: "prefix"})
	writer := newSSETestWriter(nil)
	req := httptest.NewRequest("GET", "/events?once=1&pr_key=repo%237", nil)

	serveSSEWithHeartbeat(writer, req, broker, make(chan time.Time))

	body := writer.String()
	if !strings.Contains(body, `"type":"match"`) || strings.Contains(body, `"type":"prefix"`) {
		t.Fatalf("once snapshot did not apply exact PR-key filter: %q", body)
	}
}
func TestServeSSEBoundsNetworkWrites(t *testing.T) {
	broker := events.NewBroker(1)
	broker.Publish(events.Event{Type: "snapshot", Message: "one"})
	writer := &deadlineSSEWriter{sseTestWriter: newSSETestWriter(nil)}
	req := httptest.NewRequest("GET", "/events?once=1", nil)

	serveSSEWithHeartbeat(writer, req, broker, make(chan time.Time))

	if len(writer.deadlines) != 2 || writer.deadlines[0].Before(time.Now()) ||
		writer.deadlines[0].After(time.Now().Add(sseWriteTimeout)) || !writer.deadlines[1].IsZero() {
		t.Fatalf("frame deadline should be bounded during write/flush and cleared afterwards: %v", writer.deadlines)
	}
	if len(writer.flushedAt) != 1 || writer.flushedAt[0] != writer.deadlines[0] {
		t.Fatalf("frame was not flushed under its deadline: %v", writer.flushedAt)
	}
	if !strings.Contains(writer.String(), `"type":"snapshot"`) {
		t.Fatalf("snapshot event not written: %q", writer.String())
	}
}

func TestServeSSEStopsAfterFlushFailure(t *testing.T) {
	broker := events.NewBroker(1)
	broker.Publish(events.Event{Type: "snapshot", Message: "one"})
	writer := &deadlineSSEWriter{
		sseTestWriter: newSSETestWriter(nil),
		flushErr:      context.Canceled,
	}
	req := httptest.NewRequest(http.MethodGet, "/events?once=1", nil)

	serveSSEWithHeartbeat(writer, req, broker, make(chan time.Time))

	if !strings.Contains(writer.String(), `"type":"snapshot"`) {
		t.Fatalf("frame write missing: %q", writer.String())
	}
	if len(writer.deadlines) != 2 || !writer.deadlines[1].IsZero() {
		t.Fatalf("deadline was not cleared after flush failure: %v", writer.deadlines)
	}
}

func TestServeSSEStopsWhenSettingWriteDeadlineFails(t *testing.T) {
	broker := events.NewBroker(1)
	broker.Publish(events.Event{Type: "snapshot", Message: "one"})
	writer := &deadlineSSEWriter{sseTestWriter: newSSETestWriter(nil), err: context.Canceled}
	req := httptest.NewRequest("GET", "/events?once=1", nil)

	serveSSEWithHeartbeat(writer, req, broker, make(chan time.Time))

	if got := writer.String(); got != "" {
		t.Fatalf("event was written after setting deadline failed: %q", got)
	}
}
func TestServeSSEStopsAfterReplayWriteFailure(t *testing.T) {
	broker := events.NewBroker(1)
	broker.Publish(events.Event{Type: "replay", Message: "will fail"})
	writer := newSSETestWriter(nil)
	writer.writeErr = context.Canceled
	req := httptest.NewRequest("GET", "/events", nil)

	serveSSEWithHeartbeat(writer, req, broker, make(chan time.Time))

	if got := writer.String(); got != "" {
		t.Fatalf("stream continued after failed replay write: %q", got)
	}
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
