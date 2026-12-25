package events

import (
	"context"
	"testing"
	"time"
)

func TestCanceledSubscriptionDoesNotReplayHistory(t *testing.T) {
	b := NewBroker(1)
	b.Publish(Event{Type: "prior"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	history, ch := b.SubscribeWithHistory(ctx)
	if len(history) != 0 {
		t.Fatalf("canceled subscriber received history: %v", history)
	}
	select {
	case _, open := <-ch:
		if open {
			t.Fatal("canceled subscriber received an event")
		}
	default:
		t.Fatal("canceled subscriber must already be closed")
	}
}

func TestBrokerPublishRecentAndSubscribe(t *testing.T) {
	b := NewBroker(3)
	b.Publish(Event{Type: "run_started", PRKey: "acme/api#1", Message: "started"})
	b.Publish(Event{Type: "step", PRKey: "acme/api#1", Message: "step 1"})
	b.Publish(Event{Type: "tool_call", PRKey: "acme/api#1", Tool: "get_pr_diff", Message: "called"})
	b.Publish(Event{Type: "run_finished", PRKey: "acme/api#1", Message: "done"})

	recent := b.Recent()
	if len(recent) != 3 {
		t.Fatalf("expected history capped at 3, got %d", len(recent))
	}
	if recent[0].Type != "step" || recent[2].Type != "run_finished" {
		t.Fatalf("unexpected history order: %+v", recent)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := b.Subscribe(ctx)

	b.Publish(Event{Type: "blue_team", PRKey: "acme/api#1", Message: "verified"})
	select {
	case ev := <-ch:
		if ev.Type != "blue_team" {
			t.Fatalf("unexpected event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for event")
	}

	cancel()
	// Channel should close on context cancellation
	select {
	case _, ok := <-ch:
		if ok {
			t.Fatal("expected channel to close after cancel")
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for subscriber close")
	}

	for i := 0; i < 20; i++ {
		b.Publish(Event{Type: "step", Message: "burst"})
	}
	if cap(b.history) != 3 {
		t.Fatalf("expected bounded history backing capacity 3, got %d", cap(b.history))
	}
}

func TestBrokerRingWraparoundSnapshotAndSubscribers(t *testing.T) {
	b := NewBroker(2)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := b.Subscribe(ctx)

	for _, typ := range []string{"first", "second", "third"} {
		b.Publish(Event{Type: typ, Message: typ})
	}

	recent := b.Recent()
	if len(recent) != 2 || recent[0].Type != "second" || recent[1].Type != "third" {
		t.Fatalf("unexpected chronological history after wraparound: %+v", recent)
	}

	recent[0].Type = "mutated"
	recent[0].Message = "mutated"
	again := b.Recent()
	if again[0].Type != "second" || again[0].Message != "second" {
		t.Fatalf("snapshot mutation changed broker history: %+v", again)
	}

	for _, want := range []string{"first", "second", "third"} {
		select {
		case got := <-ch:
			if got.Type != want {
				t.Fatalf("subscriber received %q, want %q", got.Type, want)
			}
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for subscriber event %q", want)
		}
	}
}
