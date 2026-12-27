package ws

import (
	"testing"
	"time"
)

func TestHubDeliversToSubscribers(t *testing.T) {
	h := NewHub()
	a := h.Subscribe("u1", []string{"v1"})
	b := h.Subscribe("u2", []string{"v2"})
	defer h.Unsubscribe(a)
	defer h.Unsubscribe(b)
	h.Publish("v1", 7)
	select {
	case n := <-a.C:
		if n.VaultID != "v1" || n.Seq != 7 {
			t.Fatalf("got %+v", n)
		}
	case <-time.After(time.Second):
		t.Fatal("no notice")
	}
	select {
	case n := <-b.C:
		t.Fatalf("v2 subscriber got %+v", n)
	default:
	}
}

func TestHubDoesNotBlockOnSlowSubscriber(t *testing.T) {
	h := NewHub()
	s := h.Subscribe("u1", []string{"v1"})
	defer h.Unsubscribe(s)
	done := make(chan struct{})
	go func() {
		for i := int64(0); i < 1000; i++ {
			h.Publish("v1", i)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("publish blocked")
	}
}

func TestHubDropUser(t *testing.T) {
	h := NewHub()
	a1 := h.Subscribe("a", []string{"v1"})
	a2 := h.Subscribe("a", nil)
	b := h.Subscribe("b", []string{"v1"})
	defer h.Unsubscribe(b)
	h.DropUser("a")
	for _, s := range []*Sub{a1, a2} {
		select {
		case <-s.Dropped:
		default:
			t.Fatal("subscription not dropped")
		}
		// Unsubscribing and adding after a drop are harmless.
		h.Add(s, []string{"v2"})
		h.Unsubscribe(s)
	}
	select {
	case <-b.Dropped:
		t.Fatal("another user's subscription was dropped")
	default:
	}
	h.Publish("v1", 3)
	if len(a1.C) != 0 || len(b.C) != 1 {
		t.Fatalf("after drop: a1 %d, b %d notices", len(a1.C), len(b.C))
	}
	h.DropUser("a")
}

func TestCountSubscribers(t *testing.T) {
	h := NewHub()
	a := h.Subscribe("a", nil)
	h.Subscribe("b", nil)
	if h.Count() != 2 {
		t.Fatalf("count: %d", h.Count())
	}
	h.Unsubscribe(a)
	h.DropUser("b")
	if h.Count() != 0 {
		t.Fatalf("count after leaving: %d", h.Count())
	}
}
