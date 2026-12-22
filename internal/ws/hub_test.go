package ws

import (
	"testing"
	"time"
)

func TestHubDeliversToSubscribers(t *testing.T) {
	h := NewHub()
	a := h.Subscribe([]string{"v1"})
	b := h.Subscribe([]string{"v2"})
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
	s := h.Subscribe([]string{"v1"})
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
