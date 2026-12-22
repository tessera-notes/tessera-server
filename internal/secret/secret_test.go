package secret

import (
	"sync"
	"testing"
)

func TestHashRunsAtMostTwoAtATime(t *testing.T) {
	resetPeak()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h := Hash([]byte("value"))
			if !Verify([]byte("value"), h) {
				t.Error("verify failed")
			}
		}()
	}
	wg.Wait()
	if p := peak(); p > MaxConcurrent || p < 1 {
		t.Fatalf("peak concurrency %d, limit %d", p, MaxConcurrent)
	}
}
