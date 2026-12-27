package secret

import (
	"sync"
	"testing"
)

func TestHashRunsOneAtATime(t *testing.T) {
	if MaxConcurrent != 1 {
		t.Fatalf("MaxConcurrent is %d: two 64 MiB runs at once pass the memory target", MaxConcurrent)
	}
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
	if p := peak(); p != 1 {
		t.Fatalf("peak concurrency %d, limit %d", p, MaxConcurrent)
	}
}

func TestRunsCountsArgon2idWork(t *testing.T) {
	before := Runs()
	h := Hash([]byte("value"))
	Verify([]byte("value"), h)
	TokenHash("token")
	SignupCodeHash("code")
	if n := Runs() - before; n != 2 {
		t.Fatalf("counted %d Argon2id runs, want 2", n)
	}
}
