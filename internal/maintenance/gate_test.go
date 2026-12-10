package maintenance

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

func TestGateSerializesAndBlocksAfterRestart(t *testing.T) {
	var gate Gate
	var active atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			_ = gate.Run(func() error {
				if active.Add(1) != 1 {
					t.Error("concurrent maintenance")
				}
				active.Add(-1)
				return nil
			})
		})
	}
	wg.Wait()
	if err := gate.Run(func() error { gate.RequestRestart(); return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := gate.Acquire(); !errors.Is(err, ErrRestartPending) {
		t.Fatal(err)
	}
	if !gate.TryLock() {
		t.Fatal("idempotent retry unavailable")
	}
	gate.Unlock()
}
