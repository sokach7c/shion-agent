package policy

import (
	"context"
	"time"

	"golang.org/x/time/rate"
)

// Bound the billing multiplication even when the connection has no rate cap.
const maxChargeChunk = 4 << 20

type speedLimits struct {
	up, down *rate.Limiter
	burst    int
	changed  chan struct{}
}

func newSpeedLimits(speed int64) *speedLimits {
	if speed == 0 {
		return nil
	}
	// 50 ms of data, capped to avoid a large initial burst at high speeds.
	burst := int(min(max(speed/20, 1), maxChargeChunk))
	return &speedLimits{up: rate.NewLimiter(rate.Limit(speed), burst), down: rate.NewLimiter(rate.Limit(speed), burst), burst: burst, changed: make(chan struct{})}
}

// Reserve explicitly so policy changes interrupt queued waits without spawning
// a goroutine or allocating a cancellation context for every packet.
func (l *speedLimits) wait(ctx context.Context, n int, uplink bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	bucket := l.down
	if uplink {
		bucket = l.up
	}
	now := time.Now()
	reservation := bucket.ReserveN(now, n)
	delay := reservation.DelayFrom(now)
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		reservation.Cancel()
		return ctx.Err()
	case <-l.changed:
		// The caller checks the epoch under the account lock before billing.
	case <-timer.C:
	}
	return nil
}
