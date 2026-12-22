package egress

import (
	"context"
	"fmt"
	"math"
	"sync"
	"time"
)

// Window keeps a rate that holds for a whole hunt, whatever the host: no second (longer
// below one request a second) sees more requests than allowed.
type Window struct {
	rate float64
	span time.Duration

	mu      sync.Mutex
	sent    []time.Time // of the last requests, oldest first
	max     int
	waiting int
}

// windowMargin makes the span longer than asked for. A turn is taken before the
// connection is made, which takes one host 5 ms and another 400: without a margin five
// requests arrived within a second that may have three.
const windowMargin = 250 * time.Millisecond

// NewWindow allows perSecond requests a second.
func NewWindow(perSecond float64) *Window {
	n := math.Max(1, math.Floor(perSecond))
	return &Window{rate: perSecond, max: int(n), span: time.Duration(n/perSecond*float64(time.Second)) + windowMargin}
}

// Wait returns when the next request may go out. It fails at once when that is
// further away than limit, and uses up no turn when it fails.
func (w *Window) Wait(ctx context.Context, limit time.Duration) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if time.Duration(float64(w.waiting)/w.rate*float64(time.Second)) > limit {
		return fmt.Errorf("rate limit: too many requests are waiting already. The program allows %g a second for the whole hunt; use one thread and send fewer requests", w.rate)
	}
	w.waiting++
	defer func() { w.waiting-- }()
	for {
		now := time.Now()
		if len(w.sent) < w.max {
			w.sent = append(w.sent, now)
			return nil
		}
		wait := w.span - now.Sub(w.sent[0])
		if wait <= 0 {
			w.sent = append(w.sent[:0], w.sent[1:]...)
			continue
		}
		w.mu.Unlock()
		err := sleep(ctx, wait)
		w.mu.Lock()
		if err != nil {
			return err
		}
	}
}
