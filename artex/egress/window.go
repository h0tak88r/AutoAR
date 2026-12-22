package egress

import (
	"context"
	"fmt"
	"math"
	"sync"
	"time"
)

// Window keeps a rate that holds for a whole hunt, whatever the host: in no span of
// one second (longer below one request a second) more requests than allowed go out.
type Window struct {
	rate float64
	span time.Duration

	mu      sync.Mutex
	sent    []time.Time // of the last requests, oldest first
	max     int
	waiting int
}

// windowSlack makes the span a little longer than asked for: requests do not reach the
// target as evenly as they leave, and programs often write "below" a rate.
const windowSlack = 1.05

// NewWindow allows perSecond requests a second.
func NewWindow(perSecond float64) *Window {
	n := math.Max(1, math.Floor(perSecond))
	return &Window{rate: perSecond, max: int(n), span: time.Duration(n / perSecond * windowSlack * float64(time.Second))}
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
