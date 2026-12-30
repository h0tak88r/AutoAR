package brain

import (
	"cmp"
	"context"
	"errors"
	"math/rand/v2"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// An Unlimited plan of OpenScale bills no call, but it answers only a few at once (8) and takes
// 100 requests a minute. Above that it says HTTP 429, which is over in a moment: a call waits
// for it instead of going to a provider that costs money.

const (
	planKeyPrefix = "sk-openscale-plan-"
	planBusyCode  = "plan_slots_busy"
)

// Changed by tests.
var (
	planSlots = make(chan struct{}, 4) // AutoAR's own calls to plans at once; the other slots are the hunts'
	planWait  = 5 * time.Minute        // how long one call waits for a slot
	planAgain = 3 * time.Second        // between two tries, about
)

var errPlanSlots = errors.New("the plan is busy with AutoAR's other calls")

func isPlanKey(key string) bool { return strings.HasPrefix(key, planKeyPrefix) }

// UnlimitedPlan reports whether the key for the next call is one of an OpenScale plan.
func (p Provider) UnlimitedPlan() bool { return p.ID == "openscale" && isPlanKey(p.Key()) }

// PlanWait is one call's wait for a free slot of an OpenScale plan.
type PlanWait struct {
	Again time.Duration // about how long between two tries
	Until time.Time
	asked int
}

// Next is called when the plan of key was busy. It returns the key to go on with: that of
// another plan at once, else the same one after a while. When the time is over it is a key
// without a plan, or "" when p has none. No key rests for this: the other calls stay with the
// plan. The error is that of ctx.
func (w *PlanWait) Next(ctx context.Context, p Provider, key string, retryAfter time.Duration) (string, error) {
	plans := slices.DeleteFunc(p.Keys(), func(k string) bool {
		_, rests := p.Resting(k)
		return !isPlanKey(k) || rests && k != key
	})
	if p.key != "" || !slices.Contains(plans, key) {
		plans = []string{key}
	}
	next := plans[(slices.Index(plans, key)+1)%len(plans)]
	if w.asked++; w.asked%len(plans) != 0 {
		return next, nil
	}
	wait := AskAgainIn(w.Again, w.asked/len(plans)-1, retryAfter)
	if time.Now().Add(wait).After(w.Until) {
		return p.keyWithoutPlan(), nil
	}
	return next, sleep(ctx, wait)
}

// keyWithoutPlan is the first other key that does not rest.
func (p Provider) keyWithoutPlan() string {
	if p.key != "" {
		return ""
	}
	for _, k := range p.Keys() {
		if _, rests := p.Resting(k); !rests && !isPlanKey(k) {
			return k
		}
	}
	return ""
}

// AskAgainIn is the pause after try n (from 0) of a call that waits for a provider: again, and
// up to three times that later on, because the tries count for the limit of a minute too.
// retryAfter is what the provider said, 0 for nothing.
func AskAgainIn(again time.Duration, n int, retryAfter time.Duration) time.Duration {
	wait := max(min(again+again*time.Duration(n)/3, 3*again), min(retryAfter, 10*again))
	return wait + rand.N(wait/4+1) // so that calls which wait together do not ask together
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// planWaitEnd is until when a call with ctx waits for a slot. Half of the caller's time is
// left for the answer.
func planWaitEnd(ctx context.Context) time.Time {
	now := time.Now()
	wait := planWait
	if end, ok := ctx.Deadline(); ok {
		wait = min(wait, end.Sub(now)/2)
	}
	return now.Add(wait)
}

// takePlanSlot waits for one of AutoAR's own places in the plan. The caller gives it back.
func takePlanSlot(ctx context.Context, until time.Time) error {
	select {
	case planSlots <- struct{}{}:
		return nil
	default:
	}
	t := time.NewTimer(time.Until(until))
	defer t.Stop()
	select {
	case planSlots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return errPlanSlots
	}
}

// RetryAfter reads the header, a number of seconds or a date. Zero: none.
func RetryAfter(h http.Header) time.Duration {
	v := h.Get("Retry-After")
	if s, err := strconv.ParseFloat(v, 64); err == nil {
		return time.Duration(min(max(s, 0), 1e6) * float64(time.Second))
	}
	at, err := http.ParseTime(v)
	if err != nil {
		return 0
	}
	return max(time.Until(at), 0)
}

// planBusy reads an error reply of the plan of key as "ask again in a moment", and when.
func (p Provider) planBusy(key string, status int, err error) (retryAfter time.Duration, busy bool) {
	var e statusErr
	busy = status == http.StatusTooManyRequests && p.WithKey(key).UnlimitedPlan() && errors.As(err, &e) && !e.billing
	return e.retryAfter, busy
}

// answerTime is how long one answer may take.
func (p Provider) answerTime(opt Options) time.Duration {
	return cmp.Or(max(opt.Timeout, 0), p.timeout, DefaultTimeout)
}
