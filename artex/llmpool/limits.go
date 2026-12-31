package llmpool

import (
	"context"
	"iter"
	"sync"

	"github.com/Autumn-27/norma/llm"
)

// MaxProfileInFlight is the upper bound accepted for an opt-in per-profile
// simultaneous call cap.
const MaxProfileInFlight = 64

// ProfileLimits optionally caps concurrent calls per profile within one server
// process. Keep one per server, outside the provider cache, so replacing a
// client cannot double its allowance. The zero value (max == 0) is unlimited.
type ProfileLimits struct {
	max   int
	slots sync.Map // profile ID -> chan struct{}
}

// NewProfileLimits configures an opt-in fixed ceiling of 1..MaxProfileInFlight
// simultaneous calls per profile. Values <= 0 or > MaxProfileInFlight disable
// the cap (unlimited).
func NewProfileLimits(maxInFlight int) ProfileLimits {
	if maxInFlight < 1 || maxInFlight > MaxProfileInFlight {
		return ProfileLimits{}
	}
	return ProfileLimits{max: maxInFlight}
}

// Max returns the configured per-profile concurrency ceiling, or 0 when unlimited.
func (l *ProfileLimits) Max() int {
	if l == nil || l.max < 1 || l.max > MaxProfileInFlight {
		return 0
	}
	return l.max
}

// Wrap shares a single allowance across streams and non-streaming calls, even
// when different clients for the same profile are still in use. When unlimited
// (max == 0), Wrap returns inner unchanged.
func (l *ProfileLimits) Wrap(id int64, inner llm.Provider) llm.Provider {
	if l == nil || inner == nil || l.max < 1 || l.max > MaxProfileInFlight {
		return inner
	}
	slots, _ := l.slots.LoadOrStore(id, make(chan struct{}, l.max))
	return &limitedProvider{inner: inner, slots: slots.(chan struct{})}
}

type limitedProvider struct {
	inner llm.Provider
	slots chan struct{}
}

func (p *limitedProvider) acquire(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case p.slots <- struct{}{}:
		// Both cases may be ready when the caller cancels.
		if err := ctx.Err(); err != nil {
			p.release()
			return err
		}
		return nil
	}
}

func (p *limitedProvider) release() { <-p.slots }

func (p *limitedProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if err := p.acquire(ctx); err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	defer p.release()
	return p.inner.Complete(ctx, req)
}

func (p *limitedProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		// An unused iterator must not reserve capacity or start a provider call.
		if err := p.acquire(ctx); err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		defer p.release()
		p.inner.Stream(ctx, req)(yield)
	}
}
