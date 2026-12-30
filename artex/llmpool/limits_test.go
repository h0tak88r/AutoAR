package llmpool

import (
	"context"
	"errors"
	"iter"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/Autumn-27/norma/llm"
)

type limitProbe struct {
	calls atomic.Int32
	hold  <-chan struct{}
	err   error
}

func (p *limitProbe) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls.Add(1)
	if p.hold != nil {
		<-p.hold
	}
	return llm.Message{}, "stop", llm.Usage{}, p.err
}

func (p *limitProbe) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.calls.Add(1)
	return func(yield func(llm.StreamEvent, error) bool) {
		if p.err != nil {
			yield(llm.StreamEvent{}, p.err)
			return
		}
		if yield(llm.StreamEvent{Type: llm.SETextDelta}, nil) {
			yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
		}
	}
}

func TestProfileLimitsUnlimitedByDefault(t *testing.T) {
	cases := []struct {
		name  string
		build func() ProfileLimits
	}{
		{"zero value", func() ProfileLimits { return ProfileLimits{} }},
		{"explicit zero", func() ProfileLimits { return NewProfileLimits(0) }},
		{"negative", func() ProfileLimits { return NewProfileLimits(-1) }},
		{"above max", func() ProfileLimits { return NewProfileLimits(MaxProfileInFlight + 1) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				limits := tc.build()
				if got := limits.Max(); got != 0 {
					t.Fatalf("Max() = %d, want 0 (unlimited)", got)
				}
				hold := make(chan struct{})
				probe := &limitProbe{hold: hold}
				wrapped := limits.Wrap(1, probe)
				if wrapped != probe {
					t.Fatal("unlimited ProfileLimits.Wrap must return inner provider unchanged")
				}
				const concurrency = 8
				for range concurrency {
					go func() {
						p := limits.Wrap(1, probe)
						if _, _, _, err := p.Complete(t.Context(), llm.CompletionRequest{}); err != nil {
							t.Error(err)
						}
					}()
				}
				synctest.Wait()
				if got := int(probe.calls.Load()); got != concurrency {
					t.Errorf("unlimited admitted %d concurrent calls, want %d", got, concurrency)
				}
				close(hold)
				synctest.Wait()
			})
		})
	}
}

func TestProfileLimitsCeiling(t *testing.T) {
	for _, tc := range []struct{ limit, want int }{{1, 1}, {2, 2}, {3, 3}, {MaxProfileInFlight, MaxProfileInFlight}} {
		synctest.Test(t, func(t *testing.T) {
			limits := NewProfileLimits(tc.limit)
			if got := limits.Max(); got != tc.want {
				t.Fatalf("Max() = %d, want %d", got, tc.want)
			}
			hold := make(chan struct{})
			probe := &limitProbe{hold: hold}
			for range tc.want + 3 {
				go func() {
					p := limits.Wrap(1, probe)
					if _, _, _, err := p.Complete(t.Context(), llm.CompletionRequest{}); err != nil {
						t.Error(err)
					}
				}()
			}
			synctest.Wait()
			if got := int(probe.calls.Load()); got != tc.want {
				t.Errorf("limit %d admitted %d concurrent calls, want %d", tc.limit, got, tc.want)
			}
			close(hold)
			synctest.Wait()
			if int(probe.calls.Load()) != tc.want+3 {
				t.Error("queued calls did not finish")
			}
		})
	}
}

func TestProfileLimitsStreamHeldAcrossClientReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		limits := NewProfileLimits(1)
		first, next, other := &limitProbe{}, &limitProbe{}, &limitProbe{}
		stream := limits.Wrap(1, first).Stream(t.Context(), llm.CompletionRequest{})
		if first.calls.Load() != 0 {
			t.Fatal("unused stream started the provider")
		}
		// Merely constructing the stream leaves the profile's only slot free.
		if _, _, _, err := limits.Wrap(1, &limitProbe{}).Complete(t.Context(), llm.CompletionRequest{}); err != nil {
			t.Fatal(err)
		}
		stop := make(chan struct{})
		go func() {
			for range stream {
				<-stop
				break // consumer abandons the stream before message_stop
			}
		}()
		synctest.Wait()
		if first.calls.Load() != 1 {
			t.Fatal("stream never reached provider")
		}
		go limits.Wrap(1, next).Complete(t.Context(), llm.CompletionRequest{})
		go limits.Wrap(2, other).Complete(t.Context(), llm.CompletionRequest{})
		synctest.Wait()
		if next.calls.Load() != 0 || other.calls.Load() != 1 {
			t.Error("active stream must block only the replacement for its own profile")
		}
		close(stop)
		synctest.Wait()
		if next.calls.Load() != 1 {
			t.Error("early consumer exit did not release capacity")
		}
	})
}

func TestProfileLimitsCancelledWaiters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		limits := NewProfileLimits(1)
		hold := make(chan struct{})
		probe := &limitProbe{hold: hold}
		p := limits.Wrap(1, probe)
		go p.Complete(t.Context(), llm.CompletionRequest{})
		synctest.Wait()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		results := make(chan error, 2)
		go func() {
			_, _, _, err := p.Complete(ctx, llm.CompletionRequest{})
			results <- err
		}()
		go func() {
			for _, err := range p.Stream(ctx, llm.CompletionRequest{}) {
				results <- err
			}
		}()
		synctest.Wait()
		if len(results) != 0 || probe.calls.Load() != 1 {
			t.Error("waiters should be blocked before cancellation")
		}
		cancel()
		synctest.Wait()
		if len(results) != 2 || <-results != context.Canceled || <-results != context.Canceled {
			t.Error("both waiters must return cancellation without waiting for capacity")
		}
		close(hold)
		synctest.Wait()
		if _, _, _, err := p.Complete(ctx, llm.CompletionRequest{}); err != context.Canceled || probe.calls.Load() != 1 {
			t.Error("cancelled call reached provider")
		}
		if _, _, _, err := p.Complete(t.Context(), llm.CompletionRequest{}); err != nil || probe.calls.Load() != 2 {
			t.Error("cancelled call leaked capacity")
		}
	})
}

func TestProfileLimitsReleaseOnReturn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		limits := NewProfileLimits(1)
		for _, want := range []error{errors.New("provider error"), nil} {
			p := limits.Wrap(1, &limitProbe{err: want})
			if _, _, _, err := p.Complete(t.Context(), llm.CompletionRequest{}); err != want {
				t.Fatalf("complete error = %v, want %v", err, want)
			}
			var last error
			for _, err := range p.Stream(t.Context(), llm.CompletionRequest{}) {
				last = err
			}
			if last != want {
				t.Fatalf("stream error = %v, want %v", last, want)
			}
		}
		if _, stop, _, err := limits.Wrap(1, &limitProbe{}).Complete(t.Context(), llm.CompletionRequest{}); err != nil || stop != "stop" {
			t.Errorf("final completion returned %q, %v", stop, err)
		}
	})
}
