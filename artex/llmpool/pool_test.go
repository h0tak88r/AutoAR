package llmpool

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/llm"
)

// fakeProv is a scripted provider: script[i] is what the i-th call yields —
// some events, then optionally an error.
type fakeProv struct {
	name   string
	calls  int
	events [][]llm.StreamEvent // events emitted before the error, per call
	errs   []error             // error to end each call with (nil = clean finish)
}

// at returns script entry n, repeating the last one once the script runs out, so
// a provider defined as "always succeeds" / "always 402" keeps behaving that way
// across repeated calls.
func at[T any](s []T, n int) (T, bool) {
	var zero T
	if len(s) == 0 {
		return zero, false
	}
	if n >= len(s) {
		n = len(s) - 1
	}
	return s[n], true
}

func (f *fakeProv) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	n := f.calls
	f.calls++
	return func(yield func(llm.StreamEvent, error) bool) {
		if evs, ok := at(f.events, n); ok {
			for _, e := range evs {
				if !yield(e, nil) {
					return
				}
			}
		}
		err, _ := at(f.errs, n)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (f *fakeProv) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range f.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

// ok builds a provider that always succeeds with one text delta.
func okProv(name, text string) *fakeProv {
	return &fakeProv{name: name, events: [][]llm.StreamEvent{{{Type: llm.SETextDelta, Text: text}}}}
}

// failProv builds a provider that fails immediately (before any event) with status.
func failProv(name string, status int) *fakeProv {
	return &fakeProv{name: name, errs: []error{fmt.Errorf("anthropic: status %d: nope", status)}}
}

func member(id int64, name string, rank int, p llm.Provider) *Member {
	return &Member{ID: id, Name: name, Model: "m" + name, Rank: rank, Prov: p}
}

// drain consumes a stream, returning the concatenated text and terminal error.
func drain(seq iter.Seq2[llm.StreamEvent, error]) (string, error) {
	var sb strings.Builder
	for ev, err := range seq {
		if err != nil {
			return sb.String(), err
		}
		if ev.Type == llm.SETextDelta {
			sb.WriteString(ev.Text)
		}
	}
	return sb.String(), nil
}

func TestFailoverOnNoCredit(t *testing.T) {
	a, b := failProv("a", 402), okProv("b", "hello")
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, NewRegistry(nil, nil))

	got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
	if err != nil {
		t.Fatalf("expected failover to succeed, got %v", err)
	}
	if got != "hello" {
		t.Fatalf("text = %q, want %q", got, "hello")
	}
	if a.calls != 1 || b.calls != 1 {
		t.Fatalf("calls: a=%d b=%d, want 1/1", a.calls, b.calls)
	}
}

// A 413 is about this request and this endpoint: the next profile gets the
// request, and the one that refused it stays available for smaller ones.
func TestFailoverOnRequestTooLarge(t *testing.T) {
	a, b := failProv("a", 413), okProv("b", "hello")
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, NewRegistry(nil, nil))

	for i := range 5 {
		got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
		if err != nil || got != "hello" {
			t.Fatalf("stream %d = %q, %v, want the second profile's answer", i+1, got, err)
		}
		msg, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{})
		if err != nil || len(msg.Content) != 1 || msg.Content[0].Text != "hello" {
			t.Fatalf("complete %d = %+v, %v, want the second profile's answer", i+1, msg, err)
		}
	}
	if st := p.health.Get(1); st.Open() || st.Fails != 0 {
		t.Fatalf("state = %+v after 413 answers, want the profile untouched", st)
	}

	// Nor does a 413 clear the failures that the profile already has.
	p.health.Trip(1, "seed", false)
	p.health.Trip(1, "seed", false)
	if _, err := drain(p.Stream(context.Background(), llm.CompletionRequest{})); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{}); err != nil {
		t.Fatal(err)
	}
	if st := p.health.Get(1); st.Open() || st.Fails != 2 {
		t.Fatalf("state = %+v after 413 answers, want the 2 failures from before", st)
	}
}

// When no profile takes the request, the 413 must survive a later failure of
// another kind: it is what makes the harness compact the context and try again.
// A 400 does not fail over by itself, but it must not hide the 413 either.
func TestExhaustedChainKeepsRequestTooLarge(t *testing.T) {
	for _, later := range []int{503, 400} {
		p := New([]*Member{
			member(1, "a", 10, failProv("a", 413)),
			member(2, "b", 5, failProv("b", later)),
		}, NewRegistry(nil, nil))

		_, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
		if !errors.Is(err, ErrExhausted) || !compaction.IsOverflow(err) {
			t.Errorf("413 then %d: stream err = %v, want an exhausted chain that reports the 413", later, err)
		}
		_, _, _, err = p.Complete(context.Background(), llm.CompletionRequest{})
		if !errors.Is(err, ErrExhausted) || !compaction.IsOverflow(err) {
			t.Errorf("413 then %d: complete err = %v, want an exhausted chain that reports the 413", later, err)
		}
	}
}

// A gateway can spell the 413 in any form that statusOf accepts. The harness only
// knows "status 413", so the exhausted chain must report it that way.
func TestExhaustedChainReportsEverySpellingOfRequestTooLarge(t *testing.T) {
	for _, spelling := range []string{"status 413", "HTTP/1.1 413", "status_code=413", "HTTP 413"} {
		cause := fmt.Errorf("gateway: %s Request Entity Too Large", spelling)
		p := New([]*Member{
			member(1, "a", 10, &fakeProv{errs: []error{cause}}),
			member(2, "b", 5, failProv("b", 503)),
		}, NewRegistry(nil, nil))

		_, streamErr := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
		_, _, _, completeErr := p.Complete(context.Background(), llm.CompletionRequest{})
		for api, err := range map[string]error{"stream": streamErr, "complete": completeErr} {
			if !compaction.IsOverflow(err) || statusOf(err) != 413 {
				t.Errorf("%s, %s: err = %v, want a 413 that the harness recognizes", spelling, api, err)
			}
			if !errors.Is(err, ErrExhausted) || !errors.Is(err, cause) {
				t.Errorf("%s, %s: err = %v, want it to wrap ErrExhausted and the cause", spelling, api, err)
			}
		}
	}
}

// A provider can quote the request in the body of an error that rejects it. The
// caller gets that text, because the harness reads it, but the logs must not.
func TestRequestErrorsAreLoggedWithoutTheirBody(t *testing.T) {
	const marker = "prompt-marker"
	reject := func(status int) *fakeProv {
		return &fakeProv{errs: []error{fmt.Errorf("anthropic: status %d: cannot process %q", status, marker)}}
	}
	for _, tc := range []struct {
		name string
		call func(*Pool) error
	}{
		{"stream", func(p *Pool) error {
			_, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
			return err
		}},
		{"complete", func(p *Pool) error {
			_, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{})
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(prev) })
			p := New([]*Member{
				member(1, "a", 10, reject(413)),
				member(2, "b", 5, reject(400)),
				member(3, "c", 3, &fakeProv{errs: []error{fmt.Errorf("openai: status 400: content_policy_violation: %q", marker)}}),
				member(4, "d", 1, reject(413)),
			}, NewRegistry(nil, nil))
			if err := tc.call(p); !compaction.IsOverflow(err) || !strings.Contains(err.Error(), marker) {
				t.Errorf("err = %v, want the full 413", err)
			}
			if got := logs.String(); strings.Contains(got, marker) ||
				!strings.Contains(got, "status 413: request too large") || !strings.Contains(got, "status 400: request rejected") ||
				!strings.Contains(got, "content refused by the provider") {
				t.Errorf("logs = %s\nwant the status of each error and not its body", got)
			}
		})
	}
}

// A 402 is deterministic: one failure must open the breaker, so the NEXT request
// skips that profile entirely instead of paying for another round-trip.
func TestHardFailureTripsBreakerImmediately(t *testing.T) {
	a, b := failProv("a", 402), okProv("b", "x")
	reg := NewRegistry(nil, nil)
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)

	_, _ = drain(p.Stream(context.Background(), llm.CompletionRequest{}))
	if !reg.IsOpen(1) {
		t.Fatal("402 should have tripped the breaker on the first failure")
	}
	_, _ = drain(p.Stream(context.Background(), llm.CompletionRequest{}))
	if a.calls != 1 {
		t.Fatalf("tripped profile was called again: calls=%d, want 1", a.calls)
	}
	if b.calls != 2 {
		t.Fatalf("fallback calls=%d, want 2", b.calls)
	}
}

// 429 is transient: the SDK already retried, but we shouldn't write a profile off
// until it fails repeatedly.
func TestSoftFailureNeedsRepeats(t *testing.T) {
	reg := NewRegistry(nil, nil)
	for i := 1; i < softTripAfter; i++ {
		if reg.Trip(1, "429", false) {
			t.Fatalf("tripped after %d transient failures, want %d", i, softTripAfter)
		}
	}
	if !reg.Trip(1, "429", false) {
		t.Fatalf("should trip on failure #%d", softTripAfter)
	}
	if !reg.IsOpen(1) {
		t.Fatal("breaker should be open")
	}
}

// A success must fully clear the counters, so an intermittent profile never
// accumulates its way to a trip.
func TestPassResetsCounters(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.Trip(1, "429", false)
	reg.Trip(1, "429", false)
	reg.Pass(1)
	if got := reg.Get(1).Fails; got != 0 {
		t.Fatalf("fails=%d after Pass, want 0", got)
	}
	if reg.Trip(1, "429", false) {
		t.Fatal("tripped immediately after a success — counters were not reset")
	}
}

func TestBackoffLadderGrows(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reg := NewRegistry(nil, nil)
		for i, want := range []time.Duration{time.Minute, 5 * time.Minute, 30 * time.Minute, 30 * time.Minute} {
			if !reg.Trip(1, "402", true) || reg.Get(1).Trips != i+1 {
				t.Fatalf("trip #%d: state = %+v", i+1, reg.Get(1))
			}
			checkCooldown(t, reg, want)
		}
	})
}

// The safety rule: once output has reached the caller, a mid-stream failure must
// NOT be retried on another model — that would duplicate the assistant turn.
func TestNoFailoverAfterEmit(t *testing.T) {
	a := &fakeProv{
		name:   "a",
		events: [][]llm.StreamEvent{{{Type: llm.SETextDelta, Text: "partial"}}},
		errs:   []error{fmt.Errorf("anthropic: status 500: mid-stream drop")},
	}
	b := okProv("b", "full")
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, NewRegistry(nil, nil))

	got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
	if err == nil {
		t.Fatal("mid-stream error should surface, not be swallowed by a failover")
	}
	if got != "partial" {
		t.Fatalf("text = %q, want the partial output %q", got, "partial")
	}
	if b.calls != 0 {
		t.Fatalf("fell over to the backup after emitting output (calls=%d) — would duplicate the turn", b.calls)
	}
}

// An Anthropic-format stream can accept the request, send message_start and then
// end with an error event (overloaded_error) before any content. message_start
// carries no output, so the request still fails over, the caller sees exactly
// one message_start (the backup's), and the failed profile's health is recorded.
func TestFailoverOnErrorAfterMessageStart(t *testing.T) {
	a := &fakeProv{
		name:   "a",
		events: [][]llm.StreamEvent{{{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 100}}}},
		errs:   []error{errors.New("anthropic: Overloaded")},
	}
	b := &fakeProv{name: "b", events: [][]llm.StreamEvent{{
		{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 7}},
		{Type: llm.SETextDelta, Text: "hello"},
	}}}
	reg := NewRegistry(nil, nil)
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)

	var starts []llm.Usage
	var text strings.Builder
	for ev, err := range p.Stream(context.Background(), llm.CompletionRequest{}) {
		if err != nil {
			t.Fatalf("stream error = %v, want a failover to b", err)
		}
		switch ev.Type {
		case llm.SEMessageStart:
			starts = append(starts, ev.Usage)
		case llm.SETextDelta:
			text.WriteString(ev.Text)
		}
	}
	if text.String() != "hello" || b.calls != 1 {
		t.Fatalf("text = %q, backup calls = %d; want %q from one backup call", text.String(), b.calls, "hello")
	}
	if len(starts) != 1 || starts[0].InputTokens != 7 {
		t.Fatalf("message_start events = %+v, want only the backup's", starts)
	}
	if st := reg.Get(1); st.Fails != 1 || st.LastError == "" {
		t.Fatalf("profile a state = %+v, want one recorded transient failure", st)
	}
}

// A held message_start is still delivered when the member's stream ends with a
// non-failover error or ends with no content at all.
func TestHeldMessageStartIsDelivered(t *testing.T) {
	for name, tc := range map[string]struct {
		err     error
		wantErr bool
	}{
		"non-failover error": {err: fmt.Errorf("anthropic: status 400: bad request"), wantErr: true},
		"clean finish":       {},
	} {
		t.Run(name, func(t *testing.T) {
			a := &fakeProv{
				name:   "a",
				events: [][]llm.StreamEvent{{{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 3}}}},
				errs:   []error{tc.err},
			}
			b := okProv("b", "x")
			p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, NewRegistry(nil, nil))
			var types []llm.StreamEventType
			var gotErr error
			for ev, err := range p.Stream(context.Background(), llm.CompletionRequest{}) {
				if err != nil {
					gotErr = err
					break
				}
				types = append(types, ev.Type)
			}
			if (gotErr != nil) != tc.wantErr || b.calls != 0 {
				t.Fatalf("err = %v, backup calls = %d", gotErr, b.calls)
			}
			if len(types) == 0 || types[0] != llm.SEMessageStart {
				t.Fatalf("events = %v, want message_start first", types)
			}
		})
	}
}

// Cancelling a task must not burn a backup key, and must not be diagnosed as an
// LLM fault.
func TestNoFailoverOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a := &fakeProv{name: "a", errs: []error{context.Canceled}}
	b := okProv("b", "x")
	reg := NewRegistry(nil, nil)
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)

	_, err := drain(p.Stream(ctx, llm.CompletionRequest{}))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if b.calls != 0 {
		t.Fatalf("failed over on cancellation (backup calls=%d)", b.calls)
	}
	if reg.Get(1).Fails != 0 {
		t.Fatal("cancellation counted as a profile failure")
	}
}

func TestShouldFailoverByStatus(t *testing.T) {
	cases := []struct {
		status int
		want   bool
	}{
		{400, false}, // bad/over-long request fails identically everywhere
		{401, true}, {402, true}, {403, true}, {404, true},
		{408, true}, {413, true}, {429, true}, {500, true}, {503, true},
		{200, false},
	}
	for _, c := range cases {
		err := fmt.Errorf("openai: status %d: body", c.status)
		if got := shouldFailover(context.Background(), err); got != c.want {
			t.Errorf("status %d: shouldFailover=%v, want %v", c.status, got, c.want)
		}
	}
	// A transport error carries no status and must fail over.
	if !shouldFailover(context.Background(), errors.New("dial tcp: connection reset by peer")) {
		t.Error("network error should fail over")
	}
}

func TestHardVsSoftClassification(t *testing.T) {
	for _, s := range []int{401, 402, 403, 404} {
		if !isHardFailure(fmt.Errorf("status %d: x", s)) {
			t.Errorf("status %d should be a hard failure", s)
		}
	}
	for _, s := range []int{408, 429, 500, 502, 503} {
		if isHardFailure(fmt.Errorf("status %d: x", s)) {
			t.Errorf("status %d should be transient, not hard", s)
		}
	}
}

// A member whose context window can't hold the request is a guaranteed 400 —
// skip it rather than spend a round-trip proving it.
func TestSkipsMembersTooSmallForRequest(t *testing.T) {
	small, big := okProv("small", "s"), okProv("big", "b")
	ms := member(1, "small", 10, small)
	ms.WindowTokens = 1000
	mb := member(2, "big", 5, big)
	mb.WindowTokens = 1_000_000
	p := New([]*Member{ms, mb}, NewRegistry(nil, nil))

	req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText(strings.Repeat("x", 100_000))}}
	got, err := drain(p.Stream(context.Background(), req))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "b" {
		t.Fatalf("text=%q, want the large-window member to serve it", got)
	}
	if small.calls != 0 {
		t.Fatalf("sent a request to a member that can't hold it (calls=%d)", small.calls)
	}
}

// Everything tripped: probing the head beats stalling the engine outright.
func TestAllTrippedStillProbesHead(t *testing.T) {
	a, b := okProv("a", "a"), okProv("b", "b")
	reg := NewRegistry(nil, nil)
	reg.Trip(1, "402", true)
	reg.Trip(2, "402", true)
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)

	got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "a" || a.calls != 1 {
		t.Fatalf("text=%q a.calls=%d — want the head probed as a last resort", got, a.calls)
	}
}

func TestExhaustedChainReportsClearly(t *testing.T) {
	a, b := failProv("a", 402), failProv("b", 402)
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, NewRegistry(nil, nil))

	_, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
	if !errors.Is(err, ErrExhausted) {
		t.Fatalf("err = %v, want it to wrap ErrExhausted", err)
	}
}

// Equal-rank members take turns leading, so duplicate keys share the load.
func TestEqualRankRotates(t *testing.T) {
	a, b := okProv("a", "a"), okProv("b", "b")
	head := member(1, "head", RankActive, failProv("head", 402))
	p := New([]*Member{head, member(2, "a", 5, a), member(3, "b", 5, b)}, NewRegistry(nil, nil))

	first := map[string]int{}
	for range 4 {
		txt, _ := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
		first[txt]++
	}
	if first["a"] == 0 || first["b"] == 0 {
		t.Fatalf("same-rank members did not rotate: %v", first)
	}
}

// The head keeps its own rank and never joins a rotation group.
func TestHeadAlwaysFirst(t *testing.T) {
	head := okProv("head", "H")
	p := New([]*Member{
		member(1, "head", RankActive, head),
		member(2, "a", 5, okProv("a", "a")),
		member(3, "b", 5, okProv("b", "b")),
	}, NewRegistry(nil, nil))
	for range 5 {
		if txt, _ := drain(p.Stream(context.Background(), llm.CompletionRequest{})); txt != "H" {
			t.Fatalf("head was not tried first, got %q", txt)
		}
	}
}

// A single-member chain must behave exactly like the bare provider.
func TestSingleMemberPassthrough(t *testing.T) {
	a := okProv("a", "solo")
	p := New([]*Member{member(1, "a", RankActive, a)}, NewRegistry(nil, nil))
	got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
	if err != nil || got != "solo" {
		t.Fatalf("got %q / %v, want solo / nil", got, err)
	}
}

func TestNewEmptyChainIsNil(t *testing.T) {
	if New(nil, nil) != nil {
		t.Fatal("empty chain should yield a nil pool so callers use the bare provider")
	}
}

// An expired cooling-off window must not keep a profile out of the chain.
func TestExpiredWindowIsClosed(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.Restore(1, State{Trips: 1, OpenUntil: time.Now().Add(-time.Second)})
	if reg.IsOpen(1) {
		t.Fatal("expired window should read as closed")
	}
}

// A provider error body in Chinese is cut at 300 bytes; the cut must not split
// a rune, or the breaker's last_error is rejected by PostgreSQL as invalid UTF-8.
func TestTrimErrKeepsValidUTF8(t *testing.T) {
	err := errors.New("openai: status 503: " + strings.Repeat("服务暂时不可用，请稍后重试。", 10))
	got := trimErr(err)
	if !utf8.ValidString(got) {
		t.Fatalf("trimErr returned invalid UTF-8: %q", got)
	}
	if !strings.HasSuffix(got, "…") || len(got) > 300+len("…") {
		t.Fatalf("trimErr = %q (%d bytes), want at most 300 bytes plus …", got, len(got))
	}
}

// The window filter must charge the response budget as well as the prompt. A
// profile whose window cannot hold prompt + max_tokens rejects the call with a
// 400, and shouldFailover never retries a 400, so the request would fail
// outright instead of moving to the profile that can hold it.
func TestWindowFilterChargesMaxTokens(t *testing.T) {
	small, big := okProv("small", "s"), okProv("big", "b")
	ms := member(1, "small", 10, small)
	ms.WindowTokens = 20_000
	mb := member(2, "big", 5, big)
	mb.WindowTokens = 1_000_000
	p := New([]*Member{ms, mb}, NewRegistry(nil, nil))

	// ~16K prompt tokens (56K chars at the estimator's ~3.5 chars/token) plus an
	// 8K response cap is 24K, which no 20K window can hold.
	req := llm.CompletionRequest{
		Messages:  []llm.Message{llm.UserText(strings.Repeat("x", 56_000))},
		MaxTokens: 8192,
	}
	got, err := drain(p.Stream(context.Background(), req))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "b" {
		t.Fatalf("text=%q, want the large-window member to serve it", got)
	}
	if small.calls != 0 {
		t.Fatalf("sent a request whose prompt+max_tokens cannot fit the window (calls=%d)", small.calls)
	}
}

// A provider content/safety refusal (HTTP 400 with a known refusal code) fails
// over, because a different model may accept the same request; a malformed 400
// or a request-shape 400 that merely contains "safety" does not.
func TestShouldFailoverContentPolicy(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"openai cyber_policy", fmt.Errorf(`openai: status 400: {"error":{"code":"cyber_policy"}}`), true},
		{"openai moderation", fmt.Errorf("openai: status 400: content_policy_violation"), true},
		{"openai invalid_prompt", fmt.Errorf(`openai: status 400: {"code":"invalid_prompt"}`), true},
		{"azure content_filter", fmt.Errorf(`azure: status 400: {"code":"content_filter"}`), true},
		{"openai safety_identifier param", fmt.Errorf("openai: status 400: Unknown parameter: 'safety_identifier'"), false},
		{"gemini safety_settings param", fmt.Errorf("gemini: status 400: invalid safety_settings"), false},
		{"plain malformed 400", fmt.Errorf("openai: status 400: bad request"), false},
		{"500 still fails over", fmt.Errorf("openai: status 500: down"), true},
	}
	for _, c := range cases {
		if got := shouldFailover(ctx, c.err); got != c.want {
			t.Errorf("%s: shouldFailover=%v, want %v", c.name, got, c.want)
		}
	}
}

type stubTimeoutErr struct{ msg string }

func (e stubTimeoutErr) Error() string   { return e.msg }
func (e stubTimeoutErr) Timeout() bool   { return true }
func (e stubTimeoutErr) Temporary() bool { return true }
func (e stubTimeoutErr) Unwrap() error   { return context.DeadlineExceeded }

// When the caller context is still live, a provider or transport timeout
// (including errors wrapping context.DeadlineExceeded) must trigger failover
// and record a soft failure on the stalled profile. When the caller context
// itself has expired or been canceled, the pool must neither fail over nor
// penalize the profile.
func TestLLMPoolFailsOverOnProviderTimeoutWithLiveCallerCtx(t *testing.T) {
	timeoutErrs := []struct {
		name string
		err  error
	}{
		{"bare DeadlineExceeded", context.DeadlineExceeded},
		{"wrapped idle timeout", fmt.Errorf("llm stream idle timeout after 3m0s: %w", stubTimeoutErr{msg: "idle"})},
	}

	for _, tc := range timeoutErrs {
		t.Run("stream fails over on "+tc.name, func(t *testing.T) {
			a := &fakeProv{name: "a", errs: []error{tc.err}}
			b := okProv("b", "fallback")
			reg := NewRegistry(nil, nil)
			p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)

			got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
			if err != nil {
				t.Fatalf("expected failover to succeed, got %v", err)
			}
			if got != "fallback" || a.calls != 1 || b.calls != 1 {
				t.Fatalf("got=%q calls=(%d,%d), want fallback (1,1)", got, a.calls, b.calls)
			}
			if st := reg.Get(1); st.Fails != 1 || st.Trips != 0 {
				t.Fatalf("profile 1 state = %+v, want 1 soft failure", st)
			}
		})

		t.Run("complete fails over on "+tc.name, func(t *testing.T) {
			a := &fakeProv{name: "a", errs: []error{tc.err}}
			b := okProv("b", "fallback")
			reg := NewRegistry(nil, nil)
			p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)

			msg, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{})
			if err != nil {
				t.Fatalf("expected Complete failover to succeed, got %v", err)
			}
			if msg.Text() != "fallback" || a.calls != 1 || b.calls != 1 {
				t.Fatalf("text=%q calls=(%d,%d), want fallback (1,1)", msg.Text(), a.calls, b.calls)
			}
			if st := reg.Get(1); st.Fails != 1 || st.Trips != 0 {
				t.Fatalf("profile 1 state = %+v, want 1 soft failure", st)
			}
		})
	}

	t.Run("expired caller deadline does not fail over or penalize", func(t *testing.T) {
		dctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		a := &fakeProv{name: "a", errs: []error{context.DeadlineExceeded}}
		b := okProv("b", "fallback")
		reg := NewRegistry(nil, nil)
		p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)

		if _, err := drain(p.Stream(dctx, llm.CompletionRequest{})); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Stream err = %v, want context.DeadlineExceeded", err)
		}
		if b.calls != 0 || reg.Get(1).Fails != 0 {
			t.Fatalf("Stream failed over or penalized on caller deadline: b.calls=%d state=%+v", b.calls, reg.Get(1))
		}

		if _, _, _, err := p.Complete(dctx, llm.CompletionRequest{}); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Complete err = %v, want context.DeadlineExceeded", err)
		}
		if b.calls != 0 || reg.Get(1).Fails != 0 {
			t.Fatalf("Complete failed over or penalized on caller deadline: b.calls=%d state=%+v", b.calls, reg.Get(1))
		}
	})
}

type poolRoundTripperFunc func(*http.Request) (*http.Response, error)

func (f poolRoundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type poolEOFOnCancelBody struct {
	ctx       context.Context
	prefix    []byte
	prefixOut bool
	onBlock   func()
	once      sync.Once
}

func (b *poolEOFOnCancelBody) Read(p []byte) (int, error) {
	if !b.prefixOut && len(b.prefix) > 0 {
		b.prefixOut = true
		return copy(p, b.prefix), nil
	}
	if b.onBlock != nil {
		b.once.Do(b.onBlock)
	}
	<-b.ctx.Done()
	return 0, io.EOF
}

func (b *poolEOFOnCancelBody) Close() error { return nil }

type poolScriptedRead struct {
	data []byte
	err  error
}

type poolScriptedBody struct {
	reads []poolScriptedRead
	idx   int
}

func (b *poolScriptedBody) Read(p []byte) (int, error) {
	if b.idx >= len(b.reads) {
		return 0, io.EOF
	}
	r := b.reads[b.idx]
	b.idx++
	return copy(p, r.data), r.err
}

func (b *poolScriptedBody) Close() error { return nil }

func newPoolCustomTransportProvider(t *testing.T, rt http.RoundTripper) llm.Provider {
	t.Helper()
	cfg := agent.ConfigFrom("openai", "gpt-4o", "http://llm.example.invalid/v1", "synthetic-key", "")
	cfg.Retry.ConnectAttempts = -1
	cfg.HTTPTransport = rt
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	return prov
}

func TestLLMPoolCustomRoundTripperEOFHandling(t *testing.T) {
	const ssePartial = "data: {\"id\":\"1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"partial\"}}]}\n\n"
	const sseOK = "data: {\"id\":\"1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"ok\"}}]}\n\n" +
		"data: {\"id\":\"1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"

	t.Run("idle timeout returning io.EOF records failure and preserves prior failure", func(t *testing.T) {
		t.Setenv("ARTEX_LLM_RESPONSE_HEADER_TIMEOUT", "5s")
		t.Setenv("ARTEX_LLM_STREAM_IDLE_TIMEOUT", "80ms")

		t.Run("before first content fails over and increments failures", func(t *testing.T) {
			provA := newPoolCustomTransportProvider(t, poolRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
					Body:       &poolEOFOnCancelBody{ctx: req.Context()},
					Request:    req,
				}, nil
			}))
			b := okProv("b", "fallback")
			reg := NewRegistry(nil, nil)
			reg.Trip(1, "prior transient error", false)

			p := New([]*Member{member(1, "a", 10, provA), member(2, "b", 5, b)}, reg)
			got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{
				Messages: []llm.Message{llm.UserText("ping")},
			}))
			if err != nil {
				t.Fatalf("expected failover to succeed, got %v", err)
			}
			if got != "fallback" || b.calls != 1 {
				t.Fatalf("got=%q b.calls=%d, want fallback / 1", got, b.calls)
			}
			if st := reg.Get(1); st.Fails != 2 || st.Trips != 0 {
				t.Fatalf("profile 1 state = %+v, want Fails=2 Trips=0", st)
			}
		})

		t.Run("single member returns idle timeout error and records failure", func(t *testing.T) {
			provA := newPoolCustomTransportProvider(t, poolRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
					Body:       &poolEOFOnCancelBody{ctx: req.Context()},
					Request:    req,
				}, nil
			}))
			reg := NewRegistry(nil, nil)
			reg.Trip(1, "prior transient error", false)

			p := New([]*Member{member(1, "a", 10, provA)}, reg)
			_, err := drain(p.Stream(context.Background(), llm.CompletionRequest{
				Messages: []llm.Message{llm.UserText("ping")},
			}))
			if !errors.Is(err, ErrExhausted) || !errors.Is(err, agent.ErrLLMStreamIdleTimeout) {
				t.Fatalf("err = %v, want ErrExhausted wrapping %v", err, agent.ErrLLMStreamIdleTimeout)
			}
			if st := reg.Get(1); st.Fails != 2 || st.Trips != 0 {
				t.Fatalf("profile 1 state = %+v, want Fails=2 Trips=0", st)
			}
		})

		t.Run("mid-stream stall returns error and does not clear prior failure", func(t *testing.T) {
			provA := newPoolCustomTransportProvider(t, poolRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
					Body: &poolEOFOnCancelBody{
						ctx:    req.Context(),
						prefix: []byte(ssePartial),
					},
					Request: req,
				}, nil
			}))
			b := okProv("b", "fallback")
			reg := NewRegistry(nil, nil)
			reg.Trip(1, "prior transient error", false)

			p := New([]*Member{member(1, "a", 10, provA), member(2, "b", 5, b)}, reg)
			got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{
				Messages: []llm.Message{llm.UserText("ping")},
			}))
			if got != "partial" {
				t.Fatalf("got = %q, want partial", got)
			}
			if !errors.Is(err, agent.ErrLLMStreamIdleTimeout) {
				t.Fatalf("err = %v, want ErrLLMStreamIdleTimeout", err)
			}
			if b.calls != 0 {
				t.Fatalf("mid-stream stall must not fail over: b.calls=%d", b.calls)
			}
			if st := reg.Get(1); st.Fails != 1 || st.LastError != "prior transient error" {
				t.Fatalf("profile 1 state = %+v, want prior failure preserved", st)
			}
		})
	})

	t.Run("parent cancel returning io.EOF preserves prior failure and does not blame profile", func(t *testing.T) {
		t.Setenv("ARTEX_LLM_RESPONSE_HEADER_TIMEOUT", "5s")
		t.Setenv("ARTEX_LLM_STREAM_IDLE_TIMEOUT", "5s")

		blocking := make(chan struct{})
		provA := newPoolCustomTransportProvider(t, poolRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
				Body: &poolEOFOnCancelBody{
					ctx:     req.Context(),
					onBlock: func() { close(blocking) },
				},
				Request: req,
			}, nil
		}))
		b := okProv("b", "fallback")
		reg := NewRegistry(nil, nil)
		reg.Trip(1, "prior transient error", false)

		p := New([]*Member{member(1, "a", 10, provA), member(2, "b", 5, b)}, reg)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			<-blocking
			cancel()
		}()

		_, err := drain(p.Stream(ctx, llm.CompletionRequest{
			Messages: []llm.Message{llm.UserText("ping")},
		}))
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if errors.Is(err, agent.ErrLLMStreamIdleTimeout) {
			t.Fatalf("err = %v, must not be idle timeout", err)
		}
		if b.calls != 0 {
			t.Fatalf("caller cancel must not fail over: b.calls=%d", b.calls)
		}
		if st := reg.Get(1); st.Fails != 1 || st.Trips != 0 || st.LastError != "prior transient error" {
			t.Fatalf("profile 1 state = %+v, want prior failure neither cleared nor incremented", st)
		}
	})

	t.Run("normal EOF controls succeed and clear prior failure", func(t *testing.T) {
		t.Setenv("ARTEX_LLM_RESPONSE_HEADER_TIMEOUT", "5s")
		t.Setenv("ARTEX_LLM_STREAM_IDLE_TIMEOUT", "5s")

		for _, tc := range []struct {
			name  string
			reads []poolScriptedRead
		}{
			{
				name:  "n > 0 with io.EOF",
				reads: []poolScriptedRead{{data: []byte(sseOK), err: io.EOF}},
			},
			{
				name: "0 with io.EOF",
				reads: []poolScriptedRead{
					{data: []byte(sseOK), err: nil},
					{data: nil, err: io.EOF},
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				provA := newPoolCustomTransportProvider(t, poolRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
						Body:       &poolScriptedBody{reads: tc.reads},
						Request:    req,
					}, nil
				}))
				b := okProv("b", "fallback")
				reg := NewRegistry(nil, nil)
				reg.Trip(1, "prior transient error", false)

				p := New([]*Member{member(1, "a", 10, provA), member(2, "b", 5, b)}, reg)
				got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{
					Messages: []llm.Message{llm.UserText("ping")},
				}))
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got != "ok" || b.calls != 0 {
					t.Fatalf("got=%q b.calls=%d, want ok / 0", got, b.calls)
				}
				if st := reg.Get(1); st.Fails != 0 || st.Trips != 0 {
					t.Fatalf("profile 1 state = %+v, want cleared after normal EOF success", st)
				}
			})
		}
	})
}
