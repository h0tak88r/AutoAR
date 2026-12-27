package llmpool

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/llmpolicy"
	"github.com/Autumn-27/norma/llm"
)

type compatFakeProvider struct {
	llm.Provider
	name   string
	mu     sync.Mutex
	calls  []llm.CompletionRequest
	answer func(call int, req llm.CompletionRequest) error
}

func (p *compatFakeProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.mu.Lock()
	p.calls = append(p.calls, req)
	call := len(p.calls)
	p.mu.Unlock()
	if p.answer != nil {
		if err := p.answer(call, req); err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
	}
	msg := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("from " + p.name)}}
	return msg, "end_turn", llm.Usage{}, nil
}

func (p *compatFakeProvider) thinking() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, len(p.calls))
	for i, r := range p.calls {
		out[i] = r.Thinking
	}
	return out
}

var compatRejection = errors.New(`anthropic: status 400: To turn thinking off on this model, send "thinking": {"type": "between_tools"} instead of {"type": "disabled"}.`)

func TestPoolCompatibilityRetryIsPerMemberAndSuccess(t *testing.T) {
	a := &compatFakeProvider{name: "a", answer: func(call int, _ llm.CompletionRequest) error {
		if call == 1 {
			return compatRejection
		}
		return nil
	}}
	b := &compatFakeProvider{name: "b"}
	reg := NewRegistry(nil, nil)
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)
	if _, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{Thinking: "disabled"}); err != nil {
		t.Fatalf("Complete failed: %v", err)
	}
	if got := a.thinking(); len(got) != 2 || got[0] != "disabled" || got[1] != "between_tools" {
		t.Fatalf("member a thinking=%v, want [disabled between_tools]", got)
	}
	if len(b.thinking()) != 0 {
		t.Fatalf("member b should not be called: %v", b.thinking())
	}
}

func TestPoolCompatibilityRetryDoesNotLeakAcrossFailover(t *testing.T) {
	a := &compatFakeProvider{name: "a", answer: func(call int, req llm.CompletionRequest) error {
		if call == 1 {
			return compatRejection
		}
		return errors.New("openai: status 402: insufficient_quota")
	}}
	b := &compatFakeProvider{name: "b"}
	reg := NewRegistry(nil, nil)
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)
	if _, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{Thinking: "disabled"}); err != nil {
		t.Fatalf("Complete failed after failover: %v", err)
	}
	if got := b.thinking(); len(got) != 1 || got[0] != "disabled" {
		t.Fatalf("member b thinking=%v, want original disabled", got)
	}
	if got := a.thinking(); len(got) != 2 || got[1] != "between_tools" {
		t.Fatalf("member a thinking=%v, want compat retry", got)
	}
}

func TestPoolPersistentCompatibilityRejectionIsMarked(t *testing.T) {
	a := &compatFakeProvider{name: "a", answer: func(int, llm.CompletionRequest) error {
		return compatRejection
	}}
	b := &compatFakeProvider{name: "b"}
	reg := NewRegistry(nil, nil)
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)
	_, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{})
	if err == nil || !llmpolicy.IsThinkingCompatibilityRetried(err) {
		t.Fatalf("err=%v, want marked compatibility rejection", err)
	}
	if got := a.thinking(); len(got) != 2 {
		t.Fatalf("member a attempts=%v, want 2", got)
	}
	if len(b.thinking()) != 0 {
		t.Fatalf("a 400 compatibility rejection should not fail over: member b calls=%v", b.thinking())
	}
}

func TestPoolQuotaErrorWithCompatibilityKeywordsDoesNotCompatRetry(t *testing.T) {
	a := &compatFakeProvider{name: "a", answer: func(int, llm.CompletionRequest) error {
		return errors.New(`openai: status 402: insufficient_quota: thinking mode "between_tools" unavailable`)
	}}
	b := &compatFakeProvider{name: "b"}
	reg := NewRegistry(nil, nil)
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)
	if _, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{}); err != nil {
		t.Fatalf("Complete failed: %v", err)
	}
	if got := a.thinking(); len(got) != 1 {
		t.Fatalf("member a attempts=%v, want 1 (no compat retry on quota)", got)
	}
}

// A persistent compatibility rejection whose text says "HTTP 400" (not
// "status 400") must be marked, must not fail over to the next member, and must
// not count as a breaker failure.
func TestPoolPersistentHTTP400CompatibilityRejectionDoesNotFailover(t *testing.T) {
	http400 := errors.New(`anthropic: HTTP 400 invalid_request_error: to turn thinking off on this model, send "thinking": {"type": "between_tools"} instead of {"type": "disabled"}`)
	a := &compatFakeProvider{name: "a", answer: func(int, llm.CompletionRequest) error { return http400 }}
	b := &compatFakeProvider{name: "b"}
	reg := NewRegistry(nil, nil)
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)
	_, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{})
	if err == nil || !llmpolicy.IsThinkingCompatibilityRetried(err) {
		t.Fatalf("err=%v, want marked compatibility rejection", err)
	}
	if len(a.thinking()) != 2 {
		t.Fatalf("member a attempts=%v, want 2", a.thinking())
	}
	if len(b.thinking()) != 0 {
		t.Fatalf("member b should not be called, got %v", b.thinking())
	}
	if st := reg.Get(1); st.Fails != 0 || st.Trips != 0 {
		t.Fatalf("breaker state=%+v, want no failures", st)
	}
}

// The pool must not retry a compatibility rejection that an inner provider
// already retried and marked.
func TestPoolDoesNotRetryAlreadyMarkedCompatibilityError(t *testing.T) {
	marked := llmpolicy.MarkThinkingCompatibilityRetried(compatRejection)
	a := &compatFakeProvider{name: "a", answer: func(int, llm.CompletionRequest) error { return marked }}
	b := &compatFakeProvider{name: "b"}
	reg := NewRegistry(nil, nil)
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)
	_, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{})
	if err == nil || !llmpolicy.IsThinkingCompatibilityRetried(err) {
		t.Fatalf("err=%v, want the marked error", err)
	}
	if len(a.thinking()) != 1 {
		t.Fatalf("member a attempts=%v, want 1 (no second compatibility retry)", a.thinking())
	}
	if len(b.thinking()) != 0 {
		t.Fatalf("member b should not be called: %v", b.thinking())
	}
}

// A compatibility rejection that was already retried ends the chain, also when
// an earlier member answered 413.
func TestPoolRetriedCompatibilityErrorAfterRequestTooLargeDoesNotFailover(t *testing.T) {
	stream := func(p *Pool) error {
		_, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
		return err
	}
	complete := func(p *Pool) error {
		_, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{})
		return err
	}
	marked := llmpolicy.MarkThinkingCompatibilityRetried(compatRejection)
	for _, tc := range []struct {
		name  string
		err   error
		call  func(*Pool) error
		calls int
	}{
		{"stream", marked, stream, 1},
		{"complete", marked, complete, 1},
		{"complete retried by the pool", compatRejection, complete, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, c := &fakeProv{name: "b", errs: []error{tc.err}}, okProv("c", "hello")
			reg := NewRegistry(nil, nil)
			p := New([]*Member{member(1, "a", 10, failProv("a", 413)), member(2, "b", 5, b), member(3, "c", 1, c)}, reg)
			if err := tc.call(p); !llmpolicy.IsThinkingCompatibilityRetried(err) {
				t.Errorf("err=%v, want marked compatibility rejection", err)
			}
			if b.calls != tc.calls || c.calls != 0 {
				t.Errorf("calls: b=%d c=%d, want b=%d c=0", b.calls, c.calls, tc.calls)
			}
			if st := reg.Get(2); st.Fails != 0 || st.Trips != 0 {
				t.Errorf("breaker state=%+v, want no failures", st)
			}
		})
	}
}

// A caller that explicitly requested between_tools and still gets a
// compatibility 400 must get a marked error, not failover or breaker failures.
func TestPoolIncomingBetweenToolsRequestRejectionIsMarked(t *testing.T) {
	a := &compatFakeProvider{name: "a", answer: func(int, llm.CompletionRequest) error {
		return compatRejection
	}}
	b := &compatFakeProvider{name: "b"}
	reg := NewRegistry(nil, nil)
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)
	_, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{Thinking: "between_tools"})
	if err == nil || !llmpolicy.IsThinkingCompatibilityRetried(err) {
		t.Fatalf("err=%v, want marked compatibility rejection", err)
	}
	if got := a.thinking(); len(got) != 1 || got[0] != "between_tools" {
		t.Fatalf("member a attempts=%v, want one between_tools call", got)
	}
	if len(b.thinking()) != 0 {
		t.Fatalf("member b should not be called: %v", b.thinking())
	}
	if st := reg.Get(1); st.Fails != 0 || st.Trips != 0 {
		t.Fatalf("breaker state=%+v, want no failures", st)
	}
}

type usageSequenceProvider struct {
	llm.Provider
	mu     sync.Mutex
	calls  int
	usages []llm.Usage
	errs   []error
}

func (p *usageSequenceProvider) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.mu.Lock()
	idx := p.calls
	p.calls++
	p.mu.Unlock()
	var u llm.Usage
	if idx < len(p.usages) {
		u = p.usages[idx]
	}
	var err error
	if idx < len(p.errs) {
		err = p.errs[idx]
	}
	if err != nil {
		return llm.Message{}, "", u, err
	}
	msg := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("ok")}}
	return msg, "end_turn", u, nil
}

func TestPoolCompleteAccumulatesUsageAcrossAttempts(t *testing.T) {
	t.Run("compat retry success", func(t *testing.T) {
		a := &usageSequenceProvider{
			usages: []llm.Usage{{InputTokens: 3}, {InputTokens: 7}},
			errs:   []error{compatRejection, nil},
		}
		p := New([]*Member{member(1, "a", 10, a)}, NewRegistry(nil, nil))
		_, _, usage, err := p.Complete(context.Background(), llm.CompletionRequest{})
		if err != nil {
			t.Fatal(err)
		}
		if usage.InputTokens != 10 {
			t.Fatalf("usage.InputTokens = %d, want 3+7=10", usage.InputTokens)
		}
	})
	t.Run("failover total", func(t *testing.T) {
		quota := errors.New("openai: status 402: insufficient_quota")
		a := &usageSequenceProvider{
			usages: []llm.Usage{{InputTokens: 3}, {InputTokens: 5}},
			errs:   []error{compatRejection, quota},
		}
		b := &usageSequenceProvider{usages: []llm.Usage{{InputTokens: 11}}}
		p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, NewRegistry(nil, nil))
		_, _, usage, err := p.Complete(context.Background(), llm.CompletionRequest{})
		if err != nil {
			t.Fatal(err)
		}
		if usage.InputTokens != 19 {
			t.Fatalf("usage.InputTokens = %d, want 3+5+11=19", usage.InputTokens)
		}
	})
	t.Run("failure total", func(t *testing.T) {
		a := &usageSequenceProvider{
			usages: []llm.Usage{{InputTokens: 3}, {InputTokens: 5}},
			errs:   []error{compatRejection, compatRejection},
		}
		b := &usageSequenceProvider{usages: []llm.Usage{{InputTokens: 11}}}
		p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, NewRegistry(nil, nil))
		_, _, usage, err := p.Complete(context.Background(), llm.CompletionRequest{})
		if err == nil {
			t.Fatal("expected failure")
		}
		if usage.InputTokens != 8 {
			t.Fatalf("usage.InputTokens = %d, want 3+5=8", usage.InputTokens)
		}
		if b.calls != 0 {
			t.Fatalf("backup should not be called, calls=%d", b.calls)
		}
	})
}

// Some gateways report exhausted credit as HTTP 400 instead of 402. After a
// compatibility rejection, that corrected-retry quota failure must fail over to
// the next member (with the original request), not surface as a deterministic
// 400.
func TestPoolHTTP400QuotaAfterCompatRetryFailsOver(t *testing.T) {
	a := &compatFakeProvider{name: "a", answer: func(call int, _ llm.CompletionRequest) error {
		if call == 1 {
			return compatRejection
		}
		return errors.New("anthropic: status 400: credit balance is too low")
	}}
	b := &compatFakeProvider{name: "b"}
	reg := NewRegistry(nil, nil)
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)
	if _, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{Thinking: "disabled"}); err != nil {
		t.Fatalf("Complete should fail over on HTTP 400 quota exhaustion: %v", err)
	}
	if got := a.thinking(); len(got) != 2 || got[1] != "between_tools" {
		t.Fatalf("member a thinking=%v, want compat retry", got)
	}
	if got := b.thinking(); len(got) != 1 || got[0] != "disabled" {
		t.Fatalf("member b thinking=%v, want original disabled", got)
	}
	if st := reg.Get(1); !st.Open() || st.Trips != 1 || st.Fails != 0 {
		t.Fatalf("HTTP 400 credit exhaustion should trip the breaker hard: %+v", st)
	}
}

// A 400 saying between_tools is unsupported is a deterministic request
// rejection: do not fail over or count it as a breaker failure.
func TestPoolHTTP400UnsupportedBetweenToolsDoesNotFailover(t *testing.T) {
	unsupported := errors.New(`anthropic: HTTP 400: thinking.type 'between_tools' is not supported`)
	a := &compatFakeProvider{name: "a", answer: func(int, llm.CompletionRequest) error { return unsupported }}
	b := &compatFakeProvider{name: "b"}
	reg := NewRegistry(nil, nil)
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)
	_, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{})
	if err == nil {
		t.Fatal("expected error")
	}
	if llmpolicy.IsThinkingCompatibilityRetried(err) {
		t.Fatalf("unsupported between_tools must not be marked as compatibility rejection: %v", err)
	}
	if len(a.thinking()) != 1 {
		t.Fatalf("member a attempts=%v, want 1", a.thinking())
	}
	if len(b.thinking()) != 0 {
		t.Fatalf("member b should not be called: %v", b.thinking())
	}
	if st := reg.Get(1); st.Fails != 0 || st.Trips != 0 {
		t.Fatalf("breaker state=%+v, want no failures", st)
	}
}

func TestHTTPStatusParsingSharedForms(t *testing.T) {
	cases := map[string]int{
		"anthropic: status 400: bad":           400,
		"anthropic: HTTP 400 invalid_request":  400,
		`{"status_code":503,"message":"down"}`: 503,
		"HTTP/1.1 429 Too Many Requests":       429,
		"no status here":                       0,
	}
	for msg, want := range cases {
		if got := llmpolicy.HTTPStatus(msg); got != want {
			t.Fatalf("HTTPStatus(%q) = %d, want %d", msg, got, want)
		}
	}
}
