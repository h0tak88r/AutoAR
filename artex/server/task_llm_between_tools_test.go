package server

import (
	"context"
	"errors"
	"iter"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpolicy"
	"github.com/Autumn-27/norma/llm"
)

// betweenToolsCompatProvider makes the first (uncorrected) request of every
// concurrent caller wait until three rejections have arrived, then rejects them
// all with the Anthropic between_tools compatibility 400. The corrected retry
// succeeds.
type betweenToolsCompatProvider struct {
	llm.Provider
	mu         sync.Mutex
	rejections int
	retries    int
	release    chan struct{}
}

func (p *betweenToolsCompatProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if req.Thinking != "between_tools" {
		p.mu.Lock()
		p.rejections++
		if p.rejections == 3 {
			close(p.release)
		}
		p.mu.Unlock()
		select {
		case <-p.release:
		case <-ctx.Done():
			return llm.Message{}, "", llm.Usage{}, ctx.Err()
		}
		return llm.Message{}, "", llm.Usage{}, errors.New(`anthropic: status 400: {"error":{"type":"invalid_request_error","message":"To turn thinking off on this model, send \"thinking\": {\"type\": \"between_tools\"} instead of {\"type\": \"disabled\"}."}}`)
	}
	p.mu.Lock()
	p.retries++
	p.mu.Unlock()
	msg := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("summary")}}
	return msg, "end_turn", llm.Usage{}, nil
}

func TestConcurrentBetweenToolsRetryDoesNotExhaustProfile(t *testing.T) {
	resetLLMFailStreaksForTest()
	prov := &betweenToolsCompatProvider{release: make(chan struct{})}
	var exhaustCalls atomic.Int32
	hooks := taskLLMStreamHooks{
		current: func(context.Context) (taskLLMSelection, error) {
			return taskLLMSelection{task: &Task{ID: "1"}, profileID: 7, revision: 1, provider: prov}, nil
		},
		exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
			exhaustCalls.Add(1)
			return db.TaskLLMTransition{ChainExhausted: true}, nil
		},
	}
	var wg sync.WaitGroup
	errs := make([]error, 3)
	for i := range 3 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _, _, errs[i] = completeTaskLLM(context.Background(), "1", llm.CompletionRequest{
				Messages: []llm.Message{llm.UserText("compress")},
			}, hooks)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("call %d failed: %v", i, err)
		}
	}
	if got := exhaustCalls.Load(); got != 0 {
		t.Fatalf("profile chain exhausted %d times on recoverable between_tools rejections", got)
	}
	prov.mu.Lock()
	rejections, retries := prov.rejections, prov.retries
	prov.mu.Unlock()
	if rejections != 3 || retries != 3 {
		t.Fatalf("rejections=%d retries=%d, want 3 and 3", rejections, retries)
	}
	llmFailStreaks.Lock()
	streak := llmFailStreaks.m[llmFailKey("1", 7)]
	llmFailStreaks.Unlock()
	if streak != 0 {
		t.Fatalf("failure streak = %d, want 0", streak)
	}
}

// alwaysBetweenToolsProvider rejects every request, including the corrected
// between_tools retry, and counts physical attempts.
type alwaysBetweenToolsProvider struct {
	llm.Provider
	mu    sync.Mutex
	calls int
	err   error
}

func (p *alwaysBetweenToolsProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.mu.Lock()
	p.calls++
	p.mu.Unlock()
	err := p.err
	if err == nil {
		err = errors.New(`anthropic: HTTP 400 invalid_request_error: to turn thinking off on this model, send "thinking": {"type": "between_tools"} instead of {"type": "disabled"}`)
	}
	return llm.Message{}, "", llm.Usage{}, err
}

// A persistent compatibility rejection gets one corrected retry inside the
// runtime, counts as one profile failure (not two), and carries the marker
// that stops the compactor's standalone fallback from retrying it again.
func TestPersistentBetweenToolsRejectionCountsOneFailureAndIsMarked(t *testing.T) {
	resetLLMFailStreaksForTest()
	prov := &alwaysBetweenToolsProvider{}
	var exhaustCalls atomic.Int32
	hooks := taskLLMStreamHooks{
		current: func(context.Context) (taskLLMSelection, error) {
			return taskLLMSelection{task: &Task{ID: "1"}, profileID: 7, revision: 1, provider: prov}, nil
		},
		exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
			exhaustCalls.Add(1)
			return db.TaskLLMTransition{ChainExhausted: true}, nil
		},
	}
	_, _, _, err := completeTaskLLM(context.Background(), "1", llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("compress")},
	}, hooks)
	if err == nil {
		t.Fatal("expected the persistent rejection to surface")
	}
	if !llmpolicy.IsThinkingCompatibilityRetried(err) {
		t.Fatalf("error is not marked as already retried: %v", err)
	}
	prov.mu.Lock()
	calls := prov.calls
	prov.mu.Unlock()
	if calls != 2 {
		t.Fatalf("physical calls = %d, want 2 (original + one corrected retry)", calls)
	}
	if got := exhaustCalls.Load(); got != 0 {
		t.Fatalf("exhaust called %d times after one logical failure", got)
	}
	llmFailStreaks.Lock()
	streak := llmFailStreaks.m[llmFailKey("1", 7)]
	llmFailStreaks.Unlock()
	if streak != 1 {
		t.Fatalf("failure streak = %d, want 1", streak)
	}
}

// quotaAfterCompatProvider returns the compatibility rejection for the first
// request and quota exhaustion for the corrected retry.
type quotaAfterCompatProvider struct {
	llm.Provider
	mu    sync.Mutex
	calls int
}

func (p *quotaAfterCompatProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.mu.Lock()
	p.calls++
	p.mu.Unlock()
	if req.Thinking == "between_tools" {
		return llm.Message{}, "", llm.Usage{}, errors.New("openai: status 402: insufficient_quota")
	}
	return llm.Message{}, "", llm.Usage{}, errors.New(`anthropic: status 400: To turn thinking off on this model, send "thinking": {"type": "between_tools"} instead of {"type": "disabled"}.`)
}

// After a corrected compatibility retry fails with quota, the next profile in
// the failover chain must receive the original request, not the corrected
// between_tools thinking mode.
type recordingProvider struct {
	mu   sync.Mutex
	reqs []llm.CompletionRequest
}

func (p *recordingProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.mu.Lock()
	p.reqs = append(p.reqs, req)
	p.mu.Unlock()
	msg := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("summary")}}
	return msg, "end_turn", llm.Usage{}, nil
}
func (p *recordingProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return nil
}

func TestBetweenToolsCorrectionDoesNotFollowFailover(t *testing.T) {
	resetLLMFailStreaksForTest()
	first := &quotaAfterCompatProvider{}
	second := &recordingProvider{}
	next := int64(8)
	currentProfile := int64(7)
	hooks := taskLLMStreamHooks{
		current: func(context.Context) (taskLLMSelection, error) {
			prov := llm.Provider(first)
			if currentProfile == 8 {
				prov = second
			}
			return taskLLMSelection{task: &Task{ID: "1"}, profileID: currentProfile, revision: 1, provider: prov}, nil
		},
		exhaust: func(sel taskLLMSelection, _ error) (db.TaskLLMTransition, error) {
			if sel.profileID == 7 {
				currentProfile = 8
				return db.TaskLLMTransition{Advanced: true, NextProfileID: &next}, nil
			}
			return db.TaskLLMTransition{ChainExhausted: true}, nil
		},
	}
	_, _, _, err := completeTaskLLM(context.Background(), "1", llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("compress")},
		Thinking: "disabled",
	}, hooks)
	if err != nil {
		t.Fatalf("failover after corrected retry failed: %v", err)
	}
	second.mu.Lock()
	defer second.mu.Unlock()
	if len(second.reqs) != 1 || second.reqs[0].Thinking != "disabled" {
		t.Fatalf("next profile received thinking=%q, want original %q", second.reqs[0].Thinking, "disabled")
	}
	first.mu.Lock()
	firstCalls := first.calls
	first.mu.Unlock()
	if firstCalls != 2 {
		t.Fatalf("first profile physical calls = %d, want 2 (original + corrected retry)", firstCalls)
	}
}

// sameProviderCompatProvider rejects the original request with the
// compatibility 400, fails the corrected first retry with a retryable 503, and
// succeeds on the next same-provider attempt. That attempt must retain the
// corrected thinking mode.
type sameProviderCompatProvider struct {
	llm.Provider
	mu       sync.Mutex
	thinking []string
}

func (p *sameProviderCompatProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.mu.Lock()
	p.thinking = append(p.thinking, req.Thinking)
	call := len(p.thinking)
	p.mu.Unlock()
	switch call {
	case 1:
		return llm.Message{}, "", llm.Usage{}, errors.New(`anthropic: status 400: To turn thinking off on this model, send "thinking": {"type": "between_tools"} instead of {"type": "disabled"}.`)
	case 2:
		return llm.Message{}, "", llm.Usage{}, errors.New("provider: status 503: overloaded")
	}
	msg := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("summary")}}
	return msg, "end_turn", llm.Usage{}, nil
}

func TestBetweenToolsCorrectionRetainedOnSameProviderRetry(t *testing.T) {
	resetLLMFailStreaksForTest()
	prov := &sameProviderCompatProvider{}
	hooks := taskLLMStreamHooks{
		current: func(context.Context) (taskLLMSelection, error) {
			return taskLLMSelection{
				task: &Task{ID: "1"}, profileID: 7, revision: 1, provider: prov,
				retry: agent.RetryConfig{StreamAttempts: 1, StreamInterval: time.Nanosecond},
			}, nil
		},
		exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
			return db.TaskLLMTransition{ChainExhausted: true}, nil
		},
	}
	_, _, _, err := completeTaskLLM(context.Background(), "1", llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("compress")},
	}, hooks)
	if err != nil {
		t.Fatalf("same-provider retry failed: %v", err)
	}
	prov.mu.Lock()
	got := append([]string{}, prov.thinking...)
	prov.mu.Unlock()
	want := []string{"", "between_tools", "between_tools"}
	if !slices.Equal(got, want) {
		t.Fatalf("thinking sequence = %q, want %q", got, want)
	}
}

// If persisting the exhausted profile fails, both the compatibility marker and
// the persistence error must stay unwrappable so the compactor still skips its
// fallback retry and the caller can inspect the underlying error.
func TestBetweenToolsMarkerPreservedWhenExhaustPersistenceFails(t *testing.T) {
	resetLLMFailStreaksForTest()
	prov := &alwaysBetweenToolsProvider{}
	persistErr := errors.New("database unavailable")
	hooks := taskLLMStreamHooks{
		current: func(context.Context) (taskLLMSelection, error) {
			return taskLLMSelection{task: &Task{ID: "1"}, profileID: 7, revision: 1, provider: prov}, nil
		},
		exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
			return db.TaskLLMTransition{}, persistErr
		},
	}
	// One step below the streak threshold: this logical failure triggers exhaust.
	llmFailStreaks.Lock()
	llmFailStreaks.m[llmFailKey("1", 7)] = llmFailStreakThreshold - 1
	llmFailStreaks.Unlock()
	_, _, _, err := completeTaskLLM(context.Background(), "1", llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("compress")},
	}, hooks)
	if err == nil {
		t.Fatal("expected the exhaustion persistence failure")
	}
	if !llmpolicy.IsThinkingCompatibilityRetried(err) {
		t.Fatalf("compatibility marker lost through exhaustion persistence error: %v", err)
	}
	if !errors.Is(err, persistErr) {
		t.Fatalf("persistence error lost: %v", err)
	}
}

// A quota error whose text happens to mention thinking/between_tools must use
// the quota path (no compatibility retry, no thinking-mode correction).
func TestQuotaErrorMentioningBetweenToolsTakesQuotaPath(t *testing.T) {
	resetLLMFailStreaksForTest()
	prov := &alwaysBetweenToolsProvider{err: errors.New(`openai: status 402: insufficient_quota: thinking mode "between_tools" unavailable`)}
	var exhaustCalls atomic.Int32
	var exhaustCause atomic.Value
	hooks := taskLLMStreamHooks{
		current: func(context.Context) (taskLLMSelection, error) {
			return taskLLMSelection{task: &Task{ID: "1"}, profileID: 7, revision: 1, provider: prov}, nil
		},
		exhaust: func(_ taskLLMSelection, cause error) (db.TaskLLMTransition, error) {
			exhaustCalls.Add(1)
			exhaustCause.Store(cause)
			return db.TaskLLMTransition{ChainExhausted: true}, nil
		},
	}
	_, _, _, err := completeTaskLLM(context.Background(), "1", llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("compress")},
	}, hooks)
	if err == nil {
		t.Fatal("expected quota exhaustion to surface")
	}
	if got := exhaustCalls.Load(); got != 1 {
		t.Fatalf("quota exhaust path called %d times, want 1", got)
	}
	if cause, _ := exhaustCause.Load().(error); !isQuotaExhaustedError(cause) {
		t.Fatalf("exhaust cause = %v, want quota error", cause)
	}
	prov.mu.Lock()
	calls := prov.calls
	prov.mu.Unlock()
	if calls != 1 {
		t.Fatalf("physical calls = %d, want 1 (quota takes precedence over compatibility retry)", calls)
	}
}

// If the caller context is canceled during the corrected compatibility retry
// and that retry returns quota exhaustion, the runtime must not persist the
// exhaustion or replay on the next profile.
type cancelDuringCompatProvider struct {
	llm.Provider
	mu     sync.Mutex
	calls  int
	cancel context.CancelFunc
}

func (p *cancelDuringCompatProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.mu.Lock()
	p.calls++
	p.mu.Unlock()
	if req.Thinking == "between_tools" {
		if p.cancel != nil {
			p.cancel()
		}
		return llm.Message{}, "", llm.Usage{}, errors.New("openai: status 402: insufficient_quota")
	}
	return llm.Message{}, "", llm.Usage{}, errors.New(`anthropic: status 400: To turn thinking off on this model, send "thinking": {"type": "between_tools"} instead of {"type": "disabled"}.`)
}

func TestCanceledCorrectedRetryDoesNotPersistExhaustionOrReplay(t *testing.T) {
	resetLLMFailStreaksForTest()
	ctx, cancel := context.WithCancel(context.Background())
	prov := &cancelDuringCompatProvider{cancel: cancel}
	var exhaustCalls atomic.Int32
	hooks := taskLLMStreamHooks{
		current: func(context.Context) (taskLLMSelection, error) {
			return taskLLMSelection{task: &Task{ID: "1"}, profileID: 7, revision: 1, provider: prov}, nil
		},
		exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
			exhaustCalls.Add(1)
			next := int64(8)
			return db.TaskLLMTransition{Advanced: true, NextProfileID: &next}, nil
		},
	}
	_, _, _, err := completeTaskLLM(ctx, "1", llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("compress")},
	}, hooks)
	if err == nil {
		t.Fatal("expected an error")
	}
	if got := exhaustCalls.Load(); got != 0 {
		t.Fatalf("exhaust called %d times after cancellation, want 0", got)
	}
	prov.mu.Lock()
	calls := prov.calls
	prov.mu.Unlock()
	if calls != 2 {
		t.Fatalf("physical calls = %d, want 2 (original + corrected retry, no replay)", calls)
	}
}

// committedQuotaCancelProvider commits an output chunk, cancels the caller
// context, then returns a quota error.
type committedQuotaCancelProvider struct {
	llm.Provider
	cancel context.CancelFunc
}

func (p *committedQuotaCancelProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "partial output"}, nil) {
			return
		}
		p.cancel()
		yield(llm.StreamEvent{}, errors.New("openai: status 402: insufficient_quota"))
	}
}

func TestCommittedQuotaCancelKeepsRuntimeErrorWrapping(t *testing.T) {
	resetLLMFailStreaksForTest()
	ctx, cancel := context.WithCancel(context.Background())
	prov := &committedQuotaCancelProvider{cancel: cancel}
	var exhaustCalls atomic.Int32
	hooks := taskLLMStreamHooks{
		current: func(context.Context) (taskLLMSelection, error) {
			return taskLLMSelection{task: &Task{ID: "1"}, profileID: 7, revision: 1, provider: prov}, nil
		},
		exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
			exhaustCalls.Add(1)
			return db.TaskLLMTransition{}, nil
		},
	}
	var gotErr error
	for _, err := range streamTaskLLM(ctx, "1", llm.CompletionRequest{Messages: []llm.Message{llm.UserText("go")}}, hooks) {
		if err != nil {
			gotErr = err
			break
		}
	}
	if gotErr == nil {
		t.Fatal("expected an error after the committed quota failure")
	}
	if !isTaskLLMRuntimeError(gotErr) {
		t.Fatalf("committed quota error lost taskLLMError wrapping: %T %v", gotErr, gotErr)
	}
	if got := exhaustCalls.Load(); got != 0 {
		t.Fatalf("exhaust called %d times after cancellation, want 0", got)
	}
}

// An HTTP 400 saying between_tools is unsupported must not be retried by the
// generic same-provider retry path (status parser must recognize "HTTP 400").
func TestGenericRuntimeDoesNotRetryUnsupportedBetweenTools400(t *testing.T) {
	resetLLMFailStreaksForTest()
	prov := &alwaysBetweenToolsProvider{err: errors.New(`anthropic: HTTP 400: thinking.type 'between_tools' is not supported`)}
	var exhaustCalls atomic.Int32
	hooks := taskLLMStreamHooks{
		current: func(context.Context) (taskLLMSelection, error) {
			return taskLLMSelection{
				task: &Task{ID: "1"}, profileID: 7, revision: 1, provider: prov,
				retry: agent.RetryConfig{StreamAttempts: 1, StreamInterval: time.Nanosecond},
			}, nil
		},
		exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
			exhaustCalls.Add(1)
			return db.TaskLLMTransition{ChainExhausted: true}, nil
		},
	}
	_, _, _, err := completeTaskLLM(context.Background(), "1", llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("compress")},
	}, hooks)
	if err == nil {
		t.Fatal("expected the 400 to surface")
	}
	prov.mu.Lock()
	calls := prov.calls
	prov.mu.Unlock()
	if calls != 1 {
		t.Fatalf("physical calls = %d, want 1 (HTTP 400 must not be retried)", calls)
	}
	if got := exhaustCalls.Load(); got != 0 {
		t.Fatalf("exhaust called %d times after one failure, want 0", got)
	}
}
