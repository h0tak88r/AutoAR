package agent

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/llmpolicy"
	"github.com/Autumn-27/norma/llm"
)

type markedCompatProvider struct {
	llm.Provider
	calls atomic.Int32
	err   error
}

func (p *markedCompatProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls.Add(1)
	return llm.Message{}, "", llm.Usage{}, p.err
}

// When the server LLM runtime already retried a between_tools rejection, the
// compactor's standalone fallback must not retry it a second time.
func TestCompactorSkipsBetweenToolsRetryAlreadyHandledByRuntime(t *testing.T) {
	t.Parallel()
	base := errors.New(`anthropic: status 400: To turn thinking off on this model, send "thinking": {"type": "between_tools"} instead of {"type": "disabled"}.`)
	prov := &markedCompatProvider{err: llmpolicy.MarkThinkingCompatibilityRetried(base)}
	c := NewCompactor(prov, "test-model")
	g, b, nodes := sampleCompactionInputs()
	if _, err := c.compress(context.Background(), g, b, nodes); err == nil {
		t.Fatal("expected the marked rejection to surface")
	}
	if got := prov.calls.Load(); got != 1 {
		t.Fatalf("physical calls = %d, want 1 (runtime already retried)", got)
	}
	// A bare provider error (no marker) still gets the fallback retry.
	provPlain := &markedCompatProvider{err: base}
	cPlain := NewCompactor(provPlain, "test-model")
	if _, err := cPlain.compress(context.Background(), g, b, nodes); err == nil {
		t.Fatal("expected the bare rejection to surface")
	}
	if got := provPlain.calls.Load(); got != 2 {
		t.Fatalf("standalone provider calls = %d, want 2 (original + fallback retry)", got)
	}
}

// A compatibility rejection returned while the caller context is already
// canceled must not trigger the fallback retry.
func TestCompactorDoesNotRetryBetweenToolsAfterCancellation(t *testing.T) {
	t.Parallel()
	base := errors.New(`anthropic: status 400: To turn thinking off on this model, send "thinking": {"type": "between_tools"} instead of {"type": "disabled"}.`)
	prov := &markedCompatProvider{err: base}
	c := NewCompactor(prov, "test-model")
	g, b, nodes := sampleCompactionInputs()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.compress(ctx, g, b, nodes); err == nil {
		t.Fatal("expected the rejection to surface")
	}
	if got := prov.calls.Load(); got != 1 {
		t.Fatalf("physical calls = %d, want 1 (no retry after cancellation)", got)
	}
}
