package agent

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

type probeCompactionProvider struct {
	llm.Provider
	mu        sync.Mutex
	active    int
	maxActive int
	calls     int
	delay     time.Duration
	firstErr  error
	cancel    context.CancelFunc
}

func (p *probeCompactionProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.mu.Lock()
	p.calls++
	call := p.calls
	p.active++
	if p.active > p.maxActive {
		p.maxActive = p.active
	}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.active--
		p.mu.Unlock()
	}()
	if p.firstErr != nil && call == 1 {
		if p.cancel != nil {
			p.cancel()
		}
		return llm.Message{}, "", llm.Usage{}, p.firstErr
	}
	if p.delay > 0 {
		select {
		case <-time.After(p.delay):
		case <-ctx.Done():
			return llm.Message{}, "", llm.Usage{}, ctx.Err()
		}
	}
	msg := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("summary")}}
	return msg, "end_turn", llm.Usage{}, nil
}

func probeBlocks(n int) []block {
	out := make([]block, n)
	for i := range out {
		out[i] = block{Members: []int64{int64(100 + i)}}
	}
	return out
}

func TestPrepareBlocksBoundsConcurrency(t *testing.T) {
	t.Parallel()
	p := &probeCompactionProvider{delay: 25 * time.Millisecond}
	c := NewCompactor(p, "test-model")
	blocks := probeBlocks(20)
	g := newColdGraph(nil, nil)
	prepared, err := c.prepareBlocks(context.Background(), nil, g, blocks, nil, map[int64]int{}, map[int64]int{})
	if err != nil {
		t.Fatal(err)
	}
	if len(prepared) != len(blocks) {
		t.Fatalf("prepared %d blocks, want %d", len(prepared), len(blocks))
	}
	if p.calls != len(blocks) {
		t.Fatalf("provider calls = %d, want %d", p.calls, len(blocks))
	}
	if p.maxActive > compactionPrepareConcurrency {
		t.Fatalf("max concurrent calls = %d, want <= %d", p.maxActive, compactionPrepareConcurrency)
	}
	if p.maxActive < 2 {
		t.Fatalf("blocks were not prepared concurrently (max active %d)", p.maxActive)
	}
}

// cancellationProbeProvider holds the first call until a sibling has entered
// Complete, then fails, so the test always exercises sibling cancellation.
type cancellationProbeProvider struct {
	llm.Provider
	mu              sync.Mutex
	started         int
	enteredSibling  chan struct{}
	closeSibling    sync.Once
	siblingCanceled chan struct{}
	closeCanceled   sync.Once
	cancelParent    context.CancelFunc
}

func (p *cancellationProbeProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.mu.Lock()
	p.started++
	n := p.started
	if n == 2 {
		close(p.enteredSibling)
	}
	p.mu.Unlock()
	if n == 1 {
		select {
		case <-p.enteredSibling:
		case <-ctx.Done():
			return llm.Message{}, "", llm.Usage{}, ctx.Err()
		}
		return llm.Message{}, "", llm.Usage{}, errors.New("provider: status 500")
	}
	<-ctx.Done()
	if p.cancelParent != nil {
		p.cancelParent()
	}
	p.closeCanceled.Do(func() { close(p.siblingCanceled) })
	return llm.Message{}, "", llm.Usage{}, ctx.Err()
}

func TestPrepareBlocksStopsOnFirstError(t *testing.T) {
	p := &cancellationProbeProvider{
		enteredSibling:  make(chan struct{}),
		siblingCanceled: make(chan struct{}),
	}
	c := NewCompactor(p, "test-model")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	_, err := c.prepareBlocks(ctx, nil, newColdGraph(nil, nil), probeBlocks(10), nil, map[int64]int{}, map[int64]int{})
	if err == nil || !strings.Contains(err.Error(), "status 500") {
		t.Fatalf("err = %v, want the first provider failure", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("prepareBlocks took %v; sibling calls were not cancelled", elapsed)
	}
	if ctx.Err() != nil {
		t.Fatalf("parent context expired: %v", ctx.Err())
	}
	select {
	case <-p.siblingCanceled:
	default:
		t.Fatal("a sibling call was not cancelled after the first error")
	}
	if p.started < 2 || p.started > compactionPrepareConcurrency {
		t.Fatalf("started calls = %d, want 2..%d", p.started, compactionPrepareConcurrency)
	}
}

func TestPrepareBlocksHonorsCanceledContext(t *testing.T) {
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	expired, stop := context.WithTimeout(t.Context(), -time.Second)
	defer stop()
	for _, tc := range []struct {
		ctx    context.Context
		blocks int
		reason string
		code   string
	}{
		{canceled, 4, "context_canceled", "canceled"},
		{expired, 1, "run_budget", "deadline_exceeded"},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			handler := captureCompactionSlog(t)
			p := &probeCompactionProvider{}
			c := NewCompactor(p, "test-model")
			_, err := c.prepareBlocks(tc.ctx, nil, newColdGraph(nil, nil), probeBlocks(tc.blocks), nil, nil, nil)
			if !errors.Is(err, tc.ctx.Err()) || p.calls != 0 {
				t.Fatalf("err = %v, calls = %d, want %v before any call", err, p.calls, tc.ctx.Err())
			}
			checkCompactionAbort(t, handler, tc.reason, tc.code, tc.blocks, 0, 0)
		})
	}
}

// A stale pre-upgrade digest can overlap several replacement blocks. A batch
// must prepare those blocks concurrently: sequential preparation can outlast
// the run budget, abort before replaceBatch, and retry forever.
type barrierCompactionProvider struct {
	llm.Provider
	state     *majorFakeState
	mu        sync.Mutex
	active    int
	maxActive int
	ready     chan struct{}
	once      sync.Once
}

func (p *barrierCompactionProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.state.record("compress")
	p.mu.Lock()
	p.active++
	if p.active > p.maxActive {
		p.maxActive = p.active
	}
	if p.active >= 2 {
		p.once.Do(func() { close(p.ready) })
	}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.active--
		p.mu.Unlock()
	}()
	select {
	case <-p.ready:
	case <-ctx.Done():
		return llm.Message{}, "", llm.Usage{}, ctx.Err()
	}
	msg := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("Consolidated summary.")}}
	return msg, "end_turn", llm.Usage{}, nil
}

func TestMajorCompactionPreparesMultiBlockBatchConcurrently(t *testing.T) {
	t.Parallel()
	// crossed puts both replacement blocks behind the same pair of stale
	// digests, producing one atomic batch with two blocks.
	state := &majorFakeState{twoBlocks: true, crossed: true}
	raw := sql.OpenDB(majorFakeConnector{state: state})
	raw.SetMaxOpenConns(1)
	defer raw.Close()
	ts := (&db.DB{DB: raw}).Exploration(1)
	prov := &barrierCompactionProvider{state: state, ready: make(chan struct{})}
	c := NewCompactor(prov, "test-model")
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if !c.major(ctx, ts) {
		t.Fatal("major did not commit the multi-block batch; preparation was not concurrent")
	}
	if prov.maxActive < 2 {
		t.Fatalf("max concurrent compressions = %d, want >= 2", prov.maxActive)
	}
	events, _ := state.snapshot()
	commits, inserts := 0, 0
	for _, e := range events {
		switch e {
		case "commit":
			commits++
		case "insert-digest":
			inserts++
		}
	}
	if commits != 1 || inserts != 2 {
		t.Fatalf("commits=%d inserts=%d events=%v, want one committed batch of two digests", commits, inserts, events)
	}
}

func captureCompactionSlog(t *testing.T) *recordCaptureHandler {
	t.Helper()
	handler := &recordCaptureHandler{}
	prev := slog.Default()
	slog.SetDefault(slog.New(handler))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return handler
}

func recordAttrs(r slog.Record) map[string]any {
	out := map[string]any{}
	r.Attrs(func(a slog.Attr) bool {
		switch a.Value.Kind() {
		case slog.KindInt64:
			out[a.Key] = a.Value.Int64()
		case slog.KindString:
			out[a.Key] = a.Value.String()
		default:
			out[a.Key] = a.Value.Any()
		}
		return true
	})
	return out
}

func checkCompactionAbort(t *testing.T, handler *recordCaptureHandler, reason, code string, blocks, prepared, failures int) {
	t.Helper()
	var aborted, compressFailed int
	for _, rec := range handler.snapshot() {
		a := recordAttrs(rec)
		if strings.Contains(fmt.Sprint(rec.Message, a), "status 500") {
			t.Errorf("provider text leaked into %q", rec.Message)
		}
		switch rec.Message {
		case "[compaction] batch aborted":
			aborted++
			if rec.Level != slog.LevelWarn || rec.NumAttrs() != 5 || a["exp"] != int64(0) ||
				a["blocks"] != int64(blocks) || a["prepared"] != int64(prepared) ||
				a["reason"] != reason || a["err"] != code {
				t.Errorf("unexpected abort warning: %v, want reason=%s err=%s blocks=%d prepared=%d", a, reason, code, blocks, prepared)
			}
		case "[compaction] compress failed":
			compressFailed++
		}
	}
	if aborted != 1 || compressFailed != failures {
		t.Errorf("got %d abort warnings and %d block warnings, want 1 and %d", aborted, compressFailed, failures)
	}
}

// Cancel after the block failure has been observed but before the caller can record it.
type cancelOnBlockWarning struct {
	*recordCaptureHandler
	cancel context.CancelFunc
}

func (h cancelOnBlockWarning) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == "[compaction] compress failed" {
		h.cancel()
	}
	return h.recordCaptureHandler.Handle(ctx, r)
}

func TestPrepareBlocksCancellationDuringBlockWarning(t *testing.T) {
	for _, n := range []int{1, 2} {
		t.Run(fmt.Sprintf("blocks=%d", n), func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			handler := captureCompactionSlog(t)
			slog.SetDefault(slog.New(cancelOnBlockWarning{handler, cancel}))
			c := NewCompactor(&probeCompactionProvider{firstErr: errors.New("provider: status 500"), delay: time.Second}, "test-model")
			_, err := c.prepareBlocks(ctx, nil, newColdGraph(nil, nil), probeBlocks(n), nil, nil, nil)
			if ctx.Err() != context.Canceled || err == nil || err.Error() != "provider: status 500" {
				t.Errorf("ctx.Err()=%v, err=%v, want cancellation and original provider error", ctx.Err(), err)
			}
			checkCompactionAbort(t, handler, "block_error", "compression_failed", n, 0, 1)
		})
	}
}

func TestPrepareBlocksLogsBatchAbortOnRunBudget(t *testing.T) {
	handler := captureCompactionSlog(t)
	p := &probeCompactionProvider{delay: time.Second}
	c := NewCompactor(p, "test-model")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := c.prepareBlocks(ctx, nil, newColdGraph(nil, nil), probeBlocks(4), nil, map[int64]int{}, map[int64]int{})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	checkCompactionAbort(t, handler, "run_budget", "deadline_exceeded", 4, 0, 0)
}

func TestPrepareBlocksLogsBatchAbortOnBlockError(t *testing.T) {
	handler := captureCompactionSlog(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	p := &cancellationProbeProvider{
		enteredSibling:  make(chan struct{}),
		siblingCanceled: make(chan struct{}),
		cancelParent:    cancel, // sibling cleanup must not overwrite the first failure
	}
	c := NewCompactor(p, "test-model")
	_, err := c.prepareBlocks(ctx, nil, newColdGraph(nil, nil), probeBlocks(10), nil, map[int64]int{}, map[int64]int{})
	if err == nil || !strings.Contains(err.Error(), "status 500") {
		t.Fatalf("err = %v, want the first provider failure", err)
	}
	checkCompactionAbort(t, handler, "block_error", "compression_failed", 10, 0, 1)
}

func TestPrepareBlocksLogsSingleBlockRunBudgetAbort(t *testing.T) {
	handler := captureCompactionSlog(t)
	p := &probeCompactionProvider{delay: time.Second}
	c := NewCompactor(p, "test-model")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := c.prepareBlocks(ctx, nil, newColdGraph(nil, nil), probeBlocks(1), nil, map[int64]int{}, map[int64]int{})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	checkCompactionAbort(t, handler, "run_budget", "deadline_exceeded", 1, 0, 0)
}

// partialSuccessProvider succeeds for the first succeed calls and blocks the
// rest until the context is canceled, so tests can exercise an abort with a
// nonzero prepared count and a caller cancellation.
type partialSuccessProvider struct {
	llm.Provider
	mu           sync.Mutex
	calls        int
	successCount int
	succeed      int
	allSucceeded chan struct{}
	readyOnce    sync.Once
}

func (p *partialSuccessProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.mu.Lock()
	p.calls++
	call := p.calls
	p.mu.Unlock()
	if call <= p.succeed {
		p.mu.Lock()
		p.successCount++
		done := p.successCount == p.succeed
		p.mu.Unlock()
		if done && p.allSucceeded != nil {
			p.readyOnce.Do(func() { close(p.allSucceeded) })
		}
		msg := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("summary")}}
		return msg, "end_turn", llm.Usage{}, nil
	}
	<-ctx.Done()
	return llm.Message{}, "", llm.Usage{}, ctx.Err()
}

func TestPrepareBlocksLogsPartialSuccessCancellation(t *testing.T) {
	handler := captureCompactionSlog(t)
	p := &partialSuccessProvider{succeed: 2, allSucceeded: make(chan struct{})}
	c := NewCompactor(p, "test-model")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := c.prepareBlocks(ctx, nil, newColdGraph(nil, nil), probeBlocks(6), nil, map[int64]int{}, map[int64]int{})
		done <- err
	}()
	select {
	case <-p.allSucceeded:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for two blocks to succeed")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	checkCompactionAbort(t, handler, "context_canceled", "canceled", 6, 2, 0)
}

func TestPrepareBlocksFailureCause(t *testing.T) {
	providerErr := errors.New("provider: status 500")
	for _, tc := range []struct {
		name     string
		err      error
		cancel   bool
		wantErr  error
		reason   string
		code     string
		failures int
	}{
		{"provider failure", providerErr, false, providerErr, "block_error", "compression_failed", 1},
		{"failure with cancellation", providerErr, true, providerErr, "block_error", "compression_failed", 1},
		{"wrapped cancellation", fmt.Errorf("provider: %w", context.Canceled), true, context.Canceled, "context_canceled", "canceled", 0},
		{"provider timeout", fmt.Errorf("provider: %w", context.DeadlineExceeded), false, context.DeadlineExceeded, "block_error", "compression_failed", 1},
	} {
		for _, n := range []int{1, 2} {
			t.Run(fmt.Sprintf("%s/blocks=%d", tc.name, n), func(t *testing.T) {
				handler := captureCompactionSlog(t)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				p := &probeCompactionProvider{firstErr: tc.err, delay: time.Second}
				if tc.cancel {
					p.cancel = cancel
				}
				c := NewCompactor(p, "test-model")
				_, err := c.prepareBlocks(ctx, nil, newColdGraph(nil, nil), probeBlocks(n), nil, nil, nil)
				if !errors.Is(err, tc.wantErr) || (ctx.Err() != nil) != tc.cancel {
					t.Errorf("err=%v, ctx.Err()=%v, want %v and canceled=%t", err, ctx.Err(), tc.wantErr, tc.cancel)
				}
				checkCompactionAbort(t, handler, tc.reason, tc.code, n, 0, tc.failures)
			})
		}
	}
}

func TestPrepareBlocksSuccessAfterCancel(t *testing.T) {
	handler := captureCompactionSlog(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := NewCompactor(&cancelThenSucceedProvider{cancel: cancel}, "test-model")
	_, err := c.prepareBlocks(ctx, nil, newColdGraph(nil, nil), probeBlocks(1), nil, nil, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	checkCompactionAbort(t, handler, "context_canceled", "canceled", 1, 1, 0)
}

type cancelThenSucceedProvider struct {
	llm.Provider
	cancel context.CancelFunc
}

func (p *cancelThenSucceedProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.cancel()
	msg := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("summary")}}
	return msg, "end_turn", llm.Usage{}, nil
}
