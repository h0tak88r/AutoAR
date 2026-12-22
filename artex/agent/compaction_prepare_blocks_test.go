package agent

import (
	"context"
	"database/sql"
	"errors"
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
	failFirst bool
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
	if p.failFirst && call == 1 {
		return llm.Message{}, "", llm.Usage{}, errors.New("provider: status 500")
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
	p := &probeCompactionProvider{}
	c := NewCompactor(p, "test-model")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.prepareBlocks(ctx, nil, newColdGraph(nil, nil), probeBlocks(4), nil, map[int64]int{}, map[int64]int{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if p.calls != 0 {
		t.Fatalf("provider calls = %d, want 0", p.calls)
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
