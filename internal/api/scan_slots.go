package api

import (
	"context"
	"log"
	"strconv"
	"strings"
	"sync"

	"github.com/h0tak88r/AutoAR/internal/utils"
)

// scanSlotPool limits how many scans run at once. Unlike a buffered channel its
// size can change while AutoAR runs (Settings ▸ Timeouts ▸ Parallel scans):
// raising the limit starts queued scans at once; lowering it lets the running
// scans finish and starts nothing new until fewer than the new limit run.
// Waiters are served first come, first served, so a queued scan keeps its
// place and a new launch never jumps the queue.
type scanSlotPool struct {
	mu      sync.Mutex
	limit   int
	used    int
	waiters []*scanSlotWaiter
}

type scanSlotWaiter struct {
	ready   chan struct{}
	granted bool
}

func newScanSlotPool(limit int) *scanSlotPool {
	if limit < 1 {
		limit = 1
	}
	return &scanSlotPool{limit: limit}
}

// TryAcquire takes a slot only if one is free and nobody is waiting for one.
func (p *scanSlotPool) TryAcquire() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.used < p.limit && len(p.waiters) == 0 {
		p.used++
		return true
	}
	return false
}

// Acquire waits for a slot, in arrival order. It returns false, holding
// nothing, when ctx ends first.
func (p *scanSlotPool) Acquire(ctx context.Context) bool {
	p.mu.Lock()
	if p.used < p.limit && len(p.waiters) == 0 {
		p.used++
		p.mu.Unlock()
		return true
	}
	w := &scanSlotWaiter{ready: make(chan struct{})}
	p.waiters = append(p.waiters, w)
	p.mu.Unlock()

	select {
	case <-w.ready:
		return true
	case <-ctx.Done():
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if w.granted {
		// The slot was handed over as ctx ended: give it to the next waiter.
		p.used--
		p.grantLocked()
		return false
	}
	for i, x := range p.waiters {
		if x == w {
			p.waiters = append(p.waiters[:i], p.waiters[i+1:]...)
			break
		}
	}
	return false
}

// Release frees a slot taken by TryAcquire or Acquire.
func (p *scanSlotPool) Release() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.used > 0 {
		p.used--
	}
	p.grantLocked()
}

// SetLimit changes how many scans may run at once, effective immediately.
func (p *scanSlotPool) SetLimit(n int) {
	if n < 1 {
		n = 1
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.limit = n
	p.grantLocked()
}

// Limit is the number of scans that may run at once.
func (p *scanSlotPool) Limit() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.limit
}

// Used is the number of slots held now.
func (p *scanSlotPool) Used() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.used
}

// grantLocked hands free slots to the longest-waiting scans.
func (p *scanSlotPool) grantLocked() {
	for p.used < p.limit && len(p.waiters) > 0 {
		w := p.waiters[0]
		p.waiters = p.waiters[1:]
		p.used++
		w.granted = true
		close(w.ready)
	}
}

const (
	maxConcurrentScansEnv = "AUTOAR_MAX_CONCURRENT_SCANS"
	minScanSlots          = 1
	maxScanSlots          = 50
)

// clampScanSlots keeps a parallel-scan limit within 1..50.
func clampScanSlots(n int) int {
	if n < minScanSlots {
		return minScanSlots
	}
	if n > maxScanSlots {
		return maxScanSlots
	}
	return n
}

// applyScanSlotSetting applies a saved AUTOAR_MAX_CONCURRENT_SCANS value to the
// running pool: empty or invalid goes back to the default.
func applyScanSlotSetting(value string) {
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || n <= 0 {
		n = defaultMaxConcurrentScans
	}
	n = clampScanSlots(n)
	setScanParallelism(n)
	log.Printf("[runner] parallel scan limit set to %d (workflow phases: %d at once)", n, n)
}

// setScanParallelism sizes both limits from the one Parallel scans setting: the
// scan slot pool and the workflow phase gate. The gate used to be fixed at 4, so
// raising the setting did not let more workflow phases run.
func setScanParallelism(n int) {
	scanSlots.SetLimit(n)
	utils.SetPhaseConcurrency(n)
}
