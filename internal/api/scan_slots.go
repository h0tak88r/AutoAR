package api

import (
	"context"
	"log"
	"slices"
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
// place and a new launch never jumps the queue. Only a scan that a person put
// first goes ahead (MoveFirst).
type scanSlotPool struct {
	mu      sync.Mutex
	limit   int
	extra   int // slots over the limit for scans that go first
	used    int
	waiters []*scanSlotWaiter // by rank, then in arrival order
}

type scanSlotWaiter struct {
	id      string
	rank    int
	ready   chan struct{}
	granted bool
}

// The order in line.
const (
	rankFirst  = iota // a person put it first
	rankGoesOn        // it gave its place to one of those
	rankNormal
)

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
	return p.Wait(ctx, p.Join(""))
}

// Join puts a scan at the end of the line. Wait must follow.
func (p *scanSlotPool) Join(id string) *scanSlotWaiter {
	p.mu.Lock()
	defer p.mu.Unlock()
	w := &scanSlotWaiter{id: id, rank: rankNormal, ready: make(chan struct{})}
	p.insertLocked(w)
	p.grantLocked()
	return w
}

// insertLocked puts w behind the waiters that go before it.
func (p *scanSlotPool) insertLocked(w *scanSlotWaiter) {
	at := slices.IndexFunc(p.waiters, func(x *scanSlotWaiter) bool { return x.rank > w.rank })
	if at < 0 {
		at = len(p.waiters)
	}
	p.waiters = slices.Insert(p.waiters, at, w)
}

// MoveFirst puts a waiting scan before all others, behind those that were put first
// earlier. false: it does not wait here.
func (p *scanSlotPool) MoveFirst(id string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	at := slices.IndexFunc(p.waiters, func(w *scanSlotWaiter) bool { return id != "" && w.id == id })
	if at < 0 {
		return false
	}
	if w := p.waiters[at]; w.rank != rankFirst {
		p.waiters = slices.Delete(p.waiters, at, at+1)
		w.rank = rankFirst
		p.insertLocked(w)
		p.grantLocked()
	}
	return true
}

// HandOver gives a slot that id holds to a scan that was put first and puts id
// next in line after those. nil: none waits, and id keeps its slot.
func (p *scanSlotPool) HandOver(id string) *scanSlotWaiter {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.waiters) == 0 || p.waiters[0].rank != rankFirst {
		return nil
	}
	w := &scanSlotWaiter{id: id, rank: rankGoesOn, ready: make(chan struct{})}
	p.insertLocked(w)
	p.used--
	p.grantLocked()
	return w
}

// Wait waits until w has its slot. It returns false, holding nothing, when ctx ends first.
func (p *scanSlotPool) Wait(ctx context.Context, w *scanSlotWaiter) bool {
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

// grantLocked hands free slots to the scans that are next in line.
func (p *scanSlotPool) grantLocked() {
	for len(p.waiters) > 0 {
		w := p.waiters[0]
		room := p.limit
		if w.rank == rankFirst {
			room += p.extra
		}
		if p.used >= room {
			return
		}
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
