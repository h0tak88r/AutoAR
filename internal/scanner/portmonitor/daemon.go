package portmonitor

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// The scheduler is one goroutine that runs targets one after another, so at
// most one port-monitor scan is in flight at any time. It wakes every
// tickInterval to look for due targets, and at once when Kick is called
// ("Scan now", a new target, a resume).

var (
	daemonMu sync.Mutex
	daemonOn bool
	kickCh   = make(chan struct{}, 1)

	stateMu sync.Mutex
	queue   []int64    // "Scan now" requests, in order
	current *ScanState // the scan in flight, if any
)

// tickInterval is how often the scheduler looks for due targets (a var so
// tests can shorten it).
var tickInterval = 60 * time.Second

// ScanState describes the scan in flight.
type ScanState struct {
	TargetID  int64  `json:"target_id"`
	Target    string `json:"target"`
	StartedAt int64  `json:"started_at"`
	Hosts     int    `json:"hosts"`
}

// Status is what the dashboard shows about the scheduler.
type Status struct {
	DaemonRunning bool       `json:"daemon_running"`
	Scanning      *ScanState `json:"scanning,omitempty"`
	Queued        []int64    `json:"queued"`
}

// Start launches the scheduler once; later calls do nothing while it runs.
func Start() {
	daemonMu.Lock()
	defer daemonMu.Unlock()
	if daemonOn {
		return
	}
	daemonOn = true
	go loop()
}

// IsRunning reports whether the scheduler goroutine is alive.
func IsRunning() bool {
	daemonMu.Lock()
	defer daemonMu.Unlock()
	return daemonOn
}

func loop() {
	defer func() {
		daemonMu.Lock()
		daemonOn = false
		daemonMu.Unlock()
	}()
	defer utils.RecoverPanic("port-monitor:loop")
	log.Printf("[port-monitor] scheduler started (checks every %s, one scan at a time)", tickInterval)
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
		case <-kickCh:
		}
		// Per-pass panic barrier: one bad run must not end the scheduler.
		utils.GuardedRun("port-monitor:tick", runPending)
	}
}

// Kick wakes the scheduler now instead of at its next tick.
func Kick() {
	select {
	case kickCh <- struct{}{}:
	default:
	}
}

// RequestRun queues a run of target id ("Scan now"), whether it is due or
// paused. It returns false when that target is being scanned right now.
func RequestRun(id int64) bool {
	stateMu.Lock()
	if current != nil && current.TargetID == id {
		stateMu.Unlock()
		return false
	}
	queued := false
	for _, q := range queue {
		if q == id {
			queued = true
			break
		}
	}
	if !queued {
		queue = append(queue, id)
	}
	stateMu.Unlock()
	Kick()
	return true
}

// Forget drops a queued run (the target was removed).
func Forget(id int64) {
	stateMu.Lock()
	defer stateMu.Unlock()
	out := queue[:0]
	for _, q := range queue {
		if q != id {
			out = append(out, q)
		}
	}
	queue = out
}

// CurrentStatus reports the scan in flight and the queued requests.
func CurrentStatus() Status {
	st := Status{DaemonRunning: IsRunning(), Queued: []int64{}}
	stateMu.Lock()
	defer stateMu.Unlock()
	if current != nil {
		c := *current
		st.Scanning = &c
	}
	st.Queued = append(st.Queued, queue...)
	return st
}

// popQueued takes the oldest "Scan now" request.
func popQueued() (int64, bool) {
	stateMu.Lock()
	defer stateMu.Unlock()
	if len(queue) == 0 {
		return 0, false
	}
	id := queue[0]
	queue = queue[1:]
	return id, true
}

// nextTarget picks what to scan next: a queued request first, then the
// running target that has waited longest past its next run time.
func nextTarget() (*db.PortMonitorTarget, bool) {
	for {
		id, ok := popQueued()
		if !ok {
			break
		}
		if t, err := db.GetPortMonitorTarget(id); err == nil {
			return t, true
		}
	}
	due, err := db.DuePortMonitorTargets(nowFunc().Unix())
	if err != nil {
		log.Printf("[port-monitor] list due targets: %v", err)
		return nil, false
	}
	if len(due) == 0 {
		return nil, false
	}
	return due[0], false
}

// runPending runs everything that is queued or due, one scan at a time. A
// run always moves its target's next run time forward (success or failure);
// a due target that comes up twice in one pass (its record could not be
// written) waits for the next tick instead of being scanned again at once.
func runPending() {
	ran := map[int64]bool{}
	for i := 0; i < 10000; i++ {
		t, queued := nextTarget()
		if t == nil || (!queued && ran[t.ID]) {
			return
		}
		ran[t.ID] = true
		runOne(t)
	}
}

func runOne(t *db.PortMonitorTarget) {
	stateMu.Lock()
	current = &ScanState{TargetID: t.ID, Target: t.Target, StartedAt: nowFunc().Unix()}
	stateMu.Unlock()
	defer func() {
		stateMu.Lock()
		current = nil
		stateMu.Unlock()
	}()
	setHosts := func(n int) {
		stateMu.Lock()
		if current != nil {
			current.Hosts = n
		}
		stateMu.Unlock()
	}
	sum, err := runTarget(context.Background(), t, setHosts)
	if err != nil {
		log.Printf("[port-monitor] %s: run failed: %v", t.Target, err)
		return
	}
	log.Printf("[port-monitor] %s: %d host(s) scanned, %d opened, %d closed (baseline=%v)",
		t.Target, sum.Hosts, len(sum.Diff.Opened), len(sum.Diff.Closed), sum.Baseline)
}
