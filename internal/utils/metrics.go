package utils

import (
	"sync"
	"sync/atomic"
	"time"
)

// Metrics holds the process-wide scan counters.
//
// These used to be write-only: the domain and subdomain scanners incremented
// them, but GetSnapshot and MetricsSnapshot were unreachable, so nothing ever
// read a counter back and /metrics computed its own numbers instead. The
// snapshot is now served by the API's /metrics handler.
//
// Counters that nothing incremented were removed rather than reported as a
// permanent zero: FailedScans, TotalErrors, ScanErrors, FilesSent and
// FilesFailedSend, with their Increment* methods. A failed-scan counter would
// need every early-return path in the scanners to be instrumented first; today
// a scan that fails simply never reaches IncrementCompletedScans, so
// TotalScans - CompletedScans - ActiveScans is where that information lives.
type Metrics struct {
	mu sync.RWMutex

	// Scan counters. ActiveScans/CompletedScans/TotalScans are accessed
	// atomically; LastScanTime is guarded by mu.
	ActiveScans    int32
	CompletedScans int64
	TotalScans     int64

	StartTime    time.Time
	LastScanTime time.Time
}

var (
	// GlobalMetrics is the global metrics instance. Use GetMetrics/InitMetrics
	// rather than reading it directly — a bare read races with the sync.Once
	// write below.
	GlobalMetrics *Metrics
	metricsOnce   sync.Once
)

// InitMetrics initializes the global singleton [Metrics] instance.
func InitMetrics() *Metrics {
	metricsOnce.Do(func() {
		GlobalMetrics = &Metrics{
			StartTime: time.Now(),
		}
	})
	return GlobalMetrics
}

// GetMetrics returns the global singleton [Metrics] instance, initializing it if necessary.
// It always goes through InitMetrics: reading GlobalMetrics first raced with the
// sync.Once write inside InitMetrics, and the Once already makes the call cheap.
func GetMetrics() *Metrics {
	return InitMetrics()
}

// IncrementActiveScans marks a scan as started.
func (m *Metrics) IncrementActiveScans() {
	atomic.AddInt32(&m.ActiveScans, 1)
	atomic.AddInt64(&m.TotalScans, 1)
}

// DecrementActiveScans marks a scan as no longer running, however it ended.
func (m *Metrics) DecrementActiveScans() {
	atomic.AddInt32(&m.ActiveScans, -1)
}

// IncrementCompletedScans records a scan that finished successfully.
func (m *Metrics) IncrementCompletedScans() {
	atomic.AddInt64(&m.CompletedScans, 1)
	m.mu.Lock()
	m.LastScanTime = time.Now()
	m.mu.Unlock()
}

// GetSnapshot returns a point-in-time copy of the counters.
func (m *Metrics) GetSnapshot() MetricsSnapshot {
	m.mu.RLock()
	last := m.LastScanTime
	start := m.StartTime
	m.mu.RUnlock()

	return MetricsSnapshot{
		ActiveScans:    atomic.LoadInt32(&m.ActiveScans),
		CompletedScans: atomic.LoadInt64(&m.CompletedScans),
		TotalScans:     atomic.LoadInt64(&m.TotalScans),
		Uptime:         time.Since(start).Seconds(),
		LastScanTime:   last,
	}
}

// MetricsSnapshot is a point-in-time snapshot of metrics
type MetricsSnapshot struct {
	ActiveScans    int32     `json:"active_scans"`
	CompletedScans int64     `json:"completed_scans"`
	TotalScans     int64     `json:"total_scans"`
	Uptime         float64   `json:"uptime_seconds"`
	LastScanTime   time.Time `json:"last_scan_time"`
}
