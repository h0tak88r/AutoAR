package proxyguard

import (
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type byteReader struct{}

func (byteReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	p[0] = 'x'
	return 1, nil
}

func TestIdleStopNeverResurrectsTimer(t *testing.T) {
	const after = 25 * time.Millisecond
	checked := 0
	for i := range 50 {
		var expired atomic.Bool
		start := time.Now()
		idle := WatchIdle(after, func() { expired.Store(true) })
		r := idle.Reader(byteReader{})
		var active atomic.Bool
		active.Store(true)
		var reads atomic.Int64
		var wg sync.WaitGroup
		for range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				buf := make([]byte, 1)
				for active.Load() {
					_, _ = r.Read(buf)
					reads.Add(1)
					runtime.Gosched()
				}
			}()
		}
		for reads.Load() < 20 {
			runtime.Gosched()
		}
		idle.Stop()
		beforeDeadline := time.Since(start) < after/2
		active.Store(false)
		wg.Wait()
		if beforeDeadline {
			checked++
			time.Sleep(2 * after)
			if expired.Load() {
				t.Fatalf("iteration %d: idle timer fired after Stop returned", i)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no iteration completed Stop before half the idle deadline")
	}
}
