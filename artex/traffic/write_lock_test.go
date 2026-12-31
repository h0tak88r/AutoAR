package traffic

import (
	"slices"
	"testing"
)

// The holder releases the lock and takes it again at once, as the full-text
// queue does between two batches. Whoever waits must come first.
func TestWriteLockGoesToTheWaiter(t *testing.T) {
	t.Parallel()
	var l writeLock
	for range 100 {
		var order []string
		done := make(chan struct{})
		l.Lock()
		go func() {
			defer close(done)
			l.Lock()
			order = append(order, "waiter")
			l.Unlock()
		}()
		waitFor(t, "the waiter to stand in line", func() bool {
			if l.next.TryLock() {
				l.next.Unlock()
				return false
			}
			return true
		})
		l.Unlock()
		l.Lock()
		order = append(order, "holder")
		l.Unlock()
		<-done
		if !slices.Equal(order, []string{"waiter", "holder"}) {
			t.Fatalf("order %v", order)
		}
	}
}
