package traffic

import "sync"

// writeLock is a mutex that its holder cannot take again before a goroutine that
// already waits for it. sync.Mutex allows that, and the full-text queue would
// use it: a proxied response would wait for two batches instead of one.
type writeLock struct{ next, held sync.Mutex }

func (l *writeLock) Lock() {
	l.next.Lock()
	l.held.Lock()
	l.next.Unlock()
}

func (l *writeLock) Unlock() { l.held.Unlock() }
