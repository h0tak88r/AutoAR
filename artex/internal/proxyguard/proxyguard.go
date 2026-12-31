// Package proxyguard holds what ARTEX's proxies share: how many CONNECT tunnels
// are open at once, how long one may stay open without moving a byte, the
// methods no proxy forwards and the names under which headers are compared.
package proxyguard

import (
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// MaxOpen is how many tunnels one listener relays at a time. A tunnel holds
	// two sockets and about 75 KiB, so a full table still fits the 256 MiB of a
	// task's proxy container.
	MaxOpen = 1024
	// IdleTimeout closes a tunnel that moved no byte in either direction for
	// this long. A tunnel that is only slow or long-lived (a download, a
	// WebSocket with its pings) is never idle.
	IdleTimeout = 15 * time.Minute
)

// EchoMethod reports TRACE and TRACK. Their answer repeats the request as the
// server got it, with the credentials a proxy may have added to it.
func EchoMethod(method string) bool {
	return strings.EqualFold(method, http.MethodTrace) || strings.EqualFold(method, "TRACK")
}

var separators = strings.NewReplacer("_", "-", ".", "-")

// PlainName is the name under which a header is compared. Servers that map
// headers to variables read Content_Length and Content.Length as
// Content-Length, so a check on the exact name alone misses them.
func PlainName(name string) string { return separators.Replace(strings.ToLower(name)) }

// DropHeaders deletes the headers of h with one of these plain names, in every
// spelling.
func DropHeaders(h http.Header, plain ...string) {
	for name := range h {
		if slices.Contains(plain, PlainName(name)) {
			delete(h, name)
		}
	}
}

// Slots counts the open tunnels of one listener. The zero value is ready.
type Slots struct{ open atomic.Int64 }

// Acquire takes a slot unless limit are taken. release gives it back once,
// however often it is called.
func (s *Slots) Acquire(limit int) (release func(), ok bool) {
	if s.open.Add(1) > int64(limit) {
		s.open.Add(-1)
		return nil, false
	}
	var once sync.Once
	return func() { once.Do(func() { s.open.Add(-1) }) }, true
}

// Open is the number of slots taken.
func (s *Slots) Open() int { return int(s.open.Load()) }

// Idle runs a function when none of its readers returned a byte for a while.
type Idle struct {
	mu      sync.Mutex
	after   time.Duration
	timer   *time.Timer
	stopped bool
}

// WatchIdle calls expire once after has passed without a byte. The caller stops
// it when the tunnel ends.
func WatchIdle(after time.Duration, expire func()) *Idle {
	return &Idle{after: after, timer: time.AfterFunc(after, expire)}
}

// Stop ends the watch so concurrent reads cannot reset the timer.
func (i *Idle) Stop() {
	i.mu.Lock()
	i.stopped = true
	i.timer.Stop()
	i.mu.Unlock()
}

func (i *Idle) touch() {
	i.mu.Lock()
	// Only a watch that is still running is pushed back: one that expired has
	// closed the tunnel already, and one that was stopped must not be reset.
	if !i.stopped && i.timer.Stop() {
		i.timer.Reset(i.after)
	}
	i.mu.Unlock()
}

// Reader returns r with every byte read from it counted as activity.
func (i *Idle) Reader(r io.Reader) io.Reader { return &activeReader{r: r, idle: i} }

type activeReader struct {
	r    io.Reader
	idle *Idle
}

func (a *activeReader) Read(p []byte) (int, error) {
	n, err := a.r.Read(p)
	if n > 0 {
		a.idle.touch()
	}
	return n, err
}
