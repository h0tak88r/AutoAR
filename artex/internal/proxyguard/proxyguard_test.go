package proxyguard

import (
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"
)

func TestSlots(t *testing.T) {
	var s Slots
	first, ok := s.Acquire(2)
	if !ok {
		t.Fatal("first slot refused")
	}
	second, ok := s.Acquire(2)
	if !ok {
		t.Fatal("second slot refused")
	}
	if _, ok := s.Acquire(2); ok || s.Open() != 2 {
		t.Fatalf("third slot granted=%v, open=%d", ok, s.Open())
	}
	first()
	first() // releasing twice frees one slot
	if s.Open() != 1 {
		t.Fatalf("open=%d after a double release, want 1", s.Open())
	}
	if _, ok := s.Acquire(2); !ok {
		t.Error("a freed slot is not given again")
	}
	second()

	var wg sync.WaitGroup
	var many Slots
	for range 200 {
		wg.Go(func() {
			if release, ok := many.Acquire(5); ok {
				if many.Open() > 200 {
					t.Error("count ran away")
				}
				release()
			}
		})
	}
	wg.Wait()
	if many.Open() != 0 {
		t.Errorf("%d slots leaked", many.Open())
	}
}

func TestIdleExpiresOnlyWithoutBytes(t *testing.T) {
	const after = 300 * time.Millisecond
	client, server := net.Pipe()
	defer server.Close()
	expired := make(chan struct{})
	idle := WatchIdle(after, func() { close(expired); client.Close() })
	defer idle.Stop()
	r := idle.Reader(client)
	// Active for three times the limit, with gaps well under it.
	for start := time.Now(); time.Since(start) < 3*after; time.Sleep(after / 10) {
		go func() { _, _ = server.Write([]byte("x")) }()
		if _, err := io.ReadFull(r, make([]byte, 1)); err != nil {
			t.Fatalf("an active tunnel was closed: %v", err)
		}
	}
	select {
	case <-expired:
	case <-time.After(20 * after):
		t.Fatal("a silent tunnel was not closed")
	}
	if _, err := r.Read(make([]byte, 1)); err == nil {
		t.Error("read after expiry succeeded")
	}
}

func TestIdleStop(t *testing.T) {
	fired := make(chan struct{}, 1)
	idle := WatchIdle(50*time.Millisecond, func() { fired <- struct{}{} })
	idle.Stop()
	select {
	case <-fired:
		t.Error("a stopped watch expired")
	case <-time.After(200 * time.Millisecond):
	}
}

func TestEchoMethod(t *testing.T) {
	for m, want := range map[string]bool{
		"GET": false, "PROPFIND": false, "TRACER": false, "": false,
		"TRACE": true, "trace": true, "TRACK": true, "Track": true,
	} {
		if got := EchoMethod(m); got != want {
			t.Errorf("EchoMethod(%q) = %v, want %v", m, got, want)
		}
	}
}

func TestDropHeaders(t *testing.T) {
	h := http.Header{"Proxy_authorization": {"a"}, "Proxy-Authorization": {"b"}, "proxy.authorization": {"c"},
		"Authorization": {"keep"}, "Content_Length": {"keep"}, "X-Proxy-Authorization": {"keep"}}
	DropHeaders(h, "proxy-authorization")
	if len(h) != 3 || h.Get("Authorization") == "" || h.Get("X-Proxy-Authorization") == "" || h["Content_Length"] == nil {
		t.Errorf("left %v", h)
	}
}
