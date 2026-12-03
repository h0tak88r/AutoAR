package aem

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// The AEM probes run in nested path x suffix x extension loops and close the
// response with `defer`, which only fires when the whole loop returns. Request
// therefore drains and closes the live body itself and hands back an in-memory
// one: without that, hundreds of bodies (and their connections) stayed open at
// once and the transport could never reuse a connection.
func TestRequestDrainsBodyAndReusesConnection(t *testing.T) {
	var conns atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound) // the common case: a probe that misses
		_, _ = io.WriteString(w, "not found")
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			conns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	c, err := NewHTTPClient("", false)
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}

	// Mirror a probe loop exactly: nothing is closed inside the loop, and on the
	// miss path (the common one) the body is never read either — the probes only
	// read it when the status matches. Leaving the body unread AND unclosed is
	// what pinned a connection per iteration.
	for i := 0; i < 20; i++ {
		resp, err := c.Get(srv.URL+"/probe", nil)
		if err != nil {
			t.Fatalf("Get %d: %v", i, err)
		}
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("status = %d, want 404", resp.StatusCode)
		}
	}

	// The body is still readable for the callers that do look at it.
	resp, err := c.Get(srv.URL+"/probe", nil)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(b) != "not found" {
		t.Fatalf("body = %q, want %q", b, "not found")
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if n := conns.Load(); n > 2 {
		t.Errorf("opened %d connections for 20 sequential requests; bodies are not being released", n)
	}
}
