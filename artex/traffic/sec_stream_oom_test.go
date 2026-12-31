package traffic

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// TestSSEStreamBudgetStopsUnboundedBuffer verifies that an SSE response sending
// continuous single-newline lines (never "\n\n") is aborted at maxSSEEventBytes
// instead of growing go-mitmproxy's internal sseReader buffer without bound.
func TestSSEStreamBudgetStopsUnboundedBuffer(t *testing.T) {
	prevEvent, prevStream := maxSSEEventBytes, maxSSEStreamBytes
	maxSSEEventBytes = 128 * 1024
	maxSSEStreamBytes = 1024 * 1024
	t.Cleanup(func() {
		maxSSEEventBytes = prevEvent
		maxSSEStreamBytes = prevStream
	})

	var written atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		chunk := append([]byte("data: "), bytes.Repeat([]byte("A"), 16*1024)...)
		chunk = append(chunk, '\n') // single newline: never "\n\n"
		for i := 0; i < 1024; i++ {
			n, err := w.Write(chunk)
			written.Add(int64(n))
			if err != nil {
				return
			}
			if fl != nil {
				fl.Flush()
			}
		}
	}))
	defer srv.Close()

	tr, _, _ := startProxy(t)
	client := proxyClient(t, tr, tr.PanelProxyURL())
	client.Timeout = 10 * time.Second

	resp, err := client.Get(localhostURL(srv.URL) + "/sse-undelimited")
	if err != nil {
		t.Fatalf("GET SSE: %v", err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if int64(len(got)) > maxSSEEventBytes+64*1024 {
		t.Fatalf("client read %d bytes from undelimited SSE bomb, want <= %d", len(got), maxSSEEventBytes+64*1024)
	}
	if written.Load() >= 8*1024*1024 {
		t.Fatalf("server wrote %d bytes before stream aborted; expected early stop near event cap", written.Load())
	}
}

// TestSSEStreamTotalBudgetStopsInfiniteEvents verifies that a stream of valid
// delimited SSE events stops cleanly at maxSSEStreamBytes.
func TestSSEStreamTotalBudgetStopsInfiniteEvents(t *testing.T) {
	prevEvent, prevStream := maxSSEEventBytes, maxSSEStreamBytes
	maxSSEEventBytes = 64 * 1024
	maxSSEStreamBytes = 128 * 1024
	t.Cleanup(func() {
		maxSSEEventBytes = prevEvent
		maxSSEStreamBytes = prevStream
	})

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		ev := append([]byte("data: "), bytes.Repeat([]byte("B"), 4*1024)...)
		ev = append(ev, '\n', '\n')
		for i := 0; i < 512; i++ {
			if _, err := w.Write(ev); err != nil {
				return
			}
			if fl != nil {
				fl.Flush()
			}
		}
	}))
	defer srv.Close()

	tr, _, _ := startProxy(t)
	client := proxyClient(t, tr, tr.PanelProxyURL())
	client.Timeout = 10 * time.Second

	resp, err := client.Get(localhostURL(srv.URL) + "/sse-infinite")
	if err != nil {
		t.Fatalf("GET SSE: %v", err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if int64(len(got)) > maxSSEStreamBytes+64*1024 {
		t.Fatalf("client read %d bytes from infinite SSE stream, want <= %d", len(got), maxSSEStreamBytes+64*1024)
	}
}

// TestStreamEvictsConsumedLibrarySlices verifies that draining go-mitmproxy's
// WebSocketData.Messages and SSEData.Events clears consumed elements so memory
// does not grow linearly over the lifetime of a stream.
func TestStreamEvictsConsumedLibrarySlices(t *testing.T) {
	ws := &mproxy.WebSocketData{
		Messages: []*mproxy.WebSocketMessage{
			{Type: wsText, Content: []byte("m1"), FromClient: true, Timestamp: time.Now()},
			{Type: wsText, Content: []byte("m2"), FromClient: false, Timestamp: time.Now()},
		},
	}
	wsState := &streamState{kind: "websocket"}
	rows := wsMessagesSince(ws, wsState)
	if len(rows) != 2 {
		t.Fatalf("wsMessagesSince returned %d rows, want 2", len(rows))
	}
	if len(ws.Messages) != 0 || wsState.consumed != 0 {
		t.Fatalf("ws.Messages len=%d consumed=%d after drain, want 0 and 0", len(ws.Messages), wsState.consumed)
	}

	// Second batch continues cleanly after eviction.
	ws.Messages = append(ws.Messages, &mproxy.WebSocketMessage{Type: wsText, Content: []byte("m3"), FromClient: false, Timestamp: time.Now()})
	rows = wsMessagesSince(ws, wsState)
	if len(rows) != 1 || string(rows[0].payload) != "m3" || len(ws.Messages) != 0 {
		t.Fatalf("second ws drain got rows=%d len=%d", len(rows), len(ws.Messages))
	}

	sse := &mproxy.SSEData{
		Events: []*mproxy.SSEEvent{
			{Event: "msg", Data: "e1", Raw: "data: e1", Time: time.Now()},
			{Event: "msg", Data: "e2", Raw: "data: e2", Time: time.Now()},
		},
	}
	sseState := &streamState{kind: "sse"}
	erows := sseEventsSince(sse, sseState)
	if len(erows) != 2 {
		t.Fatalf("sseEventsSince returned %d rows, want 2", len(erows))
	}
	if len(sse.Events) != 0 || sseState.consumed != 0 {
		t.Fatalf("sse.Events len=%d consumed=%d after drain, want 0 and 0", len(sse.Events), sseState.consumed)
	}
}

// TestWebSocketStreamBudgetClosesOversizedStream verifies both single oversized
// WSS frames (via ServerConnected boundedReadConn) and multi-message floods
// (via WebSocketMessage byte budget) terminate the proxied stream instead of
// running unbounded.
func TestWebSocketStreamBudgetClosesOversizedStream(t *testing.T) {
	prevWS := maxWSStreamBytes
	maxWSStreamBytes = 64 * 1024
	t.Cleanup(func() { maxWSStreamBytes = prevWS })

	t.Run("single_oversized_frame_wss", func(t *testing.T) {
		upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer c.Close()
			// Send one frame much larger than maxWSStreamBytes + wsHandshakeHeadroom.
			_ = c.WriteMessage(websocket.BinaryMessage, bytes.Repeat([]byte("Z"), 512*1024))
		}))
		defer srv.Close()

		tr, _, _ := startProxy(t)
		target := "wss://" + strings.TrimPrefix(localhostURL(srv.URL), "https://") + "/bigframe"
		c, _, err := wsDialer(t, tr, tr.PanelProxyURL()).Dial(target, nil)
		if err != nil {
			t.Fatalf("dial wss: %v", err)
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, msg, err := c.ReadMessage()
		if err == nil {
			t.Fatalf("oversized single WSS frame (%d bytes) unexpectedly delivered instead of closing at budget", len(msg))
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			t.Fatalf("oversized single WSS frame timed out instead of terminating stream: %v", err)
		}
	})

	t.Run("multi_message_flood_wss", func(t *testing.T) {
		upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer c.Close()
			chunk := bytes.Repeat([]byte("M"), 8*1024)
			for i := 0; i < 64; i++ {
				if err := c.WriteMessage(websocket.TextMessage, chunk); err != nil {
					return
				}
			}
		}))
		defer srv.Close()

		tr, _, _ := startProxy(t)
		target := "wss://" + strings.TrimPrefix(localhostURL(srv.URL), "https://") + "/flood"
		c, _, err := wsDialer(t, tr, tr.PanelProxyURL()).Dial(target, nil)
		if err != nil {
			t.Fatalf("dial wss: %v", err)
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		var total int
		var termErr error
		for {
			_, msg, rerr := c.ReadMessage()
			total += len(msg)
			if rerr != nil {
				termErr = rerr
				break
			}
		}
		var ne net.Error
		if errors.As(termErr, &ne) && ne.Timeout() {
			t.Fatalf("WebSocket flood timed out after %d bytes instead of terminating stream: %v", total, termErr)
		}
		if total >= 64*8*1024 {
			t.Fatalf("client received all %d bytes from WebSocket flood; expected stream to close at budget", total)
		}
	})
}
