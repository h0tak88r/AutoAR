package server

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func proxyTestEndpoint(t *testing.T) (*sharedBrowser, string, func()) {
	t.Helper()
	b := fakeRunning()
	if refused := b.AgentGate(context.Background(), "one", "one", "browser_snapshot"); refused != "" {
		t.Fatal(refused)
	}
	ep, revoke, err := b.IssueMCPEndpoint("one")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.cdpProxy.Close)
	return b, ep, revoke
}

func openProxyWS(t *testing.T, ep string, headers http.Header) *websocket.Conn {
	t.Helper()
	ws, _, err := websocket.DefaultDialer.Dial(ep, headers)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ws.Close() })
	if err := ws.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return ws
}

func TestSharedBrowserCDPOrigin(t *testing.T) {
	t.Parallel()
	b, ep, _ := proxyTestEndpoint(t)
	openProxyWS(t, ep, http.Header{"Origin": {"http://" + b.cdpProxy.addr}})
	for _, origin := range []string{"http://other.invalid", "https://" + b.cdpProxy.addr, "null"} {
		ws, resp, err := websocket.DefaultDialer.Dial(ep, http.Header{"Origin": {origin}})
		if ws != nil {
			_ = ws.Close()
		}
		if resp != nil {
			resp.Body.Close()
		}
		if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
			t.Errorf("expected 403 for origin %q", origin)
		}
	}
}

func requireProxyClosed(t *testing.T, ws *websocket.Conn) {
	t.Helper()
	_, _, err := ws.ReadMessage()
	if e, ok := err.(net.Error); err == nil || (ok && e.Timeout()) {
		t.Fatalf("expected prompt server disconnect, got %v", err)
	}
}

func TestSharedBrowserCDPDisconnect(t *testing.T) {
	t.Parallel()
	for _, reason := range []string{"revoke", "operator", "close", "input", "navigate"} {
		t.Run(reason, func(t *testing.T) {
			b, ep, revoke := proxyTestEndpoint(t)
			first, second := openProxyWS(t, ep, nil), openProxyWS(t, ep, nil)
			_, otherEP, _ := b.cdpProxy.IssueToken("one")
			other := openProxyWS(t, otherEP, nil)
			switch reason {
			case "revoke":
				revoke()
			case "operator":
				_ = b.SetOperator("", true)
				_ = b.SetOperator("", false)
			case "close":
				b.cdpProxy.Close()
			case "input":
				_ = b.Input(context.Background(), "", []sbInput{{Kind: "key"}})
			case "navigate":
				_ = b.Navigate(context.Background(), "", "back", "")
			}
			requireProxyClosed(t, first)
			requireProxyClosed(t, second)
			if reason == "revoke" {
				openProxyWS(t, otherEP, nil)
				b.cdpProxy.Close()
			}
			requireProxyClosed(t, other)
		})
	}
}

func TestSharedBrowserCDPEventAuthorization(t *testing.T) {
	t.Parallel()
	b, ep, _ := proxyTestEndpoint(t)
	reqR, reqW := io.Pipe()
	respR, respW := io.Pipe()
	peer := newPipeCDPTransport(respW, reqR)
	b.mu.Lock()
	b.conn = newPipeCDP(reqW, respR, nil)
	b.mu.Unlock()
	defer b.conn.Close()
	defer peer.Close()
	go func() {
		for {
			raw, err := peer.ReadMessage()
			var command cdpMessage
			if err != nil || json.Unmarshal(raw, &command) != nil {
				return
			}
			result := json.RawMessage(`{"sessionId":"own"}`)
			if command.Method == "Target.attachToBrowserTarget" {
				result = json.RawMessage(`{"sessionId":"browser"}`)
			}
			reply, _ := json.Marshal(cdpMessage{ID: command.ID, SessionID: command.SessionID, Result: result})
			if peer.WriteMessage(reply) != nil {
				return
			}
		}
	}()
	ws := openProxyWS(t, ep, nil)
	// Complete an attach to synchronize the subscription and assign a session.
	if err := ws.WriteJSON(map[string]any{"id": 1, "method": "Target.attachToTarget", "params": map[string]any{"flatten": true, "targetId": "page"}}); err != nil {
		t.Fatal(err)
	}
	var msg cdpMessage
	if err := ws.ReadJSON(&msg); err != nil || msg.ID != 1 || msg.SessionID != "" {
		t.Fatalf("attach reply: %+v, %v", msg, err)
	}
	for _, event := range []string{
		`{"method":"Page.screencastFrame","sessionId":"own"}`,
		`{"method":"Runtime.consoleAPICalled","sessionId":"other"}`,
		`{"method":"Runtime.consoleAPICalled"}`,
		`{"method":"Target.attachedToTarget","params":{"sessionId":"panel"}}`,
		`{"method":"Page.loadEventFired","sessionId":"panel"}`,
		`{"method":"Page.loadEventFired","sessionId":"own"}`,
	} {
		b.conn.broadcastRawEvent([]byte(event))
	}
	if err := ws.ReadJSON(&msg); err != nil || msg.Method != "Page.loadEventFired" {
		t.Fatalf("expected only the assigned session's load event, got %s (%v)", msg.Method, err)
	}
	b.conn.broadcastRawEvent([]byte(`{"sessionId":"browser","method":"Target.attachedToTarget","params":{"sessionId":"auto"}}`))
	b.conn.broadcastRawEvent([]byte(`{"sessionId":"auto","method":"Runtime.executionContextCreated"}`))
	msg = cdpMessage{}
	if err := ws.ReadJSON(&msg); err != nil || msg.Method != "Target.attachedToTarget" || msg.SessionID != "" {
		t.Fatalf("auto-attach event: %+v, %v", msg, err)
	}
	if err := ws.ReadJSON(&msg); err != nil || msg.Method != "Runtime.executionContextCreated" || msg.SessionID != "auto" {
		t.Fatalf("child event: %+v, %v", msg, err)
	}
	b.AgentDone("one")
	if refused := b.AgentGate(context.Background(), "two", "two", "browser_snapshot"); refused != "" {
		t.Fatal(refused)
	}
	b.conn.broadcastRawEvent([]byte(`{"method":"Page.loadEventFired","sessionId":"own"}`))
	requireProxyClosed(t, ws)
}

func TestSharedBrowserCDPConcurrentShutdown(t *testing.T) {
	t.Parallel()
	b, ep, revoke := proxyTestEndpoint(t)
	ws := openProxyWS(t, ep, nil)
	var wg sync.WaitGroup
	wg.Go(revoke)
	wg.Go(func() { _ = b.SetOperator("", true) })
	wg.Go(b.cdpProxy.Close)
	wg.Go(func() { b.conn.broadcastRawEvent([]byte(`{"method":"Page.screencastFrame"}`)) })
	wg.Wait()
	requireProxyClosed(t, ws)
}
