package mcphttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// sessionServer is a Streamable HTTP MCP server that accepts only the session of
// its last initialize and answers 404 to any other, as the spec requires.
type sessionServer struct {
	mu              sync.Mutex
	inits           int
	calls           int
	live            string
	initCode        int // status of the next initialize requests, 0 = accept
	notifyCode      int // status of notifications/initialized, 0 = accept
	deletedSIDs     []string
	deletedVersions []string
	stuck           bool
	problems        []string
}

func (s *sessionServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Method == http.MethodDelete {
		s.deletedSIDs = append(s.deletedSIDs, r.Header.Get("Mcp-Session-Id"))
		s.deletedVersions = append(s.deletedVersions, r.Header.Get("MCP-Protocol-Version"))
		w.WriteHeader(http.StatusNoContent)
		return
	}
	var q rpcRequest
	_ = json.NewDecoder(r.Body).Decode(&q)
	sid := r.Header.Get("Mcp-Session-Id")
	w.Header().Set("Content-Type", "application/json")
	if q.Method == "initialize" {
		if sid != "" || r.Header.Get("MCP-Protocol-Version") != "" {
			s.problems = append(s.problems, "initialize carried state of the old session")
		}
		if s.initCode != 0 {
			w.WriteHeader(s.initCode)
			return
		}
		s.inits++
		s.live = fmt.Sprintf("s%d", s.inits)
		w.Header().Set("Mcp-Session-Id", s.live)
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2025-06-18","capabilities":{}}}`, q.ID)
		return
	}
	if sid != s.live || s.stuck && q.Method == "tools/call" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if q.Method != "tools/call" {
		if q.Method == "notifications/initialized" && s.notifyCode != 0 {
			w.WriteHeader(s.notifyCode)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}
	s.calls++
	fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"content":[{"type":"text","text":"ok"}]}}`, q.ID)
}

func (s *sessionServer) set(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

func newSessionClient(t *testing.T) (*sessionServer, *Client) {
	t.Helper()
	s := &sessionServer{}
	c, err := New(context.Background(), "t", newLocalMCPServer(t, s).URL, nil, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	return s, c
}

// Calls that find the session gone open one new session and are sent again.
func TestExpiredSessionIsRenewed(t *testing.T) {
	s, c := newSessionClient(t)
	s.set(func() { s.live = "" }) // the server restarted
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if out, err := c.Call(context.Background(), "x", nil); err != nil || out != "ok" {
				t.Errorf("call = %q, %v", out, err)
			}
		})
	}
	wg.Wait()
	s.set(func() {
		if s.inits != 2 || s.calls != 8 || len(s.problems) != 0 {
			t.Errorf("inits %d calls %d problems %v, want 2 inits and 8 calls", s.inits, s.calls, s.problems)
		}
	})
}

// A renewal that fails is reported, and the next call tries again.
func TestFailedSessionRenewalIsRetriedByTheNextCall(t *testing.T) {
	s, c := newSessionClient(t)
	s.set(func() { s.live, s.initCode = "", http.StatusServiceUnavailable })
	if _, err := c.Call(context.Background(), "x", nil); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("err = %v, want the 503 of the renewal", err)
	}
	s.set(func() { s.initCode = 0 })
	if out, err := c.Call(context.Background(), "x", nil); err != nil || out != "ok" {
		t.Fatalf("call after the server is back = %q, %v", out, err)
	}
}

// A call that gets 404 also in the new session is not repeated again.
func TestExpiredSessionIsRenewedOnce(t *testing.T) {
	s, c := newSessionClient(t)
	s.set(func() { s.stuck = true })
	if _, err := c.Call(context.Background(), "x", nil); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("err = %v, want the 404", err)
	}
	s.set(func() {
		if s.inits != 2 {
			t.Errorf("inits = %d, want 2", s.inits)
		}
	})
}

// A cancelled call does not wait for the renewal that another call is running.
func TestCancelledCallDoesNotWaitForRenewal(t *testing.T) {
	s, c := newSessionClient(t)
	s.set(func() { s.live = "" })
	c.renewing <- struct{}{} // another call is renewing
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := c.Call(ctx, "x", nil)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want the deadline", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the cancelled call is still waiting")
	}
	<-c.renewing
	if out, err := c.Call(context.Background(), "x", nil); err != nil || out != "ok" {
		t.Fatalf("next call = %q, %v", out, err)
	}
}

// Waiting for another call's renewal respects the client's configured timeout even
// when the caller passed context.Background().
func TestRenewalWaitRespectsConfiguredTimeout(t *testing.T) {
	s, c := newSessionClient(t)
	c.http.Timeout = 100 * time.Millisecond
	s.set(func() { s.live = "" })
	c.renewing <- struct{}{} // another call is renewing
	defer func() { <-c.renewing }()
	done := make(chan error, 1)
	go func() {
		_, err := c.Call(context.Background(), "x", nil)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("call without caller deadline hung waiting on renewal")
	}
}

// If initialize allocates a new session but notifications/initialized fails,
// the abandoned session is released with DELETE and the original client state is kept.
func TestFailedRenewalReleasesAllocatedSession(t *testing.T) {
	s, c := newSessionClient(t)
	s.set(func() {
		s.live = ""
		s.notifyCode = http.StatusServiceUnavailable
	})
	if _, err := c.Call(context.Background(), "x", nil); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("err = %v, want 503", err)
	}
	s.set(func() {
		if len(s.deletedSIDs) != 1 || s.deletedSIDs[0] != "s2" {
			t.Fatalf("deletedSIDs = %v, want [s2]", s.deletedSIDs)
		}
	})
	c.mu.Lock()
	sid := c.sessionID
	c.mu.Unlock()
	if sid != "s1" {
		t.Fatalf("client sessionID = %q, want s1", sid)
	}
}

// If initial New() allocates a session but notifications/initialized fails,
// the abandoned session is released with DELETE before New returns.
func TestFailedInitReleasesAllocatedSession(t *testing.T) {
	t.Run("notify failure deletes allocated session", func(t *testing.T) {
		s := &sessionServer{notifyCode: http.StatusServiceUnavailable}
		srv := newLocalMCPServer(t, s)
		if _, err := New(context.Background(), "t", srv.URL, nil, false, 0); err == nil || !strings.Contains(err.Error(), "503") {
			t.Fatalf("err = %v, want 503", err)
		}
		s.set(func() {
			if len(s.deletedSIDs) != 1 || s.deletedSIDs[0] != "s1" {
				t.Fatalf("deletedSIDs = %v, want [s1]", s.deletedSIDs)
			}
			if len(s.deletedVersions) != 1 || s.deletedVersions[0] != "2025-06-18" {
				t.Fatalf("deletedVersions = %v, want [2025-06-18]", s.deletedVersions)
			}
		})
	})

	t.Run("init failure without session sends no DELETE", func(t *testing.T) {
		s := &sessionServer{initCode: http.StatusServiceUnavailable}
		srv := newLocalMCPServer(t, s)
		if _, err := New(context.Background(), "t", srv.URL, nil, false, 0); err == nil || !strings.Contains(err.Error(), "503") {
			t.Fatalf("err = %v, want 503", err)
		}
		s.set(func() {
			if len(s.deletedSIDs) != 0 {
				t.Fatalf("deletedSIDs = %v, want empty", s.deletedSIDs)
			}
		})
	})

	t.Run("canceled context during notify still releases allocated session", func(t *testing.T) {
		deleted := make(chan string, 1)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		srv := newLocalMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete {
				select {
				case deleted <- r.Header.Get("Mcp-Session-Id"):
				default:
				}
				w.WriteHeader(http.StatusNoContent)
				return
			}
			var q rpcRequest
			_ = json.NewDecoder(r.Body).Decode(&q)
			w.Header().Set("Content-Type", "application/json")
			switch q.Method {
			case "initialize":
				w.Header().Set("Mcp-Session-Id", "s-cancel")
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2025-06-18","capabilities":{}}}`, q.ID)
			case "notifications/initialized":
				cancel()
				<-r.Context().Done()
			}
		}))
		if _, err := New(ctx, "t", srv.URL, nil, false, 0); !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		select {
		case got := <-deleted:
			if got != "s-cancel" {
				t.Fatalf("deleted session = %q, want s-cancel", got)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for async DELETE of allocated session")
		}
	})
}
