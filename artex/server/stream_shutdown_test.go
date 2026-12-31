package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sidequestion"
)

// shutdownWithOpenStream opens target as a browser tab does, stops the server
// the way cmd/artex does (cancel its context, then http.Server.Shutdown) and
// reports what Shutdown returned.
func shutdownWithOpenStream(t *testing.T, s *Server, stop context.CancelFunc, h http.HandlerFunc, target string) error {
	t.Helper()
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), artexUser(t, s), 0)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.requireAuth(h))
	defer srv.Close()
	req, err := http.NewRequestWithContext(t.Context(), "GET", srv.URL+target, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := srv.Client().Do(req) // returns once the stream has sent its headers
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("GET %s: status %d body=%s", target, resp.StatusCode, body)
	}
	stop()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	return srv.Config.Shutdown(ctx)
}

// An open event stream must end with the server. http.Server.Shutdown waits for
// active requests, so a stream that ignores the stop holds it until the
// deadline and turns a normal stop into a failed one.
func TestOpenStreamsDoNotBlockShutdown(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, target string
		h            func(*Server) http.HandlerFunc
	}{
		{"logs", "/api/logs/stream", func(s *Server) http.HandlerFunc { return s.streamLogs }},
		{"browser", "/api/browser/stream", func(s *Server) http.HandlerFunc { return s.browserStream }},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			s := &Server{ctx: ctx, jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
			s.browser = newSharedBrowser(ctx, sharedBrowserConfig{})
			if err := shutdownWithOpenStream(t, s, stop, c.h(s), c.target); err != nil {
				t.Errorf("shutdown with the stream open: %v", err)
			}
		})
	}
}

// A client that stops reading blocks the handler inside a write, where it cannot see
// that the server stops.
func TestStalledStreamDoesNotBlockShutdown(t *testing.T) {
	t.Parallel()
	sink := &logSinkT{cap: 64}
	for range sink.cap {
		sink.add(LogLine{Text: strings.Repeat("x", 1<<20)}) // more than the socket buffers hold
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	s := &Server{ctx: ctx, jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
	h := func(w http.ResponseWriter, r *http.Request) { s.streamLogsFrom(w, r, sink) }
	if err := shutdownWithOpenStream(t, s, stop, h, "/api/logs/stream"); err != nil {
		t.Errorf("shutdown with a client that does not read: %v", err)
	}
}

func TestOpenActivityStreamDoesNotBlockShutdown(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("activity stream shutdown", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := strconv.ParseInt(task.ID, 10, 64); err == nil {
		t.Cleanup(func() { _ = m.pg.DeleteTask(id) })
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx, jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
	if err := shutdownWithOpenStream(t, s, stop, s.streamActivity, "/api/activity/stream?task="+task.ID); err != nil {
		t.Errorf("shutdown with the stream open: %v", err)
	}
}

// The replay can also wait inside a query, for example behind a table lock.
func TestBlockedReplayQueryDoesNotBlockShutdown(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("blocked activity replay", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := strconv.ParseInt(task.ID, 10, 64); err == nil {
		t.Cleanup(func() { _ = m.pg.DeleteTask(id) })
	}
	// The lock outlasts the shutdown limit, but not forever: a failing run must end too.
	lockCtx, unlock := context.WithTimeout(t.Context(), 12*time.Second)
	defer unlock()
	tx, err := m.pg.BeginTx(lockCtx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`LOCK TABLE activity IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx, jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
	stopInQuery := func() {
		waitForPGLockWaiter(t, m.pg, "%FROM activity WHERE exploration_id=%ORDER BY id LIMIT%")
		stop()
	}
	if err := shutdownWithOpenStream(t, s, stopInQuery, s.streamActivity, "/api/activity/stream?task="+task.ID); err != nil {
		t.Errorf("shutdown during the replay query: %v", err)
	}
}

// runningSideQuestion stores a side question that has no answer yet and returns its id.
func runningSideQuestion(t *testing.T, m *Manager) string {
	t.Helper()
	conv, err := m.pg.CreateConversation("mainagent", "blocked side question", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteConversation(conv.ID) })
	snap := sidequestion.Snapshot{Parent: sidequestion.Parent{ConversationID: conv.ID}, RunID: 1, Version: 1, CapturedAt: time.Now().UTC()}
	if err := m.pg.SaveSideSnapshot(t.Context(), snap); err != nil {
		t.Fatal(err)
	}
	e, _, err := m.pg.StartSideRequest(t.Context(), snap, "blocked", "still running")
	if err != nil {
		t.Fatal(err)
	}
	return e.ID
}

// A side question stream reads its row before it opens and then on every poll.
// Either query can wait behind a lock.
func TestBlockedSideQueryDoesNotBlockShutdown(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	id := runningSideQuestion(t, m)
	for _, c := range []struct {
		name      string
		lockFirst bool
	}{{"first query", true}, {"poll", false}} {
		t.Run(c.name, func(t *testing.T) {
			// The lock outlasts the shutdown limit, but not forever: a failing run must end too.
			lockCtx, unlock := context.WithTimeout(t.Context(), 12*time.Second)
			defer unlock()
			tx, err := m.pg.BeginTx(lockCtx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			lock := func() {
				if _, err := tx.Exec(`LOCK TABLE side_question_requests IN ACCESS EXCLUSIVE MODE`); err != nil {
					t.Fatal(err)
				}
			}
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			s := &Server{m: m, ctx: ctx, jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
			h := func(w http.ResponseWriter, r *http.Request) {
				r.SetPathValue("requestID", id)
				if c.lockFirst {
					w.(http.Flusher).Flush() // the client must have its headers while the first query waits
				}
				s.sideEvents(w, r)
			}
			if c.lockFirst {
				lock()
			}
			stopInQuery := func() {
				if !c.lockFirst {
					lock()
				}
				waitForPGLockWaiter(t, m.pg, "%FROM side_question_requests WHERE id=%")
				stop()
			}
			if err := shutdownWithOpenStream(t, s, stopInQuery, h, "/api/side-questions/"+id+"/events"); err != nil {
				t.Errorf("shutdown during the query: %v", err)
			}
		})
	}
}

// Every session check of a stream can wait behind a lock as well: the one that opens it
// (requireAuth) and the ones that repeat while it runs. The read waits for a table lock,
// the last_seen_at update for a row lock.
func TestBlockedSessionCheckEndsWithServer(t *testing.T) {
	testBlockedSessionCheckEnds(t, func(stop, _ context.CancelFunc) { stop() })
}

// The server can stay up for days, so the check must not wait for a client that left.
func TestBlockedSessionCheckEndsWithClient(t *testing.T) {
	testBlockedSessionCheckEnds(t, func(_, leave context.CancelFunc) { leave() })
}

// testBlockedSessionCheckEnds calls end while each session check waits for a lock. The
// handler must return before the lock is released, and the session must stay valid.
func testBlockedSessionCheckEnds(t *testing.T, end func(stop, leave context.CancelFunc)) {
	s, login := sessionTestServer(t)
	s.engine = NewEngine(s.m)
	task, err := s.m.CreateTask("blocked session check", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := strconv.ParseInt(task.ID, 10, 64); err == nil {
		t.Cleanup(func() { _ = s.m.pg.DeleteTask(id) })
	}
	if _, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Summary: "step"}); err != nil {
		t.Fatal(err)
	}
	id := runningSideQuestion(t, s.m)
	tok := login()
	for _, lock := range []struct{ name, query, waiter string }{
		{"read", `LOCK TABLE user_sessions IN ACCESS EXCLUSIVE MODE`, "%FROM user_sessions s JOIN users u%"},
		{"update", `SELECT 1 FROM user_sessions FOR UPDATE`, "%UPDATE user_sessions s SET last_seen_at%"},
	} {
		for _, c := range []struct {
			name string
			h    http.Handler
		}{
			{"opening", s.requireAuth(http.HandlerFunc(s.sideEvents))},
			{"side question", http.HandlerFunc(s.sideEvents)},
			{"activity", http.HandlerFunc(s.streamActivity)},
			{"logs", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.streamLogsFrom(w, r, &logSinkT{}) })},
		} {
			t.Run(lock.name+"/"+c.name, func(t *testing.T) {
				ctx, stop := context.WithCancel(t.Context())
				defer stop()
				s.ctx = ctx
				reqCtx, leave := context.WithCancel(t.Context())
				defer leave()
				s.sessCache.revokedAll() // the next check reads and updates the row
				sessionErrLogAt.Store(0) // the next store failure is logged
				tx, err := s.m.pg.BeginTx(t.Context(), nil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := tx.Exec(lock.query); err != nil {
					t.Fatal(err)
				}
				req := withPrincipal(requestWithToken("GET", "/api/stream?task="+task.ID, tok).WithContext(reqCtx), Principal{})
				req.SetPathValue("requestID", id)
				w := httptest.NewRecorder()
				done := make(chan struct{})
				go func() {
					defer close(done)
					c.h.ServeHTTP(w, req)
				}()
				defer func() { // a failing run must end too
					stop()
					_ = tx.Rollback()
					<-done
				}()
				waitForPGLockWaiter(t, s.m.pg, lock.waiter)
				end(stop, leave)
				select {
				case <-done:
				case <-time.After(2 * time.Second):
					t.Error("the handler still waits for the lock")
				}
				_ = tx.Rollback()
				<-done
				if w.Code == 401 { // the console signs out on a 401
					t.Error("the cancelled check answered 401")
				}
				if sessionErrLogAt.Load() != 0 {
					t.Error("the cancelled check was logged as a store failure")
				}
				if !s.sessionOK(t.Context(), tok) {
					t.Error("the session is no longer accepted")
				}
			})
		}
	}
}

// A request can still be served when its session check starts after the stop. The check
// must work then, and a lock must not make it wait until the shutdown limit.
func TestSessionCheckAfterServerStop(t *testing.T) {
	s, login := sessionTestServer(t)
	tok := login()
	ctx, stop := context.WithCancel(t.Context())
	stop()
	s.ctx = ctx
	if got := protectedStatus(s, tok); got != 200 {
		t.Errorf("request after the stop: status %d, want 200", got)
	}
	s.sessCache.revokedAll() // the next check reads the row again
	// A check without a limit gets the row, and answers 200, once this lock expires.
	lockCtx, unlock := context.WithTimeout(t.Context(), 5*time.Second)
	defer unlock()
	tx, err := s.m.pg.BeginTx(lockCtx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`LOCK TABLE user_sessions IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	if got := protectedStatus(s, tok); got != 503 {
		t.Errorf("request after the stop, behind a lock: status %d, want 503", got)
	}
}

// replayWriter counts the activity events written to it. onEvent and onFlush
// decide the result of each event write and of the flush that follows it.
type replayWriter struct {
	*httptest.ResponseRecorder
	events           int
	onEvent, onFlush func() error
}

func (w *replayWriter) Write(b []byte) (int, error) {
	if bytes.HasPrefix(b, []byte("id: ")) {
		w.events++
		if err := w.onEvent(); err != nil {
			return 0, err
		}
	}
	return w.ResponseRecorder.Write(b)
}

func (w *replayWriter) FlushError() error {
	if w.events == 0 {
		return nil
	}
	return w.onFlush()
}

// A long backlog must not keep the handler busy once nobody can receive it: the
// replay ends at the first failed write or flush, and when the server stops.
func TestActivityReplayStopsEarly(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("activity replay", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := strconv.ParseInt(task.ID, 10, 64); err == nil {
		t.Cleanup(func() { _ = m.pg.DeleteTask(id) })
	}
	for i := range 501 { // one more than a replay batch
		if _, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Summary: fmt.Sprint(i)}); err != nil {
			t.Fatal(err)
		}
	}
	ok := func() error { return nil }
	fail := func() error { return errors.New("client gone") }
	for _, tc := range []struct {
		name             string
		body             io.Reader
		onEvent, onFlush func() error
		stopAt, want     int
	}{
		{name: "write fails", onEvent: fail, onFlush: ok, want: 1},
		{name: "flush fails", onEvent: ok, onFlush: fail, want: 1},
		{name: "flush fails behind the body limit", body: strings.NewReader("{}"), onEvent: ok, onFlush: fail, want: 1},
		{name: "server stops", onEvent: ok, onFlush: ok, stopAt: 1, want: 1},
		{name: "server stops at the end of a batch", onEvent: ok, onFlush: ok, stopAt: 500, want: 500},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			s := &Server{m: m, engine: NewEngine(m), ctx: ctx, jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
			tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), artexUser(t, s), 0)
			if err != nil {
				t.Fatal(err)
			}
			w := &replayWriter{ResponseRecorder: httptest.NewRecorder(), onEvent: tc.onEvent}
			w.onFlush = func() error {
				if w.events == tc.stopAt {
					stop()
				}
				return tc.onFlush()
			}
			reqCtx, cancel := context.WithTimeout(t.Context(), 10*time.Second) // ends a handler that keeps going
			defer cancel()
			req := httptest.NewRequestWithContext(reqCtx, "GET", "/api/activity/stream?task="+task.ID, tc.body)
			req.Header.Set("Authorization", "Bearer "+tok)
			limitRequestBody(s.requireAuth(http.HandlerFunc(s.streamActivity))).ServeHTTP(w, req)
			if w.events != tc.want {
				t.Errorf("events written = %d, want %d", w.events, tc.want)
			}
		})
	}
}
