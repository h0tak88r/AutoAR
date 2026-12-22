package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// The activity stream must open (first flushed bytes) before it replays task
// history from the database; until then the task page shows "Reconnecting".
func TestStreamActivityOpensBeforeReplay(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("activity stream open", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := strconv.ParseInt(task.ID, 10, 64); err == nil {
		t.Cleanup(func() { _ = m.pg.DeleteTask(id) })
	}
	s := &Server{m: m, engine: NewEngine(m), ctx: context.Background(), jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), artexUser(t, s), 0)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	first := make(chan string, 1)
	w := &flushNotify{ResponseWriter: rec, notify: func() {
		select {
		case first <- rec.Body.String():
		default:
		}
	}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		s.requireAuth(http.HandlerFunc(s.streamActivity)).ServeHTTP(w, requestWithToken("GET", "/api/activity/stream?task="+task.ID, tok).WithContext(ctx))
		close(done)
	}()
	defer func() { cancel(); <-done }()
	select {
	case body := <-first:
		if body != ": ok\n\n" {
			t.Fatalf("first flush wrote %q, want the stream-open comment \": ok\\n\\n\"", body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("activity stream sent nothing within 5s")
	}
}
