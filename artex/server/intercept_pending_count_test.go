package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// The badge count follows the pending list through none, many and a decided
// request, needs a session, and carries none of the contents.
func TestInterceptPendingCount(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	const task = "pending-count-http"
	clean := func() { _, _ = d.Exec("DELETE FROM intercept_pending WHERE task_id=$1", task) }
	clean()
	t.Cleanup(clean)
	s := &Server{m: &Manager{pg: d, interceptor: intercept.New(d)}, jwtKey: []byte("pending-count-signing-key")}
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path, body, token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}
	// count checks the answer against the list the menu used to load.
	count := func() int {
		t.Helper()
		rec := do("GET", "/api/intercept/pending/count", "", token)
		var got struct {
			Count *int `json:"count"`
		}
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &got) != nil || got.Count == nil || rec.Body.Len() > 40 {
			t.Fatalf("count: %d %s", rec.Code, rec.Body)
		}
		var list struct {
			Pending []json.RawMessage `json:"pending"`
		}
		if err := json.Unmarshal(do("GET", "/api/intercept/pending", "", token).Body.Bytes(), &list); err != nil {
			t.Fatal(err)
		}
		if *got.Count != len(list.Pending) {
			t.Fatalf("count=%d, the list has %d", *got.Count, len(list.Pending))
		}
		return *got.Count
	}
	add := func() int64 {
		t.Helper()
		input, _ := json.Marshal(map[string]string{"command": strings.Repeat("echo example; ", 3000)})
		id, err := d.CreateInterceptPending(0, 0, task, "worker", "Bash", input, "")
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	if rec := do("GET", "/api/intercept/pending/count", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("without a session: %d", rec.Code)
	}
	base := count() // rows of other tests may exist
	first := add()
	for range 4 {
		add()
	}
	if got := count(); got != base+5 {
		t.Fatalf("count=%d, want %d", got, base+5)
	}
	if rec := do("POST", "/api/intercept/pending/"+strconv.FormatInt(first, 10)+"/decide", `{"decision":"denied"}`, token); rec.Code != 200 {
		t.Fatalf("decide: %d %s", rec.Code, rec.Body)
	}
	if got := count(); got != base+4 {
		t.Fatalf("count after a decision=%d, want %d", got, base+4)
	}
}
