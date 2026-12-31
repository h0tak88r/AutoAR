package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

func TestExcerptGoal(t *testing.T) {
	t.Parallel()
	short := strings.Repeat("é", goalExcerptRunes)
	dto := TaskDTO{Goal: short}
	excerptGoal(&dto)
	if dto.Goal != short || dto.GoalTruncated {
		t.Fatalf("a goal of %d characters was cut", goalExcerptRunes)
	}
	dto = TaskDTO{Goal: short + "ü"}
	excerptGoal(&dto)
	if dto.Goal != short+"…" || !dto.GoalTruncated || !utf8.ValidString(dto.Goal) {
		t.Fatalf("goal=%q truncated=%v", dto.Goal, dto.GoalTruncated)
	}
}

// The list keeps full goals unless the client asks for excerpts. The detail and
// the search always see the whole goal.
func TestTaskListGoalExcerptAndSearch(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	goal := strings.Repeat("Check https://shop.example.com. ", 400) + "Last word: ZebraFinch, 100% & more ΛΟΓΟΣ İstanbul"
	task, err := m.CreateTaskWithOptions("list excerpt", goal, db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx, jwtKey: []byte("task-list-signing-key")}
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string, v any) string {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		body := rec.Body.String()
		if rec.Code != 200 {
			t.Fatalf("%s: %d %s", path, rec.Code, body)
		}
		if err := json.Unmarshal([]byte(body), v); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		return body
	}
	list := func(query string) TaskDTO {
		t.Helper()
		var resp struct {
			Tasks []TaskDTO `json:"tasks"`
		}
		get("/api/tasks"+query, &resp)
		i := slices.IndexFunc(resp.Tasks, func(dto TaskDTO) bool { return dto.ID == task.ID })
		if i < 0 {
			t.Fatalf("task missing from the list%s", query)
		}
		return resp.Tasks[i]
	}

	if dto := list(""); dto.Goal != goal || dto.GoalTruncated {
		t.Fatalf("default list: %d bytes, truncated=%v", len(dto.Goal), dto.GoalTruncated)
	}
	if body := get("/api/tasks", &struct{}{}); strings.Contains(body, "goal_truncated") {
		t.Fatal("the default list has a new field")
	}
	if dto := list("?goal=excerpt"); !dto.GoalTruncated || !strings.HasSuffix(dto.Goal, "…") ||
		utf8.RuneCountInString(dto.Goal) != goalExcerptRunes+1 {
		t.Fatalf("excerpt: %d characters, truncated=%v", utf8.RuneCountInString(dto.Goal), dto.GoalTruncated)
	}
	var detail TaskDTO
	if get("/api/tasks/"+task.ID, &detail); detail.Goal != goal || detail.GoalTruncated {
		t.Fatalf("detail: %d bytes, truncated=%v", len(detail.Goal), detail.GoalTruncated)
	}

	for q, want := range map[string]bool{
		"zebrafinch":            true, // only at the end of the goal
		"  LAST word: ZEBRA ":   true,
		"100% & more":           true,
		"λογος":                 true, // final sigma
		"λογοσ":                 true,
		"i\u0307stanbul":        true, // as a browser lowers it
		"istanbul":              true,
		"%":                     true, // plain text, not a pattern
		"zebra_inch":            false,
		"shop.example.com. che": true,
		"…":                     false, // the excerpt's mark is not part of the goal
		"":                      false,
	} {
		var resp struct {
			IDs []string `json:"ids"`
		}
		if get("/api/tasks/search?q="+url.QueryEscape(q), &resp); resp.IDs == nil {
			t.Fatalf("search %q: ids is null", q)
		}
		if got := slices.Contains(resp.IDs, task.ID); got != want {
			t.Errorf("search %q: found=%v, want %v", q, got, want)
		}
	}
}

// A retarget can change only text the excerpt lacks. The list then has to say
// so, and the list, the search and the detail must read the goal safely during a
// retarget (run with -race).
func TestTaskListGoalHashAndConcurrentRetarget(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })
	const oldHost, newHost = "old.example.test", "new.example.test"
	goal := strings.Repeat("Check the shop. ", 100) + "Then https://" + oldHost + "/admin"
	task, err := m.CreateTaskWithOptions("tail retarget", goal, db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	get := func(h http.HandlerFunc, path string, v any) {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.SetPathValue("id", task.ID)
		rec := httptest.NewRecorder()
		h(rec, r)
		if err := json.Unmarshal(rec.Body.Bytes(), v); rec.Code != 200 || err != nil {
			t.Errorf("%s: %d, %v", path, rec.Code, err)
		}
	}
	type row struct {
		ID   string `json:"id"`
		Goal string `json:"goal"`
		Hash string `json:"goal_hash"`
	}
	list := func(query string) row {
		var resp struct {
			Tasks []row `json:"tasks"`
		}
		get(s.listTasks, "/api/tasks"+query, &resp)
		i := slices.IndexFunc(resp.Tasks, func(r row) bool { return r.ID == task.ID })
		if i < 0 {
			t.Errorf("task missing from the list%s", query)
			return row{}
		}
		return resp.Tasks[i]
	}
	found := func(q string) bool {
		var resp struct {
			IDs []string `json:"ids"`
		}
		get(s.searchTaskGoals, "/api/tasks/search?q="+q, &resp)
		return slices.Contains(resp.IDs, task.ID)
	}
	retarget := func(from, to string) {
		if _, _, err := s.RetargetTask(ctx, task.ID, from, "https://"+to); err != nil {
			t.Errorf("retarget: %v", err)
		}
	}

	before := list("?goal=excerpt")
	if before.Hash == "" || list("?goal=excerpt").Hash != before.Hash {
		t.Fatalf("goal_hash %q is missing or not stable", before.Hash)
	}
	if full := list(""); full.Hash != "" {
		t.Fatal("the default list has a new field")
	}
	retarget(oldHost, newHost)
	after := list("?goal=excerpt")
	if after.Goal != before.Goal || after.Hash == before.Hash {
		t.Fatalf("after a change of the tail: same excerpt=%v, same hash=%v", after.Goal == before.Goal, after.Hash == before.Hash)
	}
	if found(oldHost) || !found(newHost) {
		t.Fatal("the search does not follow the retarget")
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for _, read := range []func(){
		func() { list("?goal=excerpt") },
		func() { found(newHost) },
		func() { get(s.getTask, "/api/tasks/"+task.ID, &row{}) },
	} {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
					read()
				}
			}
		})
	}
	for range 5 {
		retarget(newHost, oldHost)
		retarget(oldHost, newHost)
	}
	close(stop)
	wg.Wait()
}
