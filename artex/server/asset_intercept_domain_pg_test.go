package server

import (
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// PG test: needs a PostgreSQL database (ARTEX_PG_DSN); skipped without one.
// A malformed domain pattern is answered 400 on the asset rule API and on the
// task rule API, and nothing is stored; a valid one is stored canonical.
func TestAssetInterceptRuleAPIRefusesMalformedDomainsPG(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	m := &Manager{pg: d, interceptor: intercept.New(d)}
	s := &Server{m: m, jwtKey: []byte("asset-intercept-domain-test-key")}
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	// Every pattern carries the marker label, so the rows this test could leave
	// behind are easy to find and remove.
	const marker = "ivx782"
	stored := func() int {
		t.Helper()
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM asset_intercept_rules WHERE pattern LIKE '%' || $1 || '%'`, marker).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM asset_intercept_rules WHERE pattern LIKE '%' || $1 || '%'`, marker)
	})
	send := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	ruleBody := func(kind, pattern string) string {
		b, _ := json.Marshal(map[string]any{"enabled": true, "kind": kind, "pattern": pattern})
		return string(b)
	}

	bad := []struct{ kind, pattern string }{
		{"exact_domain", "ivx782.example.com.."},
		{"exact_domain", "a..ivx782.example.com"},
		{"exact_domain", "ivx782 .example.com"},
		{"exact_domain", "ivx782\x00.example.com"},
		{"exact_domain", "ivx782"},
		{"domain_suffix", "*.ivx782.example.com.."},
		{"domain_suffix", "ivx782"},
		{"fuzzy_domain", "ivx782..example"},
		{"exact_domain", "*.ivx782.example.com"},
		{"exact_domain", "https://ivx782.example.com"},
		{"exact_domain", "ivx782.example.com:443"},
	}
	before := stored()
	for _, c := range bad {
		rec := send("POST", "/api/asset-intercept/rules", ruleBody(c.kind, c.pattern))
		if rec.Code != 400 {
			t.Errorf("POST asset rule %s %q: %d %s, want 400", c.kind, c.pattern, rec.Code, rec.Body)
		}
		// Validation runs before the task is looked up: no task is needed.
		rec = send("POST", "/api/tasks/999999999/intercept-rules", ruleBody(c.kind, c.pattern))
		if rec.Code != 400 {
			t.Errorf("POST task rule %s %q: %d %s, want 400", c.kind, c.pattern, rec.Code, rec.Body)
		}
	}
	if n := stored(); n != before {
		t.Fatalf("%d malformed rule(s) were stored", n-before)
	}

	rec := send("POST", "/api/asset-intercept/rules", ruleBody("exact_domain", "Ivx782.Example.COM."))
	if rec.Code != 200 {
		t.Fatalf("POST valid asset rule: %d %s", rec.Code, rec.Body)
	}
	var rule db.AssetInterceptRule
	if err := json.Unmarshal(rec.Body.Bytes(), &rule); err != nil {
		t.Fatal(err)
	}
	if rule.Pattern != "ivx782.example.com" {
		t.Fatalf("valid rule stored as %q, want ivx782.example.com", rule.Pattern)
	}
	// An update with a malformed pattern is refused too, and leaves the row.
	rec = send("PUT", "/api/asset-intercept/rules/"+strconv.FormatInt(rule.ID, 10), ruleBody("exact_domain", "ivx782.example.com.."))
	if rec.Code != 400 {
		t.Fatalf("PUT malformed asset rule: %d %s, want 400", rec.Code, rec.Body)
	}
	var pattern string
	if err := d.QueryRow(`SELECT pattern FROM asset_intercept_rules WHERE id=$1`, rule.ID).Scan(&pattern); err != nil {
		t.Fatal(err)
	}
	if pattern != "ivx782.example.com" {
		t.Fatalf("refused update changed the row to %q", pattern)
	}

	// Task rules run through the same validators on create and update, but need
	// a real task so the foreign key is satisfied.
	task, err := d.CreateTaskWithOptions("ivx782 task rule", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	taskPath := "/api/tasks/" + strconv.FormatInt(task.ID, 10) + "/intercept-rules"

	rec = send("POST", taskPath, ruleBody("exact_domain", "Ivx782.Task.Example.COM."))
	if rec.Code != 200 {
		t.Fatalf("POST valid task rule: %d %s", rec.Code, rec.Body)
	}
	var taskRule db.AssetInterceptRule
	if err := json.Unmarshal(rec.Body.Bytes(), &taskRule); err != nil {
		t.Fatal(err)
	}
	if taskRule.Pattern != "ivx782.task.example.com" {
		t.Fatalf("valid task rule stored as %q, want ivx782.task.example.com", taskRule.Pattern)
	}

	rec = send("PUT", taskPath+"/"+strconv.FormatInt(taskRule.ID, 10), ruleBody("exact_domain", "ivx782.task.example.com.."))
	if rec.Code != 400 {
		t.Fatalf("PUT malformed task rule: %d %s, want 400", rec.Code, rec.Body)
	}
	var taskPattern string
	if err := d.QueryRow(`SELECT pattern FROM task_intercept_rules WHERE id=$1`, taskRule.ID).Scan(&taskPattern); err != nil {
		t.Fatal(err)
	}
	if taskPattern != "ivx782.task.example.com" {
		t.Fatalf("refused task update changed the row to %q", taskPattern)
	}

	rec = send("PUT", taskPath+"/"+strconv.FormatInt(taskRule.ID, 10), ruleBody("exact_domain", "Ivx782.Task2.Example.COM."))
	if rec.Code != 200 {
		t.Fatalf("PUT valid task rule: %d %s", rec.Code, rec.Body)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &taskRule); err != nil {
		t.Fatal(err)
	}
	if taskRule.Pattern != "ivx782.task2.example.com" {
		t.Fatalf("valid task update stored as %q, want ivx782.task2.example.com", taskRule.Pattern)
	}
}
