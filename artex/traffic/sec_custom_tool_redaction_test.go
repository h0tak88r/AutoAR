package traffic

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/traffic/rewrite"
	actool "github.com/Autumn-27/norma/tool"
)

// When a custom HTTP tool pins its recording-proxy connection with
// WithCustomToolRedaction, the real secret headers and body reach the target
// unmodified, while exchange_bodies, ex_fts, and task-scoped traffic tools
// store and return only CustomToolRedactedValue.
func TestCustomToolRedactionMasksSecretsInStorageAndScopedTools(t *testing.T) {
	const (
		secretAuth = "Bearer CUSTOM_TOOL_SECRET_123"
		secretKey  = "API_KEY_SECRET_456"
		secretBody = `{"password":"BODY_SECRET_789"}`
	)
	type observedReq struct {
		auth  string
		key   string
		pub   string
		added string
		body  string
		count int
	}
	var (
		mu   sync.Mutex
		seen = make(map[string]*observedReq)
	)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		rec := seen[r.URL.Path]
		if rec == nil {
			rec = &observedReq{}
			seen[r.URL.Path] = rec
		}
		rec.auth = r.Header.Get("Authorization")
		rec.key = r.Header.Get("X-Api-Key")
		rec.pub = r.Header.Get("X-Public")
		rec.added = r.Header.Get("X-Added")
		rec.body = string(b)
		rec.count++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer target.Close()

	tr, _, proxyURL := startProxy(t)
	pin := &pinRoutes{routes: map[string]string{
		"tool.example:80": strings.TrimPrefix(target.URL, "http://"),
	}}

	sendPinned := func(taskID, path string) {
		t.Helper()
		client := pinnedClientForTaskContext(t, tr, proxyURL, taskID, pin, func(ctx context.Context) context.Context {
			return WithCustomToolRedaction(ctx, []string{"Authorization", "x-api-key"}, true)
		})
		req, err := http.NewRequest(http.MethodPost, "http://tool.example"+path, strings.NewReader(secretBody))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", secretAuth)
		req.Header.Set("X-Api-Key", secretKey)
		req.Header.Set("X-Public", "visible-public-value")
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST %s status = %d", path, resp.StatusCode)
		}
	}

	// 1. Plain task-attributed pinned request (no rewrite rules).
	sendPinned("42", "/secret-plain")

	// 2. Request with an active rewrite rule (exercises sink.Response path).
	tr.SetRewriteRules(rules(t, nil, nil, rewrite.Rule{
		ID:       11,
		Phase:    rewrite.PhaseRequest,
		Matchers: rewrite.Matchers{Host: "tool.example"},
		Actions:  []rewrite.Action{{Type: rewrite.ActionSetHeader, Name: "X-Added", Value: "1"}},
	}))
	sendPinned("42", "/secret-rewritten")
	tr.SetRewriteRules(nil)

	// 3. Unattributed pinned request (taskID == "") must still keep redaction.
	sendPinned("", "/secret-unattributed")

	mu.Lock()
	for _, tc := range []struct {
		path      string
		wantAdded string
	}{
		{"/secret-plain", ""},
		{"/secret-rewritten", "1"},
		{"/secret-unattributed", ""},
	} {
		rec := seen[tc.path]
		if rec == nil || rec.count != 1 || rec.auth != secretAuth || rec.key != secretKey || rec.pub != "visible-public-value" || rec.body != secretBody || rec.added != tc.wantAdded {
			t.Fatalf("target %s saw %+v, want count=1 auth=%q key=%q pub=%q body=%q added=%q",
				tc.path, rec, secretAuth, secretKey, "visible-public-value", secretBody, tc.wantAdded)
		}
	}
	mu.Unlock()

	for _, path := range []string{"/secret-plain", "/secret-rewritten", "/secret-unattributed"} {
		waitFor(t, "recorded "+path, func() bool {
			var n int
			return tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE url=?`, "http://tool.example"+path).Scan(&n) == nil && n == 1
		})
	}
	if tr.ftsq != nil {
		tr.ftsq.wait()
	}

	// Verify Task 42's ScopedTools traffic_search + traffic_get see redacted values only.
	tools := tr.ScopedTools(func(context.Context) []int64 { return []int64{42} })
	findTool := func(name string) actool.CoreTool {
		for _, tl := range tools {
			if tl.Name() == name {
				return tl
			}
		}
		t.Fatalf("tool %s not found", name)
		return nil
	}

	searchTool := findTool("traffic_search")
	getTool := findTool("traffic_get")

	searchRes, err := searchTool.Call(context.Background(), json.RawMessage(`{"host":"tool.example","limit":10}`), nil)
	if err != nil || searchRes.IsError {
		t.Fatalf("traffic_search failed: err=%v out=%s", err, searchRes.Flatten())
	}
	searchFlat := searchRes.Flatten()
	if !strings.Contains(searchFlat, "/secret-plain") || !strings.Contains(searchFlat, "/secret-rewritten") {
		t.Fatalf("scoped traffic_search missing task-42 exchanges:\n%s", searchFlat)
	}
	if strings.Contains(searchFlat, "/secret-unattributed") {
		t.Fatalf("scoped traffic_search leaked unattributed exchange:\n%s", searchFlat)
	}
	for _, secret := range []string{"CUSTOM_TOOL_SECRET_123", "API_KEY_SECRET_456", "BODY_SECRET_789"} {
		res, err := searchTool.Call(context.Background(), json.RawMessage(`{"host":"tool.example","body_contains":"`+secret+`"}`), nil)
		if err != nil {
			t.Fatalf("traffic_search body_contains %s: %v", secret, err)
		}
		if strings.Contains(res.Flatten(), "tool.example") {
			t.Fatalf("traffic_search matched redacted secret %q: %s", secret, res.Flatten())
		}
	}

	wantTaskByURL := map[string]string{
		"http://tool.example/secret-plain":        "42",
		"http://tool.example/secret-rewritten":    "42",
		"http://tool.example/secret-unattributed": "",
	}
	rows, err := tr.DB().Query(`SELECT id, url, task_id FROM exchanges WHERE host='tool.example' ORDER BY url`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	rowCount := 0
	scopedGets := 0
	for rows.Next() {
		var id, rawURL, taskID string
		if err := rows.Scan(&id, &rawURL, &taskID); err != nil {
			t.Fatal(err)
		}
		rowCount++
		wantTask, ok := wantTaskByURL[rawURL]
		if !ok {
			t.Fatalf("unexpected recorded url %q", rawURL)
		}
		if taskID != wantTask {
			t.Fatalf("exchange %s (%s) task_id = %q, want %q", id, rawURL, taskID, wantTask)
		}
		reqText, _, err := tr.Get(id)
		if err != nil {
			t.Fatalf("Get(%s): %v", id, err)
		}
		if !strings.Contains(reqText, CustomToolRedactedValue) {
			t.Fatalf("exchange %s missing redaction marker:\n%s", id, reqText)
		}
		if !strings.Contains(reqText, "visible-public-value") {
			t.Fatalf("exchange %s lost non-secret header:\n%s", id, reqText)
		}
		for _, secret := range []string{"CUSTOM_TOOL_SECRET_123", "API_KEY_SECRET_456", "BODY_SECRET_789"} {
			if strings.Contains(reqText, secret) {
				t.Fatalf("exchange %s leaked secret %q in Get():\n%s", id, secret, reqText)
			}
		}
		if wantTask == "42" {
			scopedGets++
			got, err := getTool.Call(context.Background(), json.RawMessage(`{"id":"`+id+`"}`), nil)
			if err != nil || got.IsError {
				t.Fatalf("traffic_get(%s): err=%v out=%s", id, err, got.Flatten())
			}
			flat := got.Flatten()
			if !strings.Contains(flat, CustomToolRedactedValue) {
				t.Fatalf("traffic_get(%s) missing redaction marker:\n%s", id, flat)
			}
			for _, secret := range []string{"CUSTOM_TOOL_SECRET_123", "API_KEY_SECRET_456", "BODY_SECRET_789"} {
				if strings.Contains(flat, secret) {
					t.Fatalf("traffic_get(%s) leaked secret %q:\n%s", id, secret, flat)
				}
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if rowCount != 3 || scopedGets != 2 {
		t.Fatalf("verified rowCount=%d scopedGets=%d, want 3 and 2", rowCount, scopedGets)
	}

	// Verify raw SQLite exchange_bodies and ex_fts contain zero secret bytes.
	for _, secret := range []string{"CUSTOM_TOOL_SECRET_123", "API_KEY_SECRET_456", "BODY_SECRET_789"} {
		var bodyHits int
		if err := tr.DB().QueryRow(`SELECT count(*) FROM exchange_bodies WHERE req_head LIKE ? OR CAST(req_body AS TEXT) LIKE ?`,
			"%"+secret+"%", "%"+secret+"%").Scan(&bodyHits); err != nil {
			t.Fatal(err)
		}
		if bodyHits != 0 {
			t.Fatalf("exchange_bodies contains secret %q in %d row(s)", secret, bodyHits)
		}
		if tr.fts {
			var ftsHits int
			if err := tr.DB().QueryRow(`SELECT count(*) FROM ex_fts WHERE ex_fts MATCH ?`, ftsQuote(secret)).Scan(&ftsHits); err != nil {
				t.Fatal(err)
			}
			if ftsHits != 0 {
				t.Fatalf("ex_fts contains secret %q in %d row(s)", secret, ftsHits)
			}
		}
	}
}
