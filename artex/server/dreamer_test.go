package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestDreamerCandidatesReadOnlyRoute(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	td := t.TempDir()
	s := New(ctx, m, td, td, td)
	defer stopTestServer(t, s, cancel)
	task, err := m.CreateTask("memory fixture", "compare records", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	numericID := mustTaskID(t, task.ID)
	defer m.pg.DeleteTask(numericID)
	other, err := m.CreateTask("other fixture", "compare other records", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteTask(mustTaskID(t, other.ID))
	body := json.RawMessage(fmt.Sprintf(`{"task_id":%s,"status":"candidate","origin":"dreamer","sources":[{"task_id":%s,"kind":"activity","id":9007199254740993,"origin":"worker#1","recorded_at":"2026-01-02T03:04:05Z","text":"Original <script>fixture</script> text"}],"proposals":[{"kind":"candidate_fact","text":"Recorded observation","evidence":[{"kind":"activity","id":9007199254740993,"quote":"fixture"}]}]}`, task.ID, task.ID))
	if _, err := m.pg.SaveDreamerBatch(ctx, numericID, strings.Repeat("a", 64), body); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE task_dreamer_batches SET record_ids=ARRAY[9007199254740995] WHERE task_id=$1`, numericID); err != nil {
		t.Fatal(err)
	}
	empty := json.RawMessage(fmt.Sprintf(`{"task_id":%s,"status":"candidate","origin":"dreamer","proposals":[]}`, task.ID))
	for i := range 11 {
		if _, err := m.pg.SaveDreamerBatch(ctx, numericID, fmt.Sprintf("%064x", i), empty); err != nil {
			t.Fatal(err)
		}
	}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	request := func(method, id, suffix string, auth bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/api/tasks/"+id+"/dreamer/candidates"+suffix, nil)
		if auth {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := request("GET", task.ID, "", false); w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous: %d", w.Code)
	}
	w := request("GET", task.ID, "", true)
	if w.Code != 200 {
		t.Fatalf("read: %d %s", w.Code, w.Body)
	}
	var page struct {
		Items []dreamerBatchDTO `json:"items"`
		Next  string            `json:"next_before"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || len(page.Items[0].Proposals) != 1 || !strings.Contains(w.Body.String(), `"record_id":"9007199254740995"`) || page.Next != "" {
		t.Fatalf("empty attempts hid a candidate or its record ID: %s", w.Body)
	}
	if len(page.Items[0].Sources) != 1 || page.Items[0].Sources[0].ID != "9007199254740993" || page.Items[0].Sources[0].RecordedAt != "2026-01-02T03:04:05Z" || page.Items[0].Sources[0].Text != "Original <script>fixture</script> text" {
		t.Fatalf("wrong source: %+v", page)
	}
	if w := request("GET", other.ID, "", true); w.Code != 200 || !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Fatalf("cross-task page: %d %s", w.Code, w.Body)
	}
	for _, tc := range []struct {
		method, id, suffix string
		status             int
	}{{"POST", task.ID, "", 405}, {"GET", "bad", "", 400}, {"GET", "999999999", "", 404}, {"GET", task.ID, "?before=-1", 400}, {"GET", task.ID, "?before=bad", 400}} {
		if w := request(tc.method, tc.id, tc.suffix, true); w.Code != tc.status {
			t.Errorf("%+v: %d %s", tc, w.Code, w.Body)
		}
	}
}
