package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestActivityLatestReturnsNewestSteps(t *testing.T) {
	dir, err := os.MkdirTemp("", "activity-latest-*")
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(dir, "")
	if err != nil {
		_ = os.RemoveAll(dir)
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() {
		_ = m.Close()
		_ = os.RemoveAll(dir)
	})
	task, err := m.CreateTaskWithOptions("activity latest", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	var ids []int64
	for range 5 {
		id, err := task.Store.AppendActivity(db.Activity{Worker: "work", Kind: "text", Summary: "step"})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopTestServer(t, s, cancel)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		query string
		want  []int64
	}{
		{"&limit=2", ids[:2]},
		{"&limit=2&latest=1", ids[3:]},
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/exploration/activity?task="+task.ID+tc.query, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		var body struct {
			Items []struct {
				Seq int64 `json:"seq"`
			} `json:"items"`
			Cursor int64 `json:"cursor"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s: status=%d: %v", tc.query, rec.Code, err)
		}
		var got []int64
		for _, item := range body.Items {
			got = append(got, item.Seq)
		}
		if !slices.Equal(got, tc.want) || body.Cursor != tc.want[1] {
			t.Errorf("%s: items = %v, cursor = %d, want %v", tc.query, got, body.Cursor, tc.want)
		}
	}
}
