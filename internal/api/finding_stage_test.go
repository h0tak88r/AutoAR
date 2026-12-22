package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
)

func TestFindingSetStage(t *testing.T) {
	withTestSQLite(t)
	f := &db.Finding{Title: "stage me", FKey: "k-stage", Status: "discovered", Severity: "high",
		Evidence: `{"request":"GET /x HTTP/1.1","response":"HTTP/1.1 200 OK"}`}
	if err := db.CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/api/findings/:id/stage", apiFindingSetStage)
	set := func(stage string) int {
		body, _ := json.Marshal(map[string]string{"stage": stage})
		req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/findings/%d/stage", f.ID), bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code
	}

	if c := set("not_reportable"); c != 200 {
		t.Fatalf("not_reportable: %d", c)
	}
	g, _ := db.GetFinding(f.ID)
	if g.Status != "rejected" || g.AI == nil || g.AI.HumanVerdict != "false_positive" {
		t.Fatalf("not_reportable → status=%s ai=%+v", g.Status, g.AI)
	}

	set("reportable")
	if g, _ = db.GetFinding(f.ID); g.Status != "validated" {
		t.Errorf("reportable → status=%s, want validated", g.Status)
	}

	// Back to "not reviewed" holds, also when a review (a hunt writes one for
	// every finding) called it reportable, and when that review comes again.
	for range 2 {
		set("not_reviewed")
		if err := db.UpsertTriage(&db.TriageRecord{ID: "k-stage", Status: "done", Verdict: "likely", Reportable: true}); err != nil {
			t.Fatal(err)
		}
		if rows, _, err := db.ListFindings(db.FindingFilter{Stage: "not_reviewed"}); err != nil || len(rows) != 1 {
			g, _ = db.GetFinding(f.ID)
			t.Fatalf("not_reviewed → status=%s ai=%+v, %v", g.Status, g.AI, err)
		}
	}
	set("reportable")
	if rows, _, err := db.ListFindings(db.FindingFilter{Stage: "reportable"}); err != nil || len(rows) != 1 {
		t.Errorf("reportable again: %d rows, %v", len(rows), err)
	}

	// A reminder is an independent axis: setting a label must not clear it.
	soon := time.Now().UTC().Add(48 * time.Hour).Unix()
	if err := db.SetFindingReminder(f.ID, soon); err != nil {
		t.Fatal(err)
	}
	set("reported")
	if g, _ = db.GetFinding(f.ID); g.Status != "submitted" {
		t.Errorf("reported → status=%s, want submitted", g.Status)
	}
	if g.RemindAt != soon {
		t.Errorf("setting a label must leave the reminder alone: got %d, want %d", g.RemindAt, soon)
	}

	// The retired nine-stage vocabulary is no longer settable → 400.
	for _, dead := range []string{"due", "later", "needs_impact", "needs_review", "true_positive", "false_positive"} {
		if c := set(dead); c != http.StatusBadRequest {
			t.Errorf("retired stage %q = %d, want 400", dead, c)
		}
	}
}
