package api

import (
	"net/http"
	"strconv"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func findingFieldRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	g := r.Group("/api", supabaseJWTAuth())
	g.PATCH("/findings/:id/field", apiFindingSetField)
	return r
}

// TestFindingSetField checks the Notion-grid inline-edit endpoint: a member can
// set each allowed cell, values are validated, and unknown fields are rejected.
func TestFindingSetField(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := findingFieldRouter()

	fin := &db.Finding{Title: "IDOR on invoices", Host: "api.example.com", Severity: "medium", Status: "discovered",
		Evidence: `{"request":"GET /api/invoices/2 HTTP/1.1","response":"HTTP/1.1 200 OK\n\n{\"owner\":\"other\"}"}`}
	if err := db.CreateFinding(fin); err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(fin.ID, 10)

	cases := []struct {
		field, value string
		check        func(*db.Finding) bool
	}{
		{"severity", "critical", func(f *db.Finding) bool { return f.Severity == "critical" }},
		{"owner", "alice", func(f *db.Finding) bool { return f.Owner == "alice" }},
		{"program", "acme", func(f *db.Finding) bool { return f.Program == "acme" }},
		{"status", "validated", func(f *db.Finding) bool { return f.Status == "validated" }},
		{"label", "not_reportable", func(f *db.Finding) bool { return f.Status == "rejected" }},
	}
	for _, c := range cases {
		w := req(t, r, http.MethodPatch, "/api/findings/"+id+"/field", env.member, map[string]string{"field": c.field, "value": c.value})
		if w.Code != http.StatusOK {
			t.Fatalf("set %s=%s = %d %s", c.field, c.value, w.Code, w.Body.String())
		}
		got, err := db.GetFinding(fin.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !c.check(got) {
			t.Errorf("after %s=%s, finding = %+v", c.field, c.value, got)
		}
	}

	// Unknown field and invalid enum value are both rejected.
	if w := req(t, r, http.MethodPatch, "/api/findings/"+id+"/field", env.member, map[string]string{"field": "bogus", "value": "x"}); w.Code != http.StatusBadRequest {
		t.Errorf("unknown field = %d, want 400", w.Code)
	}
	if w := req(t, r, http.MethodPatch, "/api/findings/"+id+"/field", env.member, map[string]string{"field": "severity", "value": "purple"}); w.Code != http.StatusBadRequest {
		t.Errorf("invalid severity = %d, want 400", w.Code)
	}
	// A missing finding is a 404 (real id shape, no such row).
	if w := req(t, r, http.MethodPatch, "/api/findings/999999/field", env.member, map[string]string{"field": "owner", "value": "bob"}); w.Code != http.StatusNotFound {
		t.Errorf("missing finding = %d, want 404", w.Code)
	}
}
