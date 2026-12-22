package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// huntBoardRouter wires the member-open hunt run endpoints on the
// real auth chain, as api.go registers them (no requireAdmin).
func huntBoardRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	hunts := r.Group("/api/hunt", supabaseJWTAuth())
	hunts.GET("/runs/:id/findings", apiHuntRunFindings)
	hunts.GET("/runs/:id/coverage", apiHuntRunCoverage)
	hunts.GET("/runs", apiHuntListRuns)
	hunts.POST("/runs", apiHuntCreateRun)
	hunts.GET("/runs/:id", apiHuntGetRun)
	hunts.GET("/runs/:id/graph", apiHuntRunGraph)
	hunts.POST("/runs/:id/stop", apiHuntStopRun)
	hunts.POST("/runs/:id/start", apiHuntStartRun)
	hunts.GET("/connectors", apiHuntListConnectors)
	return r
}

// TestHuntRunBoardEndpoints checks that a run exposes the REAL findings linked
// to it by finding_id and the REAL coverage cells scoped to its target, both
// reachable by a member (features are member-open).
func TestHuntRunBoardEndpoints(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := huntBoardRouter()

	run, err := db.CreateRun(db.HuntRun{Target: "shop.example.com", Program: "acme", Platform: "h1"})
	if err != nil {
		t.Fatal(err)
	}

	// A real finding + a node that references it, plus an unlinked finding node
	// (must be excluded) and a linked node that points at a deleted finding.
	fin := &db.Finding{Title: "IDOR on invoices", Host: "api.shop.example.com", Severity: "high", Status: "validated", Program: "acme"}
	if err := db.CreateFinding(fin); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AddNode(db.HuntNode{RunID: run.ID, Kind: db.NodeFinding, Title: "cand", Host: "api.shop.example.com", Class: "idor", FindingID: fin.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AddNode(db.HuntNode{RunID: run.ID, Kind: db.NodeFinding, Title: "unconfirmed, not linked"}); err != nil {
		t.Fatal(err)
	}

	// Coverage: one cell in scope, one out of scope (must not appear).
	if _, _, err := db.RecordHuntCoverage(db.HuntCoverage{Host: "api.shop.example.com", Class: "idor", Result: db.CoverageClean}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.RecordHuntCoverage(db.HuntCoverage{Host: "other.example.org", Class: "sqli", Result: db.CoverageClean}); err != nil {
		t.Fatal(err)
	}

	// Findings — member-open, returns only the linked finding (once).
	w := req(t, r, http.MethodGet, "/api/hunt/runs/"+run.ID+"/findings", env.member, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("findings = %d %s", w.Code, w.Body.String())
	}
	var fres struct {
		Findings   []*db.Finding `json:"findings"`
		Candidates []struct {
			ID     string `json:"id"`
			Title  string `json:"title"`
			Status string `json:"status"`
		} `json:"candidates"`
		Total int `json:"total"`
	}
	decodeJSON(t, w.Body.Bytes(), &fres)
	if len(fres.Findings) != 1 || fres.Findings[0].ID != fin.ID {
		t.Fatalf("linked findings = %+v, want exactly finding #%d", fres, fin.ID)
	}
	if fres.Findings[0].Title != "IDOR on invoices" {
		t.Errorf("finding title = %q, want the real stored one", fres.Findings[0].Title)
	}
	if len(fres.Candidates) != 1 || fres.Candidates[0].Title != "unconfirmed, not linked" {
		t.Errorf("candidates = %+v, want 1 unlinked candidate", fres.Candidates)
	}
	if fres.Total != 2 {
		t.Errorf("total = %d, want 2 (1 finding + 1 candidate)", fres.Total)
	}

	// Coverage, everything known — scoped to the run's target (host + subdomains), out-of-scope excluded.
	w = req(t, r, http.MethodGet, "/api/hunt/runs/"+run.ID+"/coverage?view=all", env.member, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("coverage = %d %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, "api.shop.example.com") {
		t.Errorf("coverage should include the in-scope host: %s", body)
	}
	if strings.Contains(body, "other.example.org") {
		t.Errorf("coverage must not include the out-of-scope host: %s", body)
	}

	// The default is the run's own rows: it recorded none.
	w = req(t, r, http.MethodGet, "/api/hunt/runs/"+run.ID+"/coverage", env.member, nil)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "api.shop.example.com") {
		t.Errorf("the run claims a check it did not record: %d %s", w.Code, w.Body.String())
	}
	if w := req(t, r, http.MethodGet, "/api/hunt/runs/"+run.ID+"/coverage?view=mine", env.member, nil); w.Code != http.StatusBadRequest {
		t.Errorf("unknown view = %d, want 400", w.Code)
	}

	// Unknown run → 404 on coverage.
	if w := req(t, r, http.MethodGet, "/api/hunt/runs/nope/coverage", env.member, nil); w.Code != http.StatusNotFound {
		t.Errorf("coverage for unknown run = %d, want 404", w.Code)
	}
}
