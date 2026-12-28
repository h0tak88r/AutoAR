package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

// What the owner earned on a program belongs to Money, so members do not get it.
func TestListProgramsHidesEarningsFromMembers(t *testing.T) {
	setupWatchTestDB(t)
	saveProgramsCache(programsCachePayload{
		Programs: []ProgramSummary{{Platform: "h1", Handle: "acme", Name: "Acme",
			Stats:   ProgramStats{ReportsForUser: 7, BountyEarnedForUser: 12345},
			Sources: []string{"owner-account"}}},
		GeneratedAt: time.Now(),
	})
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/api/scope/programs", func(c *gin.Context) { c.Set("auth_role", roleMember); c.Next() }, apiListPrograms)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/scope/programs?sort=bounty", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Programs []ProgramSummary `json:"programs"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || len(resp.Programs) != 1 {
		t.Fatalf("bad body %s (%v)", w.Body.String(), err)
	}
	p := resp.Programs[0]
	if p.Stats.ReportsForUser != 0 || p.Stats.BountyEarnedForUser != 0 || len(p.Sources) != 1 {
		t.Fatalf("a member gets %+v", p)
	}
}

func TestForcedProgramsRefreshIsRateLimited(t *testing.T) {
	programsForcedRefreshMu.Lock()
	programsForcedRefreshAt = time.Time{}
	programsForcedRefreshMu.Unlock()
	if !allowForcedProgramsRefresh() {
		t.Fatal("first forced refresh must be allowed")
	}
	if allowForcedProgramsRefresh() {
		t.Fatal("a second forced refresh within the min gap must be refused")
	}
}
