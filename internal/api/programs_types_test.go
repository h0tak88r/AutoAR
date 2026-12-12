package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
)

func withTypeIndex(t *testing.T, rows []db.ProgramTypeCounts) {
	t.Helper()
	prevLoad, prevMetrics := typeIndexLoad, metricsIndexLoad
	metricsIndexLoad = func() (map[string]db.ProgramMetrics, error) { return map[string]db.ProgramMetrics{}, nil }
	typeIndexMu.Lock()
	typeIndex, typeIndexAt = nil, time.Time{}
	typeIndexMu.Unlock()
	typeIndexLoad = func() ([]db.ProgramTypeCounts, error) { return rows, nil }
	t.Cleanup(func() {
		typeIndexLoad, metricsIndexLoad = prevLoad, prevMetrics
		typeIndexMu.Lock()
		typeIndex, typeIndexAt = nil, time.Time{}
		typeIndexMu.Unlock()
	})
}

func TestAttachProgramTypeCounts(t *testing.T) {
	withTypeIndex(t, []db.ProgramTypeCounts{
		{Platform: "h1", Handle: "Acme", ProgramName: "Acme Corp", Counts: map[string]int{"web": 3, "ios": 1}},
		{Platform: "ywh", Handle: "pass-culture", ProgramName: "passCulture apps", Counts: map[string]int{"android": 2}},
		{Platform: "bizone", Handle: "vk-play", ProgramName: "VK Play", Counts: map[string]int{"web": 5}},
	})
	programs := []ProgramSummary{
		{Platform: "h1", Handle: "acme", Name: "Acme Corp"},
		{Platform: "ywh", Handle: "pass-culture", Name: "passCulture apps"},
		{Platform: "ha", Handle: "695", Name: "VK Play", ExternalPlatform: "BI.ZONE"},
		{Platform: "ha", Handle: "526", Name: "Afisha", ExternalPlatform: "Standoff365"},
		{Platform: "bc", Handle: "nobody", Name: "Nobody"},
	}
	attachProgramTypeCounts(programs)
	if c := programs[0].TypeCounts; c["ios"] != 1 || c["web"] != 3 {
		t.Fatalf("h1 counts = %v", c)
	}
	if c := programs[1].TypeCounts; c["android"] != 2 {
		t.Fatalf("ywh counts = %v", c)
	}
	if c := programs[2].TypeCounts; c["web"] != 5 {
		t.Fatalf("BI.ZONE via HackAdvisor should match by name, got %v", c)
	}
	if programs[3].TypeCounts != nil || programs[4].TypeCounts != nil {
		t.Fatalf("unmatched programs must carry no counts: %v %v", programs[3].TypeCounts, programs[4].TypeCounts)
	}
}

func TestProgramPolicySearchRejectsShortQuery(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/s", apiProgramPolicySearch)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/s?q=a", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", w.Code)
	}
}
