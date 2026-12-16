package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// TestDashboardStatsForMembers: the Monitor page is readable by members, so
// the dashboard carries its counts for every role; the scan counts leave an
// admin's private scans out for members; the subdomain totals come from the
// aggregate query.
func TestDashboardStatsForMembers(t *testing.T) {
	withTestSQLite(t)
	gin.SetMode(gin.TestMode)
	resetCache := func() {
		domainCountsCacheMu.Lock()
		domainCountsCache, domainCountsCachedAt = nil, time.Time{} // force a fresh aggregate
		domainCountsCacheMu.Unlock()
	}
	resetCache()
	t.Cleanup(resetCache)
	if _, err := db.InsertOrGetDomain("example.com"); err != nil {
		t.Fatal(err)
	}
	if err := db.BatchInsertSubdomains("example.com", []string{"a.example.com", "b.example.com"}, false); err != nil {
		t.Fatal(err)
	}

	get := func(role string) map[string]any {
		r := gin.New()
		r.GET("/stats", func(c *gin.Context) { c.Set("auth_role", role); apiDashboardStats(c) })
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/stats", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("role %q: status %d", role, w.Code)
		}
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	now := time.Now().UTC()
	for _, id := range []string{"done-shared", "done-private"} {
		if err := db.CreateScan(&db.ScanRecord{ScanID: id, Target: "example.com", ScanType: "subdomains", Status: "completed", StartedAt: now, LastUpdate: now}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetScanPrivate("done-private", "adm", true); err != nil {
		t.Fatal(err)
	}

	for _, role := range []string{"viewer", "member", "admin"} {
		out := get(role)
		for _, k := range []string{"recent_changes", "monitor_targets", "running_monitors"} {
			if _, ok := out[k]; !ok {
				t.Errorf("%s response is missing %q", role, k)
			}
		}
		if out["domains"] != float64(1) || out["subdomains"] != float64(2) {
			t.Errorf("%s counts = domains %v subdomains %v, want 1 / 2", role, out["domains"], out["subdomains"])
		}
		want := float64(1)
		if role == "admin" {
			want = 2
		}
		if out["completed_scans"] != want {
			t.Errorf("%s completed_scans = %v, want %v", role, out["completed_scans"], want)
		}
	}
}
