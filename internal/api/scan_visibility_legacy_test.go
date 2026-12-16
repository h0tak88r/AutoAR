package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// The legacy /scan/:scan_id routes go through the same gate: any member reads
// a shared scan; only its starter (or an admin) changes it.
func TestScanGateCoversLegacyParam(t *testing.T) {
	setupCredsTestDB(t)
	if err := db.CreateScan(&db.ScanRecord{ScanID: "legacy-own", Target: "example.com", ScanType: "domain", CreatedBy: "alice"}); err != nil {
		t.Fatal(err)
	}
	called := false
	h := scanGate(func(c *gin.Context) {
		called = true
		c.Status(http.StatusNoContent)
	})
	for _, tc := range []struct {
		user   string
		role   string
		method string
		want   int
	}{
		{"bob", "member", http.MethodGet, http.StatusNoContent},
		{"bob", "member", http.MethodPost, http.StatusForbidden},
		{"alice", "member", http.MethodGet, http.StatusNoContent},
		{"alice", "member", http.MethodPost, http.StatusNoContent},
		{"root", "admin", http.MethodPost, http.StatusNoContent},
	} {
		called = false
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Params = gin.Params{{Key: "scan_id", Value: "legacy-own"}}
		c.Request = httptest.NewRequest(tc.method, "/", nil)
		c.Set("auth_sub", tc.user)
		c.Set("auth_role", tc.role)
		h(c)
		if c.Writer.Status() != tc.want {
			t.Errorf("%s/%s %s status = %d, want %d", tc.user, tc.role, tc.method, c.Writer.Status(), tc.want)
		}
		if called != (tc.want == http.StatusNoContent) {
			t.Errorf("%s/%s %s handler called = %v", tc.user, tc.role, tc.method, called)
		}
	}
}
