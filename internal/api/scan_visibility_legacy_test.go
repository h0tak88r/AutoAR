package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// The legacy /scan/:scan_id routes carry the id in scan_id, not id: the
// ownership gate must still apply to them (and to mutations).
func TestOwnScanOnlyCoversLegacyParam(t *testing.T) {
	setupUsersTestDB(t)
	if err := db.CreateScan(&db.ScanRecord{ScanID: "legacy-own", Target: "example.com", ScanType: "domain", CreatedBy: "alice"}); err != nil {
		t.Fatal(err)
	}
	called := false
	h := ownScanOnly(func(c *gin.Context) {
		called = true
		c.Status(http.StatusNoContent)
	})
	for _, tc := range []struct {
		user string
		role string
		want int
	}{
		{"bob", "member", http.StatusNotFound},
		{"alice", "member", http.StatusNoContent},
		{"root", "admin", http.StatusNoContent},
	} {
		called = false
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Params = gin.Params{{Key: "scan_id", Value: "legacy-own"}}
		c.Set("auth_sub", tc.user)
		c.Set("auth_role", tc.role)
		h(c)
		if c.Writer.Status() != tc.want {
			t.Errorf("%s/%s status = %d, want %d", tc.user, tc.role, c.Writer.Status(), tc.want)
		}
		if called != (tc.want == http.StatusNoContent) {
			t.Errorf("%s/%s handler called = %v", tc.user, tc.role, called)
		}
	}
}
