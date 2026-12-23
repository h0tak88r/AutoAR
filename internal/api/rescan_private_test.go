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

// Starting an admin's private scan again must not show it to the members.
func TestRescanOfAPrivateScanIsPrivate(t *testing.T) {
	setupUsersTestDB(t)
	t.Setenv("AUTOAR_SCRIPT_PATH", "/usr/bin/true")
	t.Setenv("AUTOAR_RESULTS_DIR", t.TempDir())
	for id, private := range map[string]bool{"open": false, "secret": true} {
		if err := db.CreateScan(&db.ScanRecord{ScanID: id, ScanType: "dns", Target: "example.com", Status: "done", StartedAt: time.Now(),
			LastUpdate: time.Now(), Command: "/usr/local/bin/autoar dns takeover -d example.com"}); err != nil {
			t.Fatal(err)
		}
		if private {
			if err := db.SetScanPrivate(id, "root", true); err != nil {
				t.Fatal(err)
			}
		}
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
		c.Set("auth_role", "admin")
		c.Set("auth_sub", "root")
		c.AddParam("id", id)
		apiRescan(c)
		var got struct {
			ID string `json:"new_scan_id"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.ID == "" || got.ID == id {
			t.Fatalf("%s: %d %s", id, w.Code, w.Body)
		}
		if db.IsScanPrivate(got.ID) != private {
			t.Errorf("a rescan of the scan %q: private = %v", id, !private)
		}
		for range 100 { // let it end before the database of the test goes
			if rec, err := db.GetScan(got.ID); err == nil && rec.Status != "running" && rec.Status != "starting" && rec.Status != "queued" {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
}
