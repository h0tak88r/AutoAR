package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"
)

// The retention setting round-trips, rejects negative and absurd windows, and
// the manual prune deletes only exchanges older than the stored window.
func TestTrafficRetentionSettingsAndPrune(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.PG()
	t.Cleanup(func() { pg.Exec(`DELETE FROM settings WHERE key='traffic_retention_days'`) })

	type settingsBody struct {
		RetentionDays int `json:"traffic_retention_days"`
	}
	readDays := func() int {
		t.Helper()
		w := request("GET", "/api/settings", "")
		if w.Code != http.StatusOK {
			t.Fatalf("GET /api/settings: HTTP %d %s", w.Code, w.Body.String())
		}
		var body settingsBody
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body.RetentionDays
	}
	if got := readDays(); got != 0 {
		t.Fatalf("default traffic_retention_days = %d, want 0 (keep forever)", got)
	}
	for _, bad := range []int{-1, 36501} {
		if w := request("PUT", "/api/settings", fmt.Sprintf(`{"traffic_retention_days":%d}`, bad)); w.Code != 400 {
			t.Fatalf("PUT traffic_retention_days=%d: HTTP %d %s, want 400", bad, w.Code, w.Body.String())
		}
	}
	if w := request("PUT", "/api/settings", `{"traffic_retention_days":30}`); w.Code != 200 {
		t.Fatalf("PUT traffic_retention_days=30: HTTP %d %s", w.Code, w.Body.String())
	}
	if got := readDays(); got != 30 {
		t.Fatalf("stored traffic_retention_days = %d, want 30", got)
	}

	// seedServerEvidenceFlow writes ts=1, far outside any retention window.
	seedServerEvidenceFlow(t, s, 0, "retention-old", []byte("old"))
	if _, err := s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		"retention-new", time.Now().Unix(), "new.example.com", "GET", "/", "http://new.example.com/", 200, "text/plain", 0, 0, ""); err != nil {
		t.Fatal(err)
	}

	w := request("POST", "/api/traffic/retention/run", "")
	if w.Code != http.StatusOK {
		t.Fatalf("POST retention/run: HTTP %d %s", w.Code, w.Body.String())
	}
	var pruned struct {
		Deleted int `json:"deleted"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &pruned); err != nil {
		t.Fatal(err)
	}
	if pruned.Deleted != 1 {
		t.Fatalf("pruned %d exchanges, want 1", pruned.Deleted)
	}
	for id, want := range map[string]int{"retention-old": 0, "retention-new": 1} {
		var n int
		if err := s.m.traffic.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE id=?`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != want {
			t.Fatalf("exchange %s count = %d, want %d", id, n, want)
		}
	}

	// A window longer than the Unix epoch is accepted and prunes nothing; it
	// must not turn into a 500.
	if w := request("PUT", "/api/settings", `{"traffic_retention_days":36500}`); w.Code != 200 {
		t.Fatalf("PUT traffic_retention_days=36500: HTTP %d %s", w.Code, w.Body.String())
	}
	w = request("POST", "/api/traffic/retention/run", "")
	if w.Code != http.StatusOK {
		t.Fatalf("POST retention/run with a pre-epoch cutoff: HTTP %d %s", w.Code, w.Body.String())
	}
	var longWindow struct {
		Deleted int `json:"deleted"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &longWindow); err != nil {
		t.Fatal(err)
	}
	if longWindow.Deleted != 0 {
		t.Fatalf("pre-epoch cutoff deleted %d exchanges, want 0", longWindow.Deleted)
	}

	// 0 disables retention; pruning then has no window to apply.
	if w := request("PUT", "/api/settings", `{"traffic_retention_days":0}`); w.Code != 200 {
		t.Fatalf("PUT traffic_retention_days=0: HTTP %d %s", w.Code, w.Body.String())
	}
	if w := request("POST", "/api/traffic/retention/run", ""); w.Code != 400 {
		t.Fatalf("POST retention/run with retention off: HTTP %d %s, want 400", w.Code, w.Body.String())
	}
}
