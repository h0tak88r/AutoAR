package traffic

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestDeleteOlderThanRemovesOnlyOldExchanges is the retention contract: rows
// recorded before the cutoff go away, newer rows stay, and the count reports
// exactly what was removed.
func TestDeleteOlderThanRemovesOnlyOldExchanges(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	tr.record(newFlow("old.example.com", "GET", "/old", nil, []byte("old"), withRespType("application/octet-stream")))
	tr.record(newFlow("new.example.com", "GET", "/new", nil, []byte("new"), withRespType("application/octet-stream")))
	if _, err := tr.DB().Exec(`UPDATE exchanges SET ts=100 WHERE host='old.example.com'`); err != nil {
		t.Fatal(err)
	}

	n, err := tr.DeleteOlderThan(1000)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("DeleteOlderThan deleted %d rows, want 1", n)
	}
	var host string
	if err := tr.DB().QueryRow(`SELECT host FROM exchanges`).Scan(&host); err != nil {
		t.Fatalf("read remaining exchange: %v", err)
	}
	if host != "new.example.com" {
		t.Fatalf("remaining host = %q, want new.example.com", host)
	}
}

// A non-positive cutoff would delete the entire store; retention callers must
// opt in with a real time boundary.
func TestDeleteOlderThanRejectsNonPositiveCutoff(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	tr.record(newFlow("keep.example.com", "GET", "/", nil, []byte("keep"), withRespType("application/octet-stream")))
	for _, cutoff := range []int64{0, -1} {
		if _, err := tr.DeleteOlderThan(cutoff); err == nil {
			t.Fatalf("DeleteOlderThan(%d) returned no error", cutoff)
		}
	}
	if n, err := tr.Count(); err != nil || n != 1 {
		t.Fatalf("Count = (%d,%v), want (1,nil): a rejected cutoff must not delete", n, err)
	}
}

// A legacy host directory shared by an expired and a retained exchange must
// survive retention: staging the whole directory would remove retained bodies.
func TestDeleteOlderThanKeepsLegacyTreeWithRetainedRow(t *testing.T) {
	t.Parallel()
	tr, dir := openTraffic(t)
	const host = "mixed.example.com"
	legacyDir := filepath.Join(dir, sanitize(host))
	if err := os.MkdirAll(legacyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "request.http"), []byte("retained"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?),(?,?,?,?,?,?,?,?,?,?,?)`,
		"old", 100, host, "GET", "/", "http://"+host+"/", 200, "text/plain", 0, 0, "request.http",
		"new", time.Now().Unix(), host, "GET", "/", "http://"+host+"/", 200, "text/plain", 0, 0, "request.http"); err != nil {
		t.Fatal(err)
	}
	if n, err := tr.DeleteOlderThan(1000); err != nil || n != 1 {
		t.Fatalf("DeleteOlderThan=(%d,%v), want (1,nil)", n, err)
	}
	tr.reaping.Wait()
	if _, err := os.Stat(filepath.Join(legacyDir, "request.http")); err != nil {
		t.Fatalf("retained legacy body removed: %v", err)
	}
	// Once every row of the host is expired the directory may go.
	if _, err := tr.DeleteOlderThan(time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	tr.reaping.Wait()
	if _, err := os.Stat(legacyDir); !os.IsNotExist(err) {
		t.Fatalf("fully expired legacy tree remains: %v", err)
	}
}
