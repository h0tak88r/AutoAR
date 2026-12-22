package traffic

import (
	"path/filepath"
	"testing"
)

// Only a complete, answered exchange of the task itself says what was requested.
func TestExchangeTarget(t *testing.T) {
	tr, err := Open(filepath.Join(t.TempDir(), "traffic"), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	for _, row := range []struct {
		id, task           string
		status, incomplete int
	}{{"own", "7", 200, 0}, {"other", "8", 200, 0}, {"panel", "", 200, 0}, {"zero", "0", 200, 0}, {"partial", "7", 200, 1}, {"unanswered", "7", 0, 0}} {
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url,status,task_id,incomplete) VALUES(?,1,'a.test','POST','https://a.test/x',?,?,?)`,
			row.id, row.status, row.task, row.incomplete); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"own", "other", "panel", "zero", "partial", "unanswered", "unknown"} {
		method, url, ok, err := tr.ExchangeTarget(t.Context(), 7, id)
		if err != nil || ok != (id == "own") || ok && (method != "POST" || url != "https://a.test/x") {
			t.Errorf("%s: %q %q %v %v", id, method, url, ok, err)
		}
	}
	if _, _, ok, err := tr.ExchangeTarget(t.Context(), 0, "zero"); ok || err != nil {
		t.Errorf("no task: %v %v", ok, err)
	}
	if _, _, _, err := (*Traffic)(nil).ExchangeTarget(t.Context(), 7, "own"); err == nil {
		t.Error("a missing store answers without an error")
	}
}
