package traffic

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestReplayCaptured(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	start := time.Unix(1_800_000_000, 0)
	add := func(id string, offset int64, method, url, task string, incomplete int) {
		t.Helper()
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,task_id,incomplete) VALUES(?,?,'t.local',?,'/',?,200,?,?)`,
			id, start.Unix()+offset, method, url, task, incomplete); err != nil {
			t.Fatal(err)
		}
	}
	add("early", -1, "POST", "https://t.local/early", "retest-4", 0)
	add("same", 0, "POST", "https://T.local:443/a?x=2", "retest-4", 0)
	add("http80", 1, "GET", "http://t.local:80/plain", "retest-4", 0)
	add("altport", 2, "GET", "http://t.local:8080/proof", "retest-4", 0)
	add("own", 5, "GET", "https://t.local", "retest-4", 0)
	add("panel", 5, "GET", "https://t.local/panel", "", 0)
	add("task", 5, "GET", "https://t.local/task", "17", 0)
	add("cut", 5, "GET", "https://t.local/cut", "retest-4", 1)
	for name, tc := range map[string]struct {
		method, url string
		want        bool
	}{
		"other query and default https port": {"post", "https://t.local/a?x=1", true},
		"explicit default http port":         {"GET", "http://t.local/plain", true},
		"own traffic":                        {"GET", "https://t.local/", true},
		"before the run":                     {"POST", "https://t.local/early", false},
		"another method":                     {"GET", "https://t.local/a", false},
		"another path":                       {"POST", "https://t.local/a/b", false},
		"another host":                       {"POST", "https://u.local/a", false},
		"different scheme and port":          {"GET", "https://t.local:8443/proof", false},
		"different scheme same host":         {"GET", "http://t.local/", false},
		"different port same scheme":         {"GET", "http://t.local/proof", false},
		"unattributed panel traffic":         {"GET", "https://t.local/panel", false},
		"traffic of a task":                  {"GET", "https://t.local/task", false},
		"incomplete exchange":                {"GET", "https://t.local/cut", false},
	} {
		got, err := tr.ReplayCaptured(context.Background(), tc.method, tc.url, "retest-4", start)
		if err != nil || got != tc.want {
			t.Errorf("%s: %t %v, want %t", name, got, err, tc.want)
		}
	}
	if got, err := tr.ReplayCaptured(context.Background(), "GET", "https://t.local/", "retest-5", start); got || err != nil {
		t.Errorf("the traffic of another retest counted: %t %v", got, err)
	}
	if _, err := tr.ReplayCaptured(context.Background(), "GET", "https://t.local/", "", start); err == nil {
		t.Error("an empty owner was accepted")
	}
	if _, err := tr.ReplayCaptured(context.Background(), "GET", "/relative", "retest-4", start); err == nil {
		t.Error("a URL without host was accepted")
	}
	if _, err := (*Traffic)(nil).ReplayCaptured(context.Background(), "GET", "https://t.local/", "retest-4", start); err == nil {
		t.Error("a missing store is not an answer")
	}
}

func TestReplayCapturedPaginatesPastScanLimit(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	start := time.Unix(1_800_000_000, 0)
	tx, err := tr.DB().Begin()
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := tx.Prepare(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,task_id,incomplete) VALUES(?,?,'t.local','GET','/',?,200,'retest-4',0)`)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxReplayRows+5; i++ {
		if _, err := stmt.Exec(fmt.Sprintf("noise-%05d", i), start.Unix(), fmt.Sprintf("https://t.local/noise/%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := stmt.Exec("z-match", start.Unix()+1, "https://t.local/target"); err != nil {
		t.Fatal(err)
	}
	if err := stmt.Close(); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	got, err := tr.ReplayCaptured(context.Background(), "GET", "https://t.local/target", "retest-4", start)
	if err != nil || !got {
		t.Fatalf("ReplayCaptured past %d rows: got=%t err=%v, want true, nil", maxReplayRows, got, err)
	}
}
