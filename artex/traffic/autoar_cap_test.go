package traffic

import (
	"bytes"
	"testing"
)

func TestTrimToDropsTheOldest(t *testing.T) {
	tr, _ := openTraffic(t)
	for _, h := range []string{"a", "b", "c"} {
		tr.record(newFlow(h+".example.com", "GET", "/", nil, bytes.Repeat([]byte(h), 1000), withRespType("text/plain")))
	}
	if _, err := tr.DB().Exec(`UPDATE exchanges SET ts=CASE host WHEN 'a.example.com' THEN 100 WHEN 'b.example.com' THEN 200 ELSE 300 END`); err != nil {
		t.Fatal(err)
	}
	if n, err := tr.TrimTo(5000); n != 0 || err != nil {
		t.Fatalf("under the limit: deleted %d, %v", n, err)
	}
	if n, err := tr.TrimTo(2500); n != 1 || err != nil {
		t.Fatalf("deleted %d, %v; want the oldest one", n, err)
	}
	var left string
	if err := tr.DB().QueryRow(`SELECT group_concat(host) FROM (SELECT host FROM exchanges ORDER BY ts)`).Scan(&left); err != nil || left != "b.example.com,c.example.com" {
		t.Fatalf("left %q %v", left, err)
	}
}
