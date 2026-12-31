package traffic

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// The list sorted by time must keep the order of exchanges inside one second,
// oldest first for "asc" and newest first for "desc", as the HAR export does.
func TestPageKeepsOrderWithinOneSecond(t *testing.T) {
	tr, _ := openTraffic(t)
	var entries []HAREntry
	var want []string
	for i := range 6 {
		u := fmt.Sprintf("https://a.example/step%d", i)
		want = append(want, u)
		entries = append(entries, HAREntry{
			StartedDateTime: fmt.Sprintf("2026-01-02T03:04:05.%d00Z", i),
			Request:         HARRequest{Method: "GET", URL: u, HTTPVersion: "HTTP/1.1"},
			Response:        HARResponse{Status: 200, HTTPVersion: "HTTP/1.1"},
		})
	}
	raw, err := json.Marshal(HAR{Log: &HARLog{Version: HARVersion, Entries: entries}})
	if err != nil {
		t.Fatal(err)
	}
	if res, err := tr.ImportHAR(raw, HARImportOptions{}); err != nil || res.Imported != 6 {
		t.Fatalf("ImportHAR = %+v, %v", res, err)
	}
	for _, order := range []string{"asc", "desc"} {
		rows, _, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1, Sort: "ts", Order: order}, 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range rows {
			got = append(got, r.URL)
		}
		if order == "desc" {
			slices.Reverse(got)
		}
		if !slices.Equal(got, want) {
			t.Errorf("order=%s (shown oldest first):\n got %v\nwant %v", order, got, want)
		}
	}
}

// The same for recorded traffic, whose ids are "<second>-<sequence>".
func TestPageAscendingRecordedOrder(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.seq.Store(0) // starts at a random number and rolls over at 10000
	var want []string
	for i := range 4 {
		p := fmt.Sprintf("/login/step%d", i)
		want = append(want, "http://a.example"+p)
		tr.record(newFlow("a.example", "GET", p, nil, nil))
	}
	if _, err := tr.DB().Exec(`UPDATE exchanges SET ts=100`); err != nil {
		t.Fatal(err)
	}
	rows, _, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1, Sort: "ts", Order: "asc"}, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rows {
		got = append(got, r.URL)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("oldest first:\n got %v\nwant %v", got, want)
	}
}

// Restoring an archive gives old exchanges new rowids. They must go back to
// their place, for every column the list can be sorted by.
func TestPageOrderAfterArchiveRestore(t *testing.T) {
	tr, _ := openTraffic(t)
	insert := func(id string, ts int64, host string) {
		t.Helper()
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,ordinal)
VALUES(?,?,?,'GET','/','http://x/',200,'text/plain',0,0,'',?)`, id, ts, host, tr.nextOrdinal(time.Unix(ts, 0))); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head) VALUES(?,'','')`, id); err != nil {
			t.Fatal(err)
		}
	}
	// Two hosts recorded in turn; three exchanges share the second 1700000000.
	want := []string{"1699999999-0001", "1700000000-0002", "1700000000-0003", "1700000000-0004", "1700000001-0005"}
	for i, id := range want {
		insert(id, []int64{1699999999, 1700000000, 1700000000, 1700000000, 1700000001}[i], []string{"live.example", "old.example"}[i%2])
	}
	check := func(when string) {
		t.Helper()
		for _, sort := range []string{"ts", "status", "resp_len"} {
			for _, order := range []string{"asc", "desc"} {
				var got []string
				for page := range 3 { // two rows a page
					rows, _, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1, Sort: sort, Order: order}, page, 2)
					if err != nil {
						t.Fatal(err)
					}
					for _, r := range rows {
						got = append(got, r.ID)
					}
				}
				// Equal status and length: newest first, whatever the direction.
				if sort != "ts" || order == "desc" {
					slices.Reverse(got)
				}
				if !slices.Equal(got, want) {
					t.Errorf("%s, sort=%s order=%s (shown oldest first):\n got %v\nwant %v", when, sort, order, got, want)
				}
			}
		}
	}
	check("recorded")

	dir := filepath.Join(t.TempDir(), "traffic")
	if n, err := tr.ExportHosts([]string{"old.example"}, dir); err != nil || n != 2 {
		t.Fatalf("ExportHosts = %d, %v", n, err)
	}
	stage, err := tr.StageDeleteHostsExactForArchive([]string{"old.example"}, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := stage.Commit(); err != nil {
		t.Fatal(err)
	}
	if n, err := tr.ImportArchive(dir); err != nil || n != 2 {
		t.Fatalf("ImportArchive = %d, %v", n, err)
	}
	check("restored")
}
