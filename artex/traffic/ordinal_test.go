package traffic

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// urlsByTime reads the whole list in small pages, sorted by time.
func urlsByTime(t *testing.T, tr *Traffic, order string) []string {
	t.Helper()
	var urls []string
	for page := 0; ; page++ {
		rows, total, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1, Sort: "ts", Order: order}, page, 2)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			urls = append(urls, r.URL)
		}
		if (page+1)*2 >= total {
			return urls
		}
	}
}

// checkOrder compares both directions of the list and the HAR export with want,
// oldest first.
func checkOrder(t *testing.T, tr *Traffic, when string, want []string) {
	t.Helper()
	asc, desc := urlsByTime(t, tr, "asc"), urlsByTime(t, tr, "desc")
	slices.Reverse(desc)
	doc, _, err := tr.ExportHAR(PageQuery{RespMin: -1, RespMax: -1}, HARExportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var exported []string
	for _, e := range doc.Log.Entries {
		exported = append(exported, e.Request.URL)
	}
	// The rows tie in this column, so they go by their order, newest first.
	rows, _, err := tr.Page(PageQuery{RespMin: -1, RespMax: -1, Sort: "status", Order: "asc"}, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var tied, searched []string
	for _, r := range rows {
		tied = append(tied, r.URL)
	}
	slices.Reverse(tied)
	for page := 0; page*3 < len(want); page++ { // the list the agents search
		rows, err := tr.queryForTasks("", "", "", page, 3, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			searched = append(searched, r.URL)
		}
	}
	slices.Reverse(searched)
	for name, got := range map[string][]string{"asc": asc, "desc": desc, "HAR export": exported, "tied": tied, "agent search": searched} {
		if !slices.Equal(got, want) {
			t.Errorf("%s, %s (oldest first):\n got %v\nwant %v", when, name, got, want)
		}
	}
}

func purgeHost(t *testing.T, tr *Traffic, host string) {
	t.Helper()
	stage, err := tr.StageDeleteHostsExact([]string{host})
	if err != nil {
		t.Fatal(err)
	}
	if err := stage.Commit(); err != nil {
		t.Fatal(err)
	}
}

func importHAR(t *testing.T, tr *Traffic, doc HAR, want int) {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := tr.ImportHAR(raw, HARImportOptions{}); err != nil || res.Imported != want {
		t.Fatalf("ImportHAR = %+v, %v, want %d imported", res, err, want)
	}
}

// oneSecond records n exchanges on two hosts in turn, all in one second, while
// the counter of the ids rolls over from 9999 to 0000.
func oneSecond(t *testing.T, tr *Traffic, n int) []string {
	t.Helper()
	tr.seq.Store(9999 - int64(n)/2)
	var urls []string
	for i := range n {
		host := []string{"a.example", "b.example"}[i%2]
		tr.record(newFlow(host, "GET", fmt.Sprintf("/step%d", i), nil, nil))
		urls = append(urls, fmt.Sprintf("http://%s/step%d", host, i))
	}
	// The test may cross a second. The id stays as it is, only its counter counts.
	if _, err := tr.DB().Exec(`UPDATE exchanges SET ts=1700000000`); err != nil {
		t.Fatal(err)
	}
	return urls
}

func TestOrderSurvivesCounterRollover(t *testing.T) {
	tr, _ := openTraffic(t)
	checkOrder(t, tr, "recorded", oneSecond(t, tr, 8))
}

// Exporting, purging and importing one host gives its rows new rowids. Every
// exchange must go back to its place between those of the other host.
func TestOrderSurvivesPartialRestore(t *testing.T) {
	for _, way := range []string{"HAR", "archive"} {
		t.Run(way, func(t *testing.T) {
			tr, _ := openTraffic(t)
			want := oneSecond(t, tr, 8)
			var restore func(*Traffic)
			if way == "HAR" {
				doc, _, err := tr.ExportHAR(PageQuery{RespMin: -1, RespMax: -1, Host: "a.example"}, HARExportOptions{})
				if err != nil {
					t.Fatal(err)
				}
				slices.Reverse(doc.Log.Entries) // the place in the file must not matter
				restore = func(tr *Traffic) { importHAR(t, tr, doc, 4) }
			} else {
				dir := filepath.Join(t.TempDir(), "traffic")
				if n, err := tr.ExportHosts([]string{"a.example"}, dir); err != nil || n != 4 {
					t.Fatalf("ExportHosts = %d, %v", n, err)
				}
				restore = func(tr *Traffic) {
					if n, err := tr.ImportArchive(dir); err != nil || n != 4 {
						t.Fatalf("ImportArchive = %d, %v", n, err)
					}
				}
			}
			purgeHost(t, tr, "a.example")
			restore(tr)
			checkOrder(t, tr, "restored", want)

			other, _ := openTraffic(t)
			restore(other)
			checkOrder(t, other, "restored elsewhere", []string{want[0], want[2], want[4], want[6]})
		})
	}
}

// A capture of another tool has no ordinals. Importing it again after a purge of
// one host puts the exchanges back too, with and without fractions of a second.
func TestOrderSurvivesPartialImportOfForeignHAR(t *testing.T) {
	for name, start := range map[string]string{"fractions": "2026-01-02T03:04:05.%d00Z", "whole seconds": "2026-01-02T03:04:05Z"} {
		t.Run(name, func(t *testing.T) {
			tr, _ := openTraffic(t)
			doc := HAR{Log: &HARLog{Version: HARVersion}}
			var want []string
			for i := range 8 {
				at := start
				if name == "fractions" {
					at = fmt.Sprintf(start, i/2) // two share one, there the place decides
				}
				u := fmt.Sprintf("https://%s/step%d", []string{"a.example", "b.example"}[i%2], i)
				want = append(want, u)
				doc.Log.Entries = append(doc.Log.Entries, HAREntry{
					StartedDateTime: at,
					Request:         HARRequest{Method: "GET", URL: u, HTTPVersion: "HTTP/1.1"},
					Response:        HARResponse{Status: 200, HTTPVersion: "HTTP/1.1"},
				})
			}
			if name == "fractions" { // the time decides, not the place in the file
				doc.Log.Entries[1], doc.Log.Entries[6] = doc.Log.Entries[6], doc.Log.Entries[1]
			}
			importHAR(t, tr, doc, 8)
			checkOrder(t, tr, "imported", want)
			purgeHost(t, tr, "a.example")
			importHAR(t, tr, doc, 4)
			checkOrder(t, tr, "imported again", want)
		})
	}
}

// An ordinal from a file is only a number somebody wrote. A bad one is ignored.
func TestImportIgnoresInvalidOrdinal(t *testing.T) {
	for _, stored := range []any{nil, "", "0", "-5", "x", "9223372036854775807", "99999999999999999999", 1767323045000000001, true, []int{1}} {
		tr, _ := openTraffic(t)
		importHAR(t, tr, HAR{Log: &HARLog{Version: HARVersion, Entries: []HAREntry{{
			StartedDateTime: "2026-01-02T03:04:05Z", ArtexExchangeID: "1767323045-0042", ArtexOrdinal: stored,
			Request: HARRequest{Method: "GET", URL: "http://a.example/", HTTPVersion: "HTTP/1.1"}, Response: HARResponse{Status: 200, HTTPVersion: "HTTP/1.1"},
		}}}}, 1)
		var got int64
		if err := tr.DB().QueryRow(`SELECT ordinal FROM exchanges`).Scan(&got); err != nil || got != 1767323045*ordinalSecond+legacyOrdinalSlot+42 {
			t.Errorf("ordinal %v was stored as %d, %v", stored, got, err)
		}
	}
}

// A database from before the ordinal: recorded rows go by their id, imported ones
// by the order in which they were stored. The recorded ones get the same ordinals
// from an archive written at that time, and also if an older build adds them after
// the upgrade.
func TestOrdinalsOfLegacyRows(t *testing.T) {
	dir := t.TempDir()
	insert := func(q *sql.DB, id string, ts any) {
		t.Helper()
		if _, err := q.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,'a.example','GET','/','http://a.example/',200,'',0,0,'')`, id, ts); err != nil {
			t.Fatal(err)
		}
	}
	old := openLegacyIndex(t, dir)
	if _, err := old.Exec(`ALTER TABLE exchanges DROP COLUMN ordinal; ALTER TABLE exchanges DROP COLUMN ordinal_backfilled; CREATE INDEX idx_ex_ts ON exchanges(ts)`); err != nil {
		t.Fatal(err)
	}
	rows := []struct {
		id       string
		ts       any
		position int64 // 0 for a recorded one
	}{
		{"1700000000-0007", 1700000000, 0}, {"har-ff", 1700000000, 2}, {"har-00", 1700000000, 3}, {"1700000000-0003", 1700000000, 0},
		{"1700000001-123456789012345678901234567890", 1700000001, 0}, {"1-2-3", 1700000001, 2}, {"1700000001-", 1700000001, 3}, {"-7", 1700000001, 4},
		{"no-time", nil, 1}, {"har-late", int64(253402300799), 1}, {"har-early", -5, 1},
	}
	for _, r := range rows {
		insert(old, r.id, r.ts)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}

	open := func() *Traffic {
		t.Helper()
		tr, err := Open(dir, "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { tr.Close() })
		return tr
	}
	ordinal := func(tr *Traffic, id string) (v int64) {
		t.Helper()
		if err := tr.DB().QueryRow(`SELECT ordinal FROM exchanges WHERE id=? AND typeof(ordinal)='integer'`, id).Scan(&v); err != nil {
			t.Fatal(id, err)
		}
		return v
	}
	tr := open()
	for _, r := range rows {
		ts := int64(0)
		switch v := r.ts.(type) {
		case int:
			ts = int64(v)
		case int64:
			ts = v
		}
		want := ordinalAt(ts, legacyOrdinalStart+r.position*legacyOrdinalStep)
		if r.position == 0 {
			want = legacyOrdinal(r.id, ts, 1)
		}
		if got := ordinal(tr, r.id); got != want || !storedOrdinal(got) {
			t.Errorf("%s: ordinal %d, want %d", r.id, got, want)
		}
	}
	unmarked := func() (n int) {
		t.Helper()
		if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE ordinal_backfilled=0`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := unmarked(); n != 0 {
		t.Errorf("%d rows are not marked", n)
	}
	for _, pair := range [][2]string{{"har-ff", "har-00"}, {"har-00", "1700000000-0003"}, {"1700000000-0003", "1700000000-0007"}} {
		if ordinal(tr, pair[0]) >= ordinal(tr, pair[1]) {
			t.Errorf("%s must come before %s", pair[0], pair[1])
		}
	}

	insert(tr.DB(), "1700000000-0005", 1700000000) // an older build knows no ordinal
	before := ordinal(tr, "1700000000-0003")
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	tr = open()
	if got := ordinal(tr, "1700000000-0005"); got != legacyOrdinal("1700000000-0005", 1700000000, 1) {
		t.Errorf("row of an older build: ordinal %d", got)
	}
	if got := ordinal(tr, "1700000000-0003"); got != before {
		t.Errorf("ordinal changed from %d to %d by opening again", before, got)
	}
	tr.record(newFlow("a.example", "GET", "/", nil, nil))
	if n := unmarked(); n != 1 {
		t.Errorf("%d rows are not marked, want only the one recorded now", n)
	}
}

func TestImportArchiveWithoutOrdinals(t *testing.T) {
	tr, _ := openTraffic(t)
	for i := range 4 {
		id := fmt.Sprintf("1700000000-000%d", i)
		host := []string{"a.example", "b.example"}[i%2]
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,ordinal)
VALUES(?,1700000000,?,'GET','/',?,200,'',0,0,'',?)`, id, host, "http://"+host+"/"+id, legacyOrdinal(id, 1700000000, 1)); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head) VALUES(?,'','')`, id); err != nil {
			t.Fatal(err)
		}
	}
	want := urlsByTime(t, tr, "asc")
	dir := filepath.Join(t.TempDir(), "traffic")
	if _, err := tr.ExportHosts([]string{"a.example"}, dir); err != nil {
		t.Fatal(err)
	}
	raw, snapshot := readManifest(t, dir)
	if !strings.Contains(raw, `"ordinal"`) {
		t.Fatal("the archive has no ordinals to remove")
	}
	for i := range snapshot.Exchanges {
		snapshot.Exchanges[i].Ordinal = 0
	}
	stripped, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "traffic.json"), stripped, 0o600); err != nil {
		t.Fatal(err)
	}
	purgeHost(t, tr, "a.example")
	if n, err := tr.ImportArchive(dir); err != nil || n != 2 {
		t.Fatalf("ImportArchive = %d, %v", n, err)
	}
	checkOrder(t, tr, "restored", want)
	var marked int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE ordinal_backfilled<>0`).Scan(&marked); err != nil || marked != 0 {
		t.Errorf("%d rows are marked, %v, want none", marked, err)
	}
}

func readManifest(t *testing.T, dir string) (string, ArchiveSnapshot) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "traffic.json"))
	if err != nil {
		t.Fatal(err)
	}
	var snapshot ArchiveSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatal(err)
	}
	return string(raw), snapshot
}

func TestNextOrdinalAlwaysGrows(t *testing.T) {
	var tr Traffic
	first := tr.nextOrdinal(time.Unix(200, 0))
	if back := tr.nextOrdinal(time.Unix(100, 0)); back <= first {
		t.Fatalf("clock set back: %d after %d", back, first)
	}
	var mu sync.Mutex
	seen := map[int64]bool{}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 500 {
				v := tr.nextOrdinal(time.Unix(300, 0))
				mu.Lock()
				if seen[v] {
					t.Errorf("ordinal %d given twice", v)
				}
				seen[v] = true
				mu.Unlock()
			}
		})
	}
	wg.Wait()
}

// The list sorted by time must not read and sort the whole table.
func TestPageByTimeUsesIndex(t *testing.T) {
	tr, _ := openTraffic(t)
	for _, dir := range []string{"ASC", "DESC"} {
		plan := queryPlan(t, tr, `SELECT id,url FROM exchanges ORDER BY ts `+dir+`, ordinal `+dir+`, id `+dir+` LIMIT 100`)
		t.Log(plan)
		if !strings.Contains(plan, "idx_ex_ts_ordinal") {
			t.Errorf("%s: %s", dir, plan)
		}
	}
	var old int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name='idx_ex_ts'`).Scan(&old); err != nil || old != 0 {
		t.Errorf("old index still there: %d, %v", old, err)
	}
}

// Every way to record traffic stores an ordinal, in the order of the calls.
func TestEveryRecorderStoresOrdinal(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.record(newFlow("a.example", "GET", "/1", nil, nil))
	if err := tr.RecordExternal(ExternalExchange{Method: "GET", URL: "http://a.example/2", Status: 200}); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.RecordWireExchange(WireExchange{Method: "GET", URL: "http://a.example/3", Status: 200}); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse("http://a.example/4")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.recordStreamStart(requestView{method: "GET", url: u}, responseView{status: 200}, "sse", nil, ""); err != nil {
		t.Fatal(err)
	}
	rows, err := tr.DB().Query(`SELECT url FROM exchanges WHERE ordinal>0 ORDER BY ordinal`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			t.Fatal(err)
		}
		got = append(got, u[len(u)-1:])
	}
	if !slices.Equal(got, []string{"1", "2", "3", "4"}) {
		t.Errorf("exchanges with an ordinal, in order: %v, want all four", got)
	}
}

// foreignEntry is an entry as another tool writes it.
func foreignEntry(start, u string) HAREntry {
	return HAREntry{
		StartedDateTime: start,
		Request:         HARRequest{Method: "GET", URL: u, HTTPVersion: "HTTP/1.1"},
		Response:        HARResponse{Status: 200, HTTPVersion: "HTTP/1.1"},
	}
}

// upgrade gives the rows new ordinals, as if an older build had stored them.
func upgrade(t *testing.T, tr *Traffic) {
	t.Helper()
	if _, err := tr.DB().Exec(`UPDATE exchanges SET ordinal=0; ` + backfillOrdinals); err != nil {
		t.Fatal(err)
	}
}

// upgradeIndex turns the index into the one of an older build and opens it again.
func upgradeIndex(t *testing.T, tr *Traffic, dir string) *Traffic {
	t.Helper()
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	old := openLegacyIndex(t, dir)
	if _, err := old.Exec(`DROP INDEX idx_ex_ts_ordinal; ALTER TABLE exchanges DROP COLUMN ordinal;
ALTER TABLE exchanges DROP COLUMN ordinal_backfilled; CREATE INDEX idx_ex_ts ON exchanges(ts)`); err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	return reopen(t, tr, dir)
}

func reopen(t *testing.T, tr *Traffic, dir string) *Traffic {
	t.Helper()
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	return tr
}

// The start times are so close to the beginning of the second that their ordinals
// look like the ones of the upgrade. Only the mark tells them apart.
func TestLegacyPlacesOfStartsWithinMicroseconds(t *testing.T) {
	micros := []int{0, 15, 19, 20}
	for purged := 1; purged < 1<<len(micros)-1; purged++ {
		for _, by := range []string{"file", "HAR export", "archive"} {
			t.Run(fmt.Sprintf("purged %04b, left ones from %s", purged, by), func(t *testing.T) {
				tr, dir := openTraffic(t)
				doc := HAR{Log: &HARLog{Version: HARVersion}}
				var want []string
				missing := 0
				for i, us := range micros {
					host := "left.example"
					if purged>>i&1 == 1 {
						host = "purged.example"
						missing++
					}
					want = append(want, fmt.Sprintf("https://%s/%d", host, i))
					doc.Log.Entries = append(doc.Log.Entries, foreignEntry(fmt.Sprintf("2026-01-02T03:04:05.%06dZ", us), want[i]))
				}
				importHAR(t, tr, doc, len(want))
				tr = upgradeIndex(t, tr, dir)
				checkOrder(t, tr, "upgraded", want)
				purgeHost(t, tr, "purged.example")
				switch by { // the rows that are left come back with their mark
				case "HAR export":
					export, _, err := tr.ExportHAR(PageQuery{RespMin: -1, RespMax: -1}, HARExportOptions{})
					if err != nil {
						t.Fatal(err)
					}
					purgeHost(t, tr, "left.example")
					importHAR(t, tr, export, len(want)-missing)
				case "archive":
					archive := filepath.Join(t.TempDir(), "traffic")
					if _, err := tr.ExportHosts([]string{"left.example"}, archive); err != nil {
						t.Fatal(err)
					}
					purgeHost(t, tr, "left.example")
					if n, err := tr.ImportArchive(archive); err != nil || int(n) != len(want)-missing {
						t.Fatalf("ImportArchive = %d, %v", n, err)
					}
				}
				importHAR(t, tr, doc, missing)
				checkOrder(t, tr, "imported again", want)
				tr = reopen(t, tr, dir)
				checkOrder(t, tr, "opened again", want)

				// The ones that are back count as older rows too.
				purgeHost(t, tr, "left.example")
				importHAR(t, tr, doc, len(want)-missing)
				checkOrder(t, tr, "the others imported again", want)
			})
		}
	}
}

// The mark counts only if the row is still in the same second.
func TestLegacyMarkOfAnotherSecond(t *testing.T) {
	tr, _ := openTraffic(t)
	file := func(entries ...[2]string) HAR { // start and path
		doc := HAR{Log: &HARLog{Version: HARVersion}}
		for _, e := range entries {
			entry := foreignEntry("2026-01-02T03:04:"+e[0]+"Z", "https://a.example/"+e[1])
			entry.ArtexExchangeID = "id-" + e[1]
			doc.Log.Entries = append(doc.Log.Entries, entry)
		}
		return doc
	}
	importHAR(t, tr, file([2]string{"05", "moved"}), 1)
	upgrade(t, tr)
	importHAR(t, tr, file([2]string{"04.5", "1"}), 1)
	importHAR(t, tr, file([2]string{"04.6", "2"}, [2]string{"04.7", "moved"}), 1)
	checkOrder(t, tr, "start changed in the file", []string{"https://a.example/1", "https://a.example/2", "https://a.example/moved"})
}

// Without the mark, rows with such start times keep them, whatever the distance is.
func TestStartsWithinMicrosecondsAreNoLegacyRows(t *testing.T) {
	for _, mark := range []any{nil, false, "true", 1} {
		tr, _ := openTraffic(t)
		doc := HAR{Log: &HARLog{Version: HARVersion}}
		var want []string
		for i, us := range []int{15, 40, 500, 990} {
			want = append(want, fmt.Sprintf("https://%c.example/%d", 'a'+i%2, i))
			doc.Log.Entries = append(doc.Log.Entries, foreignEntry(fmt.Sprintf("2026-01-02T03:04:05.%06dZ", us), want[i]))
		}
		doc.Log.Entries[0].ArtexOrdinal = fmt.Sprint(1767323045*ordinalSecond + 12_000)
		doc.Log.Entries[0].ArtexOrdinalBackfilled = mark
		for _, n := range []int{4, 2} {
			importHAR(t, tr, doc, n)
			checkOrder(t, tr, fmt.Sprintf("mark %v", mark), want)
			var got string
			if err := tr.DB().QueryRow(`SELECT group_concat((ordinal%1000000000)||' '||ordinal_backfilled,', ' ORDER BY ordinal) FROM exchanges`).Scan(&got); err != nil ||
				got != "12000 0, 40000 0, 500000 0, 990000 0" {
				t.Errorf("mark %v: ordinals and marks %s, %v", mark, got, err)
			}
			export, _, err := tr.ExportHAR(PageQuery{RespMin: -1, RespMax: -1}, HARExportOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if raw, err := json.Marshal(export); err != nil || strings.Contains(string(raw), "_artexOrdinalBackfilled") {
				t.Errorf("mark %v: the export has a mark, %v", mark, err)
			}
			purgeHost(t, tr, "b.example")
		}
	}
}

// Ordinals without the mark can be anywhere between the older rows. They do not say
// where those rows are, but the exchanges that go back do not pass them either.
func TestLegacyPlacesNextToUnmarkedOrdinals(t *testing.T) {
	const second = 1767323045 * ordinalSecond
	for name, c := range map[string]struct {
		file []string       // "micros/ordinal/mark", with the ordinal and the mark in the file
		rows map[int]string // of these entries in the index, -1 for one of another file
		want string         // the ordinals and marks of the entries
	}{
		"in the file, behind the next older row": {[]string{"45", "49/49000/0", "60", "97", "98"},
			map[int]string{3: "22000/1"}, "12000/1 49000/0 14000/1 22000/1 98000/0"},
		"in the file, in front of the older row before": {[]string{"5", "6", "11/12500/0", "13"},
			map[int]string{0: "12000/1", 1: "14000/1"}, "12000/1 14000/1 12500/0 16000/1"},
		"in the file, in order": {[]string{"5", "13/13000/0", "14", "15"},
			map[int]string{0: "12000/1", 3: "14000/1"}, "12000/1 13000/0 13500/1 14000/1"},
		"in the file, not in the index": {[]string{"5", "6", "14/14000/0"},
			map[int]string{0: "12000/1"}, "12000/1 13000/1 14000/0"},
		"in the index, no room in front of it": {[]string{"5", "6", "7", "8", "12"},
			map[int]string{0: "12000/1", 4: "12003/0"}, "12000/1 12001/1 12002/1 12002/1 12003/0"},
		"in the index, between two older rows": {[]string{"5", "6", "13", "14", "15"},
			map[int]string{0: "12000/1", 2: "13000/0", 4: "14000/1"}, "12000/1 12500/1 13000/0 13500/1 14000/1"},
		"in the index, not in the order of the older row": {[]string{"1", "20", "21", "22", "40"},
			map[int]string{1: "20000/0", 2: "21000/0", 4: "12000/1"}, "10666/1 20000/0 21000/0 11332/1 12000/1"},
		"in the index, starts in front of the older rows": {[]string{"1", "8", "9", "20"},
			map[int]string{1: "8000/0", 3: "16000/1"}, "2000/1 8000/0 10000/1 16000/1"},
		"no room behind another file": {[]string{"1", "2"},
			map[int]string{-1: "13999/1", 1: "14000/1"}, "11999/1 14000/1 13999/1"},
		"in the index, by position": {[]string{"0", "0", "0", "0"},
			map[int]string{1: "1/0", 3: "16000/1"}, "12000/1 1/0 14000/1 16000/1"},
		"marks at the beginning of the second, in the file": {[]string{"0", "0", "0/3/1"},
			map[int]string{0: "1/1"}, "1/1 2/1 3/1"},
		"marks at the beginning of the second, in the index": {[]string{"0", "0", "0", "0"},
			map[int]string{0: "1/1", 2: "3/1"}, "1/1 2/1 3/1 2003/1"},
		"a mark on the first ordinal of the second": {[]string{"0", "0", "0"},
			map[int]string{0: "0/1", 2: "2/0"}, "0/1 1/1 2/0"},
		"a mark with an ordinal of another second": {[]string{"0/-5/1", "0", "0", "0"},
			map[int]string{1: "1/0", 3: "16000/1"}, "-5/1 1/0 12000/1 16000/1"},
		"a recorded one is no older import": {[]string{"0", "0", "recorded"},
			map[int]string{1: "2/0", 2: "1000007/1"}, "1/0 2/0 1000007/1"},
		"behind an older row out of order": {[]string{"1", "2", "3", "4", "5"},
			map[int]string{0: "12000/1", 1: "20000/1", 2: "13000/1", 4: "12500/1"}, "12000/1 20000/1 13000/1 22000/1 12500/1"},
		"a recorded one is no place to go to": {[]string{"1", "recorded", "3", "4", "5", "6"},
			map[int]string{0: "20000/1", 1: "1000007/1", 2: "12000/1", 3: "14000/1", 5: "13000/1"}, "20000/1 1000007/1 12000/1 14000/1 16000/1 13000/1"},
		"in the index, behind the last older row": {[]string{"5", "500", "600"},
			map[int]string{0: "12000/1", 1: "500000/0"}, "12000/1 500000/0 502000/1"},
	} {
		t.Run(name, func(t *testing.T) {
			tr, _ := openTraffic(t)
			doc, before := HAR{Log: &HARLog{Version: HARVersion}}, HAR{Log: &HARLog{Version: HARVersion}}
			set := func(e HAREntry, ordinal, mark string) HAREntry {
				offset, err := strconv.ParseInt(ordinal, 10, 64)
				if err != nil {
					t.Fatal(err)
				}
				e.ArtexOrdinal = fmt.Sprint(second + offset)
				if mark == "1" {
					e.ArtexOrdinalBackfilled = true
				}
				return e
			}
			if row, ok := c.rows[-1]; ok {
				ordinal, mark, _ := strings.Cut(row, "/")
				before.Log.Entries = append(before.Log.Entries, set(foreignEntry("2026-01-02T03:04:05Z", "https://other.example/"), ordinal, mark))
			}
			for i, f := range c.file {
				part := strings.Split(f, "/")
				micros, id := part[0], ""
				if micros == "recorded" {
					micros, id = "0", "1767323045-0007"
				}
				e := foreignEntry("2026-01-02T03:04:05."+strings.Repeat("0", 6-len(micros))+micros+"Z", fmt.Sprintf("https://a.example/%d", i))
				e.ArtexExchangeID = id
				if row, ok := c.rows[i]; ok {
					ordinal, mark, _ := strings.Cut(row, "/")
					before.Log.Entries = append(before.Log.Entries, set(e, ordinal, mark))
				}
				if len(part) == 3 {
					e = set(e, part[1], part[2])
				}
				doc.Log.Entries = append(doc.Log.Entries, e)
			}
			importHAR(t, tr, before, len(c.rows))
			missing := len(c.file)
			for i := range c.rows {
				if i >= 0 {
					missing--
				}
			}
			importHAR(t, tr, doc, missing)
			var got string
			if err := tr.DB().QueryRow(`SELECT group_concat((ordinal-?)||'/'||ordinal_backfilled,' ' ORDER BY url) FROM exchanges`, second).Scan(&got); err != nil || got != c.want {
				t.Errorf("ordinals and marks %s, %v, want %s", got, err, c.want)
			}
		})
	}
}

// An older build stored the rows of a HAR file without the fractions of a second.
// Importing the file again after a purge of one host puts the exchanges back between
// the rows that are left, also if the purge was before the upgrade, or if the index
// has other rows in the same second.
func TestLegacyImportReturnsToItsPlace(t *testing.T) {
	starts := map[string]func(i int) string{
		"whole seconds": func(int) string { return "" },
		"fractions":     func(i int) string { return fmt.Sprintf(".%d", i+1) },
		"both":          func(i int) string { return []string{".5", "", ".2"}[i%3] },
	}
	for name, fraction := range starts {
		for _, purgedBefore := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, purged before the upgrade: %v", name, purgedBefore), func(t *testing.T) {
				tr, _ := openTraffic(t)
				doc := HAR{Log: &HARLog{Version: HARVersion}}
				var want []string
				for sec, n := range []int{3, 6} {
					start := fmt.Sprintf("2026-01-02T03:04:0%d", sec)
					if !purgedBefore {
						u := fmt.Sprintf("https://other.example/%d", sec)
						importHAR(t, tr, HAR{Log: &HARLog{Version: HARVersion, Entries: []HAREntry{foreignEntry(start+"Z", u)}}}, 1)
						want = append(want, u)
					}
					for i := range n {
						u := fmt.Sprintf("https://%c.example/%d/%d", 'a'+i%3, sec, i)
						want = append(want, u)
						doc.Log.Entries = append(doc.Log.Entries, foreignEntry(start+fraction(i)+"Z", u))
					}
					// The same request once more is not another exchange.
					doc.Log.Entries = append(doc.Log.Entries, doc.Log.Entries[len(doc.Log.Entries)-n])
				}
				importHAR(t, tr, doc, 9)
				const behind = "https://other.example/behind"
				importHAR(t, tr, HAR{Log: &HARLog{Version: HARVersion, Entries: []HAREntry{foreignEntry("2026-01-02T03:04:01Z", behind)}}}, 1)
				want = append(want, behind)
				if purgedBefore {
					purgeHost(t, tr, "b.example")
				}
				upgrade(t, tr)
				if purgedBefore {
					importHAR(t, tr, doc, 3)
				}
				checkOrder(t, tr, "upgraded", want)
				for _, hosts := range [][]string{{"a.example"}, {"b.example"}, {"c.example"}, {"a.example", "b.example"}, {"b.example", "c.example"}} {
					for _, host := range hosts {
						purgeHost(t, tr, host)
					}
					importHAR(t, tr, doc, 3*len(hosts))
					checkOrder(t, tr, strings.Join(hosts, ", ")+" imported again", want)
				}
			})
		}
	}
}

// Next to such rows, an ordinal in the file and the counter in a recorded id still
// decide. Neither depends on what else is in the index.
func TestLegacyPlaceIsOnlyForUnknownOrder(t *testing.T) {
	tr, _ := openTraffic(t)
	doc := HAR{Log: &HARLog{Version: HARVersion}}
	for i, e := range [][2]string{
		{"har-1", "a.example"}, {"1767323045-0007", "b.example"}, {"har-2", "b.example"},
		{"1767323045-0003", "b.example"}, {"har-3", "a.example"}, {"1767323045-0005", "c.example"},
	} {
		entry := foreignEntry(fmt.Sprintf("2026-01-02T03:04:05.%dZ", i+1), "https://"+e[1]+"/"+e[0])
		entry.ArtexExchangeID = e[0]
		doc.Log.Entries = append(doc.Log.Entries, entry)
	}
	importHAR(t, tr, doc, 6)
	upgrade(t, tr)
	want := []string{
		"https://a.example/har-1", "https://b.example/har-2", "https://a.example/har-3",
		"https://b.example/1767323045-0003", "https://c.example/1767323045-0005", "https://b.example/1767323045-0007",
	}
	checkOrder(t, tr, "upgraded", want)
	purgeHost(t, tr, "b.example")
	importHAR(t, tr, doc, 3)
	checkOrder(t, tr, "one host imported again", want)
	purgeHost(t, tr, "a.example")
	purgeHost(t, tr, "b.example")
	importHAR(t, tr, doc, 5)
	checkOrder(t, tr, "all but one imported again", want)
	marks := func() (list string) {
		t.Helper()
		if err := tr.DB().QueryRow(`SELECT group_concat(ordinal_backfilled,' ' ORDER BY id) FROM exchanges`).Scan(&list); err != nil {
			t.Fatal(err)
		}
		return list
	}
	if got := marks(); got != "1 1 1 1 1 1" {
		t.Errorf("marks = %s, want one for every exchange that is back", got)
	}

	purgeHost(t, tr, "b.example")
	const ordinal = 1767323045*ordinalSecond + 7
	doc.Log.Entries[2].ArtexOrdinal = fmt.Sprint(ordinal)
	doc.Log.Entries[3].ArtexOrdinal = fmt.Sprint(ordinal + 1) // a recorded one
	importHAR(t, tr, doc, 3)
	if got := marks(); got != "0 1 1 1 0 1" {
		t.Errorf("marks = %s, want none for the ordinals in the file", got)
	}
	var got int64
	if err := tr.DB().QueryRow(`SELECT ordinal FROM exchanges WHERE id='har-2'`).Scan(&got); err != nil || got != ordinal {
		t.Errorf("ordinal = %d, %v, want the one in the file", got, err)
	}
}

// Rows that were imported after the upgrade have the time of their start. They keep
// it next to older rows, and do not count as such.
func TestLegacyPlacesNextToLaterImports(t *testing.T) {
	file := func(entries ...string) HAR { // "fraction host/path"
		doc := HAR{Log: &HARLog{Version: HARVersion}}
		for _, e := range entries {
			fraction, u, _ := strings.Cut(e, " ")
			doc.Log.Entries = append(doc.Log.Entries, foreignEntry("2026-01-02T03:04:05"+fraction+"Z", "https://"+u))
		}
		return doc
	}
	tr, _ := openTraffic(t)
	doc := file(".1 a.example/1", ".2 b.example/2", ".3 b.example/3", ".4 b.example/4", ".5 a.example/5", ".6 b.example/6", ".7 b.example/7")
	importHAR(t, tr, doc, 7)
	upgrade(t, tr)
	purgeHost(t, tr, "b.example")
	importHAR(t, tr, file(".6 b.example/6"), 1)
	importHAR(t, tr, doc, 4)
	checkOrder(t, tr, "a part of the file imported before", []string{
		"https://a.example/1", "https://b.example/2", "https://b.example/3", "https://b.example/4",
		"https://a.example/5", "https://b.example/6", "https://b.example/7",
	})

	tr, _ = openTraffic(t)
	importHAR(t, tr, file(".0005 a.example/1", " a.example/2", " a.example/3", ".5 b.example/5", ".8 a.example/8", ".8 a.example/9"), 6)
	importHAR(t, tr, file(".4 a.example/4"), 1)
	purgeHost(t, tr, "b.example")
	importHAR(t, tr, file(".0005 a.example/1", ".5 b.example/5"), 1)
	importHAR(t, tr, file(" a.example/3", ".6 b.example/6"), 1)
	importHAR(t, tr, file(".7 b.example/7", ".8 a.example/9"), 1)
	checkOrder(t, tr, "no older rows", []string{
		"https://a.example/2", "https://a.example/3", "https://a.example/1", "https://a.example/4", "https://b.example/5",
		"https://b.example/6", "https://b.example/7", "https://a.example/8", "https://a.example/9",
	})

	// Two files share an exchange that starts together with another one.
	tr, _ = openTraffic(t)
	importHAR(t, tr, file(".0005 a.example/1", ".0005 a.example/2", ".3 a.example/3"), 3)
	importHAR(t, tr, file(".0005 a.example/2", ".5 b.example/4"), 1)
	checkOrder(t, tr, "nearly the same start", []string{"https://a.example/1", "https://a.example/2", "https://a.example/3", "https://b.example/4"})

	// The ordinal of an export is not a sign of older rows either.
	tr, _ = openTraffic(t)
	exported := file(".2 a.example/3")
	exported.Log.Entries[0].ArtexOrdinal = fmt.Sprint(1767323045*ordinalSecond + 700_000_000)
	importHAR(t, tr, exported, 1)
	importHAR(t, tr, file(".05 a.example/1"), 1)
	importHAR(t, tr, file(".1 b.example/2", ".2 a.example/3"), 1)
	checkOrder(t, tr, "next to an export", []string{"https://a.example/1", "https://b.example/2", "https://a.example/3"})

	// The purge was before the upgrade, and the entries come back in two steps.
	tr, _ = openTraffic(t)
	importHAR(t, tr, file(" a.example/1", " a.example/9"), 2)
	upgrade(t, tr)
	importHAR(t, tr, file(" a.example/1", " b.example/8", " a.example/9"), 1)
	importHAR(t, tr, file(" a.example/1", " b.example/2", " b.example/3", " b.example/4", " b.example/5", " b.example/6", " b.example/8", " a.example/9"), 5)
	checkOrder(t, tr, "in two steps", []string{
		"https://a.example/1", "https://b.example/2", "https://b.example/3", "https://b.example/4", "https://b.example/5",
		"https://b.example/6", "https://b.example/8", "https://a.example/9",
	})

	// Two of the older rows, 1 and 5, are not in the order of the file.
	tr, _ = openTraffic(t)
	importHAR(t, tr, file(" a.example/2", " a.example/5", " a.example/3", " a.example/1"), 4)
	upgrade(t, tr)
	importHAR(t, tr, file(" a.example/1", " a.example/2", " a.example/3", " b.example/4", " a.example/5", " b.example/6"), 2)
	checkOrder(t, tr, "rows out of order", []string{
		"https://a.example/2", "https://a.example/5", "https://a.example/3", "https://b.example/4", "https://a.example/1", "https://b.example/6",
	})

	// An older build imported two parts of the file, the later one first.
	tr, _ = openTraffic(t)
	importHAR(t, tr, file(".3 a.example/3"), 1)
	importHAR(t, tr, file(".1 a.example/1"), 1)
	upgrade(t, tr)
	importHAR(t, tr, file(".0 b.example/0", ".1 a.example/1", ".2 b.example/2", ".3 a.example/3", ".4 b.example/4"), 3)
	checkOrder(t, tr, "no order of the file", []string{
		"https://b.example/0", "https://a.example/3", "https://a.example/1", "https://b.example/2", "https://b.example/4",
	})
}

// A row that is not in the order of the file keeps its place, whether it was there
// before the upgrade or not. The others go by the rows that are in order. Only the
// last one can also be behind it.
func TestLegacyPlacesNextToRowOutOfOrder(t *testing.T) {
	for _, before := range []bool{true, false} {
		tr, _ := openTraffic(t)
		doc := HAR{Log: &HARLog{Version: HARVersion}}
		for i, u := range []string{"a.example/0", "p.example/1", "b.example/2", "a.example/3", "b.example/4", "a.example/5", "b.example/6"} {
			doc.Log.Entries = append(doc.Log.Entries, foreignEntry(fmt.Sprintf("2026-01-02T03:04:05.%dZ", i+1), "https://"+u))
		}
		part := HAR{Log: &HARLog{Version: HARVersion, Entries: doc.Log.Entries[1:2]}}
		importHAR(t, tr, doc, 7)
		if !before {
			upgrade(t, tr)
		}
		purgeHost(t, tr, "p.example")
		importHAR(t, tr, part, 1)
		if before {
			upgrade(t, tr)
		}
		purgeHost(t, tr, "b.example")
		importHAR(t, tr, doc, 3)
		checkOrder(t, tr, fmt.Sprintf("moved before the upgrade: %v", before), []string{
			"https://a.example/0", "https://b.example/2", "https://a.example/3", "https://b.example/4",
			"https://a.example/5", "https://p.example/1", "https://b.example/6",
		})
	}
}

// The exchanges get the ordinals back that they had, so they still fit to an archive
// or an export from before the purge. This holds also if the purge ends while the
// import is running.
func TestLegacyImportReturnsToItsOrdinals(t *testing.T) {
	for _, fraction := range []string{"", ".%02d"} {
		tr, _ := openTraffic(t)
		doc := HAR{Log: &HARLog{Version: HARVersion}}
		purged := map[string]int{}
		for i := range 48 {
			start := "2026-01-02T03:04:05Z"
			if fraction != "" {
				start = fmt.Sprintf("2026-01-02T03:04:05"+fraction+"Z", i+1)
			}
			host := []string{"a.example", "b.example"}[i%2]
			if i >= 8 {
				host = "end.example"
			}
			purged[host]++
			doc.Log.Entries = append(doc.Log.Entries, foreignEntry(start, fmt.Sprintf("https://%s/%d", host, i)))
		}
		importHAR(t, tr, doc, 48)
		upgrade(t, tr)
		ordinals := func() (list string) {
			t.Helper()
			if err := tr.DB().QueryRow(`SELECT group_concat(url||' '||ordinal,', ' ORDER BY url) FROM exchanges`).Scan(&list); err != nil {
				t.Fatal(err)
			}
			return list
		}
		want := ordinals()
		for host, n := range purged {
			purgeHost(t, tr, host)
			importHAR(t, tr, doc, n)
			if got := ordinals(); got != want {
				t.Errorf("%s imported again: %s, want %s", host, got, want)
			}
		}

		plan, _, err := tr.harOrdinals(doc.Log.Entries) // what an import does first
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range doc.Log.Entries {
			ex, err := parseHAREntry(e)
			if err != nil {
				t.Fatal(err)
			}
			if got := fmt.Sprintf("%s %d", e.Request.URL, plan[ex.id]); !strings.Contains(want, got) {
				t.Errorf("planned %s, want %s", got, want)
			}
		}
	}
}

// A file that grows between the imports never uses up the room of its second.
func TestLegacyPlacesOfGrowingFile(t *testing.T) {
	tr, _ := openTraffic(t)
	doc := HAR{Log: &HARLog{Version: HARVersion}}
	var want []string
	for n := range 20 {
		for i := range 50 {
			u := fmt.Sprintf("https://a.example/%d/%d", n, i)
			want = append(want, u)
			doc.Log.Entries = append(doc.Log.Entries, foreignEntry("2026-01-02T03:04:05Z", u))
		}
		importHAR(t, tr, doc, 50)
		if n == 0 {
			importHAR(t, tr, HAR{Log: &HARLog{Version: HARVersion, Entries: []HAREntry{foreignEntry("2026-01-02T03:04:05Z", "https://other.example/")}}}, 1)
			upgrade(t, tr)
		}
	}
	if got := urlsByTime(t, tr, "asc"); !slices.Equal(got, append(want, "https://other.example/")) {
		t.Errorf("wrong order: %v", got)
	}
}

// A file that grows at the front fills the room in front of the older row. The entries
// that are added last get ordinals as low as positions in a file. Only the mark tells
// them apart.
func TestLegacyPlacesAtTheBeginningOfTheSecond(t *testing.T) {
	tr, _ := openTraffic(t)
	all := HAR{Log: &HARLog{Version: HARVersion}}
	var want []string
	for i := range 23 {
		host := "left.example"
		if i == 1 || i > 3 { // the ones that are left have the ordinals 1, 7 and 15
			host = "purged.example"
		}
		want = append(want, fmt.Sprintf("https://%s/%d", host, i))
		all.Log.Entries = append(all.Log.Entries, foreignEntry("2026-01-02T03:04:05Z", want[i]))
	}
	for i := range want {
		part := HAR{Log: &HARLog{Version: HARVersion, Entries: all.Log.Entries[len(want)-1-i:]}}
		importHAR(t, tr, part, 1)
		if i == 0 {
			upgrade(t, tr)
		}
	}
	checkOrder(t, tr, "imported", want)
	purgeHost(t, tr, "purged.example")
	importHAR(t, tr, all, len(want)-3)
	checkOrder(t, tr, "imported again", want)
}

// An edited or merged file can have entries with an ordinal and entries without one.
// The ones without go between the others, also if the index has none of them.
func TestLegacyPlacesNextToOrdinalsInFile(t *testing.T) {
	for _, fraction := range []string{"", ".%d"} {
		for _, purged := range [][]string{{"b.example"}, {"a.example", "b.example"}, {"b.example", "c.example"}, {"a.example", "b.example", "c.example"}} {
			tr, _ := openTraffic(t)
			doc := HAR{Log: &HARLog{Version: HARVersion}}
			var want []string
			for i, host := range []string{"b", "a", "b", "b", "c", "b"} {
				start := "2026-01-02T03:04:05Z"
				if fraction != "" {
					start = fmt.Sprintf("2026-01-02T03:04:05"+fraction+"Z", i+1)
				}
				want = append(want, fmt.Sprintf("https://%s.example/%d", host, i))
				doc.Log.Entries = append(doc.Log.Entries, foreignEntry(start, want[i]))
			}
			importHAR(t, tr, doc, 6)
			upgrade(t, tr)
			ordinals := map[int]string{}
			for _, i := range []int{1, 4} {
				var v string
				if err := tr.DB().QueryRow(`SELECT ordinal FROM exchanges WHERE url=?`, want[i]).Scan(&v); err != nil {
					t.Fatal(err)
				}
				doc.Log.Entries[i].ArtexOrdinal, ordinals[i] = v, v
				doc.Log.Entries[i].ArtexOrdinalBackfilled = true
			}
			n := 4
			for _, host := range purged {
				purgeHost(t, tr, host)
				if host != "b.example" {
					n++
				}
			}
			importHAR(t, tr, doc, n)
			when := fmt.Sprintf("fraction %q, purged %v", fraction, purged)
			checkOrder(t, tr, when, want)
			for i, v := range ordinals {
				var got string
				if err := tr.DB().QueryRow(`SELECT ordinal FROM exchanges WHERE url=?`, want[i]).Scan(&got); err != nil || got != v {
					t.Errorf("%s: ordinal of %s = %s, %v, want the one in the file, %s", when, want[i], got, err, v)
				}
			}
		}
	}
}

// Copies of a file with more entries each time come one after the other. Every entry
// gets an ordinal of its own as long as there is a free one between its neighbours.
func TestLegacyPlacesOfFilesWithMoreEntries(t *testing.T) {
	tr, _ := openTraffic(t)
	first, last, other := "https://left.example/first", "https://left.example/last", "https://other.example/"
	file := func(urls ...string) HAR {
		doc := HAR{Log: &HARLog{Version: HARVersion}}
		for _, u := range urls {
			doc.Log.Entries = append(doc.Log.Entries, foreignEntry("2026-01-02T03:04:05Z", u))
		}
		return doc
	}
	set := func(u string, offset int64) {
		t.Helper()
		if _, err := tr.DB().Exec(`UPDATE exchanges SET ordinal=?, ordinal_backfilled=1 WHERE url=?`, 1767323045*ordinalSecond+offset, u); err != nil {
			t.Fatal(err)
		}
	}
	noneShared := func(when string) {
		t.Helper()
		var shared int
		if err := tr.DB().QueryRow(`SELECT count(*)-count(DISTINCT ordinal) FROM exchanges`).Scan(&shared); err != nil || shared != 0 {
			t.Errorf("%s: %d exchanges have the ordinal of another one, %v", when, shared, err)
		}
	}
	for _, where := range []string{"in front", "behind", "in the middle"} {
		tr, _ = openTraffic(t)
		importHAR(t, tr, file(first, last), 2)
		upgrade(t, tr)
		urls := []string{first, last}
		for i := range 8 {
			at := map[string]int{"in front": 1, "behind": len(urls) - 1, "in the middle": len(urls) / 2}[where]
			urls = slices.Insert(urls, at, fmt.Sprintf("https://b.example/%d", i))
			importHAR(t, tr, file(urls...), 1)
		}
		checkOrder(t, tr, "one more entry "+where, urls)
		noneShared(where)
	}

	// In front of all rows of the file, also when the gap behind another file is full.
	tr, _ = openTraffic(t)
	importHAR(t, tr, file(other), 1)
	importHAR(t, tr, file(first), 1)
	upgrade(t, tr)
	urls := []string{first}
	for i := range 20 {
		urls = slices.Insert(urls, 0, fmt.Sprintf("https://b.example/%d", i))
		importHAR(t, tr, file(urls...), 1)
	}
	noneShared("at the beginning")
	if got := slices.DeleteFunc(urlsByTime(t, tr, "asc"), func(u string) bool { return u == other }); !slices.Equal(got, urls) {
		t.Errorf("at the beginning: %v", got)
	}

	// Exactly enough room, in one piece and behind the row of another file.
	for _, offsets := range [][3]int64{{12000, 12004, 14000}, {12000, 12001, 12005}, {12000, 12003, 12007}} {
		tr, _ = openTraffic(t)
		importHAR(t, tr, file(first, other, last), 3)
		set(first, offsets[0])
		set(other, offsets[1])
		set(last, offsets[2])
		importHAR(t, tr, file(first, "https://b.example/1", "https://b.example/2", "https://b.example/3", last), 3)
		noneShared(fmt.Sprint(offsets))
		if got := slices.DeleteFunc(urlsByTime(t, tr, "asc"), func(u string) bool { return u == other }); !slices.Equal(got,
			[]string{first, "https://b.example/1", "https://b.example/2", "https://b.example/3", last}) {
			t.Errorf("%v: %v", offsets, got)
		}
	}

	// The first row is not in the order of the file, but the entry is behind it too. There
	// is no free ordinal between that row and the last one.
	tr, _ = openTraffic(t)
	importHAR(t, tr, file(first, "https://left.example/1", "https://left.example/2", last), 4)
	set(first, 12005)
	set("https://left.example/1", 11000)
	set("https://left.example/2", 12000)
	set(last, 12006)
	importHAR(t, tr, file(first, "https://left.example/1", "https://left.example/2", "https://b.example/", last), 1)
	var ordinal int64
	if err := tr.DB().QueryRow(`SELECT ordinal%1000000000 FROM exchanges WHERE host='b.example'`).Scan(&ordinal); err != nil || ordinal != 12005 {
		t.Errorf("ordinal behind a row out of order = %d, %v, want 12005", ordinal, err)
	}

	// The neighbours are only in the file.
	tr, _ = openTraffic(t)
	doc := file(first, "https://b.example/1", "https://b.example/2", "https://b.example/3", last)
	doc.Log.Entries[0].ArtexOrdinal = "1767323045000012000"
	doc.Log.Entries[4].ArtexOrdinal = "1767323045000012004"
	doc.Log.Entries[0].ArtexOrdinalBackfilled, doc.Log.Entries[4].ArtexOrdinalBackfilled = true, true
	importHAR(t, tr, doc, 5)
	checkOrder(t, tr, "neighbours in the file", []string{first, "https://b.example/1", "https://b.example/2", "https://b.example/3", last})

	// The entries take the first gap that has enough room, or else the free ordinals
	// one by one. If there is none, they share the one of the row before.
	for _, c := range []struct {
		offsets [3]int64
		want    string // of the three entries, the first, the last and the other row
	}{
		{[3]int64{12000, 12004, 14000}, "12001 12002 12003 12000 14000 12004"},
		{[3]int64{12000, 12002, 12005}, "12001 12003 12004 12000 12005 12002"},
		{[3]int64{12000, 12002, 12004}, "12001 12003 12003 12000 12004 12002"},
		{[3]int64{12000, 12003, 12004}, "12001 12002 12002 12000 12004 12003"},
		{[3]int64{12000, 12001, 12004}, "12002 12003 12003 12000 12004 12001"},
		{[3]int64{12000, 12001, 12002}, "12000 12000 12000 12000 12002 12001"},
	} {
		tr, _ = openTraffic(t)
		importHAR(t, tr, file(first, other, last), 3)
		set(first, c.offsets[0])
		set(other, c.offsets[1])
		set(last, c.offsets[2])
		importHAR(t, tr, file(first, "https://b.example/1", "https://b.example/2", "https://b.example/3", last), 3)
		var got string
		if err := tr.DB().QueryRow(`SELECT group_concat(ordinal%1000000000,' ' ORDER BY url) FROM exchanges`).Scan(&got); err != nil || got != c.want {
			t.Errorf("%v: ordinals = %s, %v, want %s", c.offsets, got, err, c.want)
		}
	}
}

// An entry behind one with a later ordinal in the file keeps its start time, if that
// fits. A recorded exchange is no older row either, even in the first millisecond.
func TestLegacyPlacesKeepStartTimes(t *testing.T) {
	entry := func(fraction, u string, ordinal int64) HAREntry {
		e := foreignEntry("2026-01-02T03:04:05"+fraction+"Z", u)
		if ordinal > 0 {
			e.ArtexOrdinal = fmt.Sprint(1767323045*ordinalSecond + ordinal)
		}
		return e
	}
	older := func(fraction, u string, ordinal int64) HAREntry {
		e := entry(fraction, u, ordinal)
		e.ArtexOrdinalBackfilled = true
		return e
	}
	recorded := entry("", "https://a.example/recorded", 269_000)
	recorded.ArtexExchangeID = "1767323045-5933"
	recordedBefore := entry(".5", "https://a.example/recorded-before", 1_000_005)
	recordedBefore.ArtexExchangeID = "1767323045-0005"
	for name, c := range map[string]struct {
		before, file []HAREntry
		want         []string
	}{
		"not in the index": {nil,
			[]HAREntry{older(".1", "https://a.example/1", 12_000), entry(".8", "https://a.example/2", 800_000_000), entry(".9", "https://a.example/3", 0)},
			[]string{"https://a.example/1", "https://a.example/2", "https://a.example/3"}},
		"in the index": {[]HAREntry{entry(".2", "https://a.example/2", 0), entry(".4", "https://a.example/4", 0)},
			[]HAREntry{older(".1", "https://a.example/1", 12_000), older(".2", "https://a.example/2", 14_000), entry(".3", "https://a.example/3", 0), entry(".4", "https://a.example/4", 0)},
			[]string{"https://a.example/1", "https://a.example/2", "https://a.example/3", "https://a.example/4"}},
		"with an older row behind": {[]HAREntry{older(".1", "https://a.example/1", 12_000), older(".4", "https://a.example/4", 14_000)},
			[]HAREntry{older(".1", "https://a.example/1", 12_000), entry(".2", "https://a.example/2", 200_000_000), entry(".3", "https://a.example/3", 0), older(".4", "https://a.example/4", 14_000)},
			[]string{"https://a.example/1", "https://a.example/3", "https://a.example/4", "https://a.example/2"}},
		"recorded before the upgrade": {[]HAREntry{entry(".4", "https://other.example/", 0)},
			[]HAREntry{entry(".3", "https://a.example/1", 0), recordedBefore, entry(".6", "https://a.example/2", 0)},
			[]string{"https://a.example/recorded-before", "https://a.example/1", "https://other.example/", "https://a.example/2"}},
		"recorded": {nil,
			[]HAREntry{recorded, entry(".3", "https://a.example/1", 0), entry(".6", "https://a.example/2", 0)},
			[]string{"https://a.example/recorded", "https://a.example/1", "https://a.example/2"}},
	} {
		tr, _ := openTraffic(t)
		if len(c.before) > 0 {
			importHAR(t, tr, HAR{Log: &HARLog{Version: HARVersion, Entries: c.before}}, len(c.before))
		}
		importHAR(t, tr, HAR{Log: &HARLog{Version: HARVersion, Entries: c.file}}, len(c.want)-len(c.before))
		checkOrder(t, tr, name, c.want)
		purgeHost(t, tr, "a.example")
		importHAR(t, tr, HAR{Log: &HARLog{Version: HARVersion, Entries: c.file}}, len(c.file))
		checkOrder(t, tr, name+", imported again", c.want)
	}
}

// Ordinals in the file from any other time than the upgrade do not say where the older
// rows are, so the entries around them go by those rows alone.
func TestLegacyPlacesIgnoreOtherOrdinalsInFile(t *testing.T) {
	for _, ordinal := range []string{"1767323045000000003", "1767323045002000000", "1767323045500000000"} {
		tr, _ := openTraffic(t)
		doc := HAR{Log: &HARLog{Version: HARVersion}}
		for _, u := range []string{"https://a.example/1", "https://b.example/2", "https://c.example/3", "https://b.example/4"} {
			doc.Log.Entries = append(doc.Log.Entries, foreignEntry("2026-01-02T03:04:05Z", u))
		}
		importHAR(t, tr, doc, 4)
		upgrade(t, tr)
		purgeHost(t, tr, "b.example")
		purgeHost(t, tr, "c.example")
		doc.Log.Entries[2].ArtexOrdinal = ordinal
		for _, n := range []int{3, 2} { // the second time the index has that row too
			importHAR(t, tr, doc, n)
			got := slices.DeleteFunc(urlsByTime(t, tr, "asc"), func(u string) bool { return u == "https://c.example/3" })
			if !slices.Equal(got, []string{"https://a.example/1", "https://b.example/2", "https://b.example/4"}) {
				t.Errorf("ordinal %s: %v", ordinal, got)
			}
			purgeHost(t, tr, "b.example")
		}
	}
}

// The largest file that can be imported, all in one second: its rows keep their order
// in the upgrade, and also if only the first and the last one were left before it.
func TestLegacyPlacesHaveRoom(t *testing.T) {
	tr, _ := openTraffic(t)
	doc := HAR{Log: &HARLog{Version: HARVersion}}
	var want []string
	for i := range DefaultHARMaxImportEntries {
		host := "purged.example"
		if i == 0 || i == DefaultHARMaxImportEntries-1 {
			host = "left.example"
		}
		want = append(want, fmt.Sprintf("https://%s/%d", host, i))
		doc.Log.Entries = append(doc.Log.Entries, foreignEntry(fmt.Sprintf("2026-01-02T03:04:05.%04dZ", i+1), want[i]))
	}
	check := func(when string) {
		t.Helper()
		var got string
		if err := tr.DB().QueryRow(`SELECT group_concat(url,' ' ORDER BY ts,ordinal,id) FROM exchanges`).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != strings.Join(want, " ") {
			t.Errorf("%s: wrong order", when)
		}
	}
	importHAR(t, tr, doc, len(want))
	upgrade(t, tr)
	check("upgraded")
	purgeHost(t, tr, "purged.example")
	upgrade(t, tr)
	importHAR(t, tr, doc, len(want)-2)
	check("imported again")

	// The purged host is at the end.
	tr, _ = openTraffic(t)
	want = want[:1000]
	doc.Log.Entries = nil
	for i := range want {
		want[i] = fmt.Sprintf("https://left.example/%d", i)
		if i >= 700 {
			want[i] = fmt.Sprintf("https://purged.example/%d", i)
		}
		doc.Log.Entries = append(doc.Log.Entries, foreignEntry("2026-01-02T03:04:05Z", want[i]))
	}
	importHAR(t, tr, doc, len(want))
	purgeHost(t, tr, "purged.example")
	upgrade(t, tr)
	importHAR(t, tr, doc, 300)
	check("the end imported again")

	// More are missing between the first two than there is room for.
	tr, _ = openTraffic(t)
	doc.Log.Entries = nil
	for i := range DefaultHARMaxImportEntries {
		host := "left.example"
		if i > 0 && i <= 1000 {
			host = "purged.example"
		}
		doc.Log.Entries = append(doc.Log.Entries, foreignEntry("2026-01-02T03:04:05Z", fmt.Sprintf("https://%s/%d", host, i)))
	}
	importHAR(t, tr, doc, DefaultHARMaxImportEntries)
	purgeHost(t, tr, "purged.example")
	upgrade(t, tr)
	importHAR(t, tr, doc, 1000)
	var before int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE host='purged.example' AND ordinal<(SELECT ordinal FROM exchanges WHERE url LIKE '%/1001')`).Scan(&before); err != nil || before != 1000 {
		t.Errorf("%d of 1000 are in front of the next row, %v", before, err)
	}
}

// Equal ordinals are possible in files. The id still gives one fixed order.
func TestEqualOrdinalsStayStable(t *testing.T) {
	tr, _ := openTraffic(t)
	doc := HAR{Log: &HARLog{Version: HARVersion}}
	for _, id := range []string{"c", "a", "b"} {
		doc.Log.Entries = append(doc.Log.Entries, HAREntry{
			StartedDateTime: "2026-01-02T03:04:05Z", ArtexExchangeID: id, ArtexOrdinal: "1767323045000000001",
			Request: HARRequest{Method: "GET", URL: "http://a.example/" + id, HTTPVersion: "HTTP/1.1"}, Response: HARResponse{Status: 200, HTTPVersion: "HTTP/1.1"},
		})
	}
	importHAR(t, tr, doc, 3)
	checkOrder(t, tr, "imported", []string{"http://a.example/a", "http://a.example/b", "http://a.example/c"})
}

// Entries of one second go by their start time first and by their place in the
// file second, however close they are, also at the very end of the second.
func TestForeignHARGoesByStartTimeThenPlace(t *testing.T) {
	tr, _ := openTraffic(t)
	doc := HAR{Log: &HARLog{Version: HARVersion}}
	want := make([]string, 9)
	for i, e := range []struct {
		fraction string
		place    int
	}{
		{".000000100", 3}, {".999999999", 6}, {".000000101", 5}, {".000000099", 2}, {".999999999", 7},
		{"", 0}, {".000000001", 1}, {".000000100", 4}, {".999999999", 8},
	} {
		u := fmt.Sprintf("https://%s/entry%d", []string{"a.example", "b.example"}[i%2], i)
		want[e.place] = u
		doc.Log.Entries = append(doc.Log.Entries, HAREntry{
			StartedDateTime: "2026-01-02T03:04:05" + e.fraction + "Z",
			Request:         HARRequest{Method: "GET", URL: u, HTTPVersion: "HTTP/1.1"},
			Response:        HARResponse{Status: 200, HTTPVersion: "HTTP/1.1"},
		})
	}
	importHAR(t, tr, doc, 9)
	checkOrder(t, tr, "imported", want)
	purgeHost(t, tr, "a.example")
	importHAR(t, tr, doc, 5)
	checkOrder(t, tr, "imported again", want)
	var outside int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE ordinal/1000000000<>ts`).Scan(&outside); err != nil || outside != 0 {
		t.Errorf("%d ordinals are outside their second, %v", outside, err)
	}
}

// A number that no Go type can hold is as harmless as any other wrong value.
func TestImportIgnoresHugeOrdinalNumber(t *testing.T) {
	tr, _ := openTraffic(t)
	raw := `{"log":{"version":"1.2","creator":{"name":"x","version":"1"},"entries":[{"startedDateTime":"2026-01-02T03:04:05Z","_artexOrdinal":1e309,
"request":{"method":"GET","url":"http://a.example/","httpVersion":"HTTP/1.1"},"response":{"status":200,"httpVersion":"HTTP/1.1"}}]}}`
	if res, err := tr.ImportHAR([]byte(raw), HARImportOptions{}); err != nil || res.Imported != 1 {
		t.Fatalf("ImportHAR = %+v, %v", res, err)
	}
	var got int64
	if err := tr.DB().QueryRow(`SELECT ordinal FROM exchanges`).Scan(&got); err != nil || got != 1767323045*ordinalSecond+1 {
		t.Errorf("ordinal = %d, %v", got, err)
	}
}

// An older build that runs after the upgrade stores rows without an ordinal. They
// come after the ones already in that second, also when some of those are gone.
func TestBackfillContinuesAfterStoredRows(t *testing.T) {
	tr, _ := openTraffic(t)
	add := func(ids ...string) {
		t.Helper()
		for _, id := range ids {
			if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,1700000000,'a.example','GET','/',?,200,'',0,0,'')`, id, id); err != nil {
				t.Fatal(err)
			}
		}
		if err := tr.initIndex(); err != nil { // what opening the database does
			t.Fatal(err)
		}
	}
	check := func(when string, want ...string) {
		t.Helper()
		if got := urlsByTime(t, tr, "asc"); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", when, got, want)
		}
	}
	add("har-d", "har-c")
	add("har-b")
	check("added later", "har-d", "har-c", "har-b")
	if _, err := tr.DB().Exec(`DELETE FROM exchanges WHERE id='har-d'`); err != nil {
		t.Fatal(err)
	}
	add("har-a", "1700000000-0001")
	check("added after a purge", "har-c", "har-b", "har-a", "1700000000-0001")
}
