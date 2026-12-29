package traffic

import (
	"bytes"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
)

// A body search right after recording finds the exchange, though indexing
// now happens on the background queue.
func TestBodySearchSeesJustRecordedExchange(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	if tr.ftsq == nil {
		t.Skip("no full-text index in this build")
	}
	for i := range 20 {
		body := bytes.Repeat([]byte("filler text "), 5000)
		if i == 19 {
			body = append(body, "apiKey=AKIAEXAMPLE123"...)
		}
		tr.record(newFlow("app.example", "GET", "/static/app.js", nil, body))
	}
	got, err := tr.query("", "", "AKIAEXAMPLE123", 0, 10)
	if err != nil || len(got) != 1 {
		t.Fatalf("body search = %d results, %v; want 1", len(got), err)
	}
}

// A queued entry whose exchange was deleted before the worker reached it is
// dropped, so it cannot attach to a later exchange that reuses the rowid.
func TestQueuedIndexSkipsDeletedExchange(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	if tr.ftsq == nil {
		t.Skip("no full-text index in this build")
	}
	if _, err := tr.db.Exec(`INSERT INTO ex_fts_pending(rowid,id,content) VALUES(4242,'gone','orphan-marker-xyz')`); err != nil {
		t.Fatal(err)
	}
	tr.ftsq.index(ftsJob{rowid: 4242, id: "gone"})
	var indexed, pending int
	if err := tr.db.QueryRow(`SELECT count(*) FROM ex_fts WHERE ex_fts MATCH '"orphan-marker-xyz"'`).Scan(&indexed); err != nil || indexed != 0 {
		t.Fatalf("orphan index rows = %d, %v; want 0", indexed, err)
	}
	if err := tr.db.QueryRow(`SELECT count(*) FROM ex_fts_pending`).Scan(&pending); err != nil || pending != 0 {
		t.Fatalf("pending rows = %d, %v; want 0", pending, err)
	}
}

// An exchange recorded but not yet indexed when the process stops is indexed
// on the next Open instead of staying invisible to body search.
func TestPendingIndexSurvivesRestart(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if tr.ftsq == nil {
		tr.Close()
		t.Skip("no full-text index in this build")
	}
	tr.ftsq.close() // the worker is gone, as after a kill
	tr.record(newFlow("app.example", "GET", "/config.js", nil, []byte("var key = 'restart-marker-77';")))
	tr.Close()

	tr, err = Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	got, err := tr.query("", "", "restart-marker-77", 0, 10)
	if err != nil || len(got) != 1 {
		t.Fatalf("body search after restart = %d results, %v; want 1", len(got), err)
	}
}

// queuePending commits n entries and queues them in one step, so the worker finds
// all of them. It returns their ids.
func queuePending(t *testing.T, tr *Traffic, n int) []string {
	t.Helper()
	tr.wmu.Lock()
	defer tr.wmu.Unlock()
	tx, err := tr.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var ids []string
	var jobs []ftsJob
	for i := range n {
		id := fmt.Sprintf("queued-%04d", i)
		text := fmt.Sprintf("marker%04dz", i)
		res, err := tx.Exec(`INSERT INTO exchanges(id,ts,host,url) VALUES(?,1,'queued.example','http://queued.example/')`, id)
		if err != nil {
			t.Fatal(err)
		}
		rowid, _ := res.LastInsertId()
		if _, err := tx.Exec(`INSERT INTO ex_fts_pending(rowid,id,content) VALUES(?,?,?)`, rowid, id, text); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		jobs = append(jobs, ftsJob{rowid: rowid, id: id, size: len(text)})
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	for _, j := range jobs {
		tr.ftsq.add(j)
	}
	return ids
}

// indexed returns the ids whose own marker the full-text index holds.
func indexed(t *testing.T, tr *Traffic, ids []string) []string {
	t.Helper()
	var out []string
	for i, id := range ids {
		var n int
		if err := tr.db.QueryRow(`SELECT count(*) FROM ex_fts JOIN exchanges e ON e.rowid=ex_fts.rowid WHERE ex_fts MATCH ? AND e.id=?`,
			fmt.Sprintf(`"marker%04dz"`, i), id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 1 {
			t.Fatalf("%s is indexed %d times", id, n)
		}
		if n == 1 {
			out = append(out, id)
		}
	}
	return out
}

// A batch ends at its number of entries or at its bytes, keeps the order, and
// an entry above the byte limit goes alone.
func TestFTSBatchLimits(t *testing.T) {
	t.Parallel()
	const half, large = maxFTSBatchBytes / 2, 64 * maxFTSBatchBytes
	repeat := func(n, size int) []int { return slices.Repeat([]int{size}, n) }
	for name, c := range map[string]struct {
		sizes []int
		want  []int // entries of each batch
	}{
		"one":             {repeat(1, 10), []int{1}},
		"count":           {repeat(130, 10), []int{64, 64, 2}},
		"exactly bytes":   {repeat(5, half), []int{2, 2, 1}},
		"bytes":           {repeat(4, half+1), []int{1, 1, 1, 1}},
		"large one first": {[]int{large, 1, 1}, []int{1, 2}},
		"large one last":  {[]int{1, 1, large}, []int{2, 1}},
	} {
		q := &ftsQueue{}
		for i, size := range c.sizes {
			q.jobs = append(q.jobs, ftsJob{rowid: int64(i), size: size})
		}
		var got []int
		next := int64(0)
		for len(q.jobs) > 0 {
			batch := q.take()
			for _, j := range batch {
				if j.rowid != next {
					t.Fatalf("%s: entry %d came at position %d", name, j.rowid, next)
				}
				next++
			}
			got = append(got, len(batch))
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: batches of %v, want %v", name, got, c.want)
		}
	}
}

// The queue knows the size of what it holds, or the byte limit means nothing.
func TestQueuedJobsCarryTheirSize(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	if tr.ftsq == nil {
		t.Skip("no full-text index in this build")
	}
	tr.ftsq.close()
	// A queue without a worker keeps what it is given.
	idle := func() *ftsQueue {
		q := &ftsQueue{t: tr, exited: make(chan struct{})}
		q.cond = sync.NewCond(&q.mu)
		close(q.exited)
		return q
	}
	check := func(q *ftsQueue) {
		t.Helper()
		if len(q.jobs) != 2 {
			t.Fatalf("%d jobs queued, want 2", len(q.jobs))
		}
		for _, j := range q.jobs {
			var content string
			if err := tr.db.QueryRow(`SELECT content FROM ex_fts_pending WHERE id=?`, j.id).Scan(&content); err != nil {
				t.Fatal(err)
			}
			if j.size != len(content) {
				t.Errorf("%s queued with size %d, want %d", j.id, j.size, len(content))
			}
		}
	}
	tr.ftsq = idle()
	body := []byte("caf\u00e9 au lait")
	tr.record(newFlow("app.example", "GET", "/1", nil, body))
	if _, err := tr.RecordWireExchange(WireExchange{Method: "GET", URL: "http://app.example/2", Status: 200, ResponseHead: []byte("HTTP/1.1 200 OK\r\n\r\n"), ResponseBody: body}); err != nil {
		t.Fatal(err)
	}
	check(tr.ftsq)
	restarted := idle()
	restarted.resume()
	check(restarted)
}

// One batch can hold a deleted exchange, a rowid that now belongs to another
// exchange and an entry that cannot be written. Each costs only itself.
func TestFTSBatchKeepsGoodEntries(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if tr.ftsq == nil {
		tr.Close()
		t.Skip("no full-text index in this build")
	}
	if _, err := tr.db.Exec(`CREATE TRIGGER broken BEFORE DELETE ON ex_fts_pending WHEN old.id='queued-0004' BEGIN SELECT RAISE(ABORT, 'broken entry'); END`); err != nil {
		t.Fatal(err)
	}
	tr.ftsq.close()
	ids := queuePending(t, tr, 10)
	var jobs []ftsJob
	for i, id := range ids {
		jobs = append(jobs, ftsJob{rowid: int64(i + 1), id: id})
	}
	if _, err := tr.db.Exec(`DELETE FROM exchanges WHERE id='queued-0002'; UPDATE exchanges SET id='successor' WHERE id='queued-0006'`); err != nil {
		t.Fatal(err)
	}
	logs := captureLog(t)
	tr.ftsq.index(jobs...)
	want := slices.DeleteFunc(slices.Clone(ids), func(id string) bool {
		return id == "queued-0002" || id == "queued-0004" || id == "queued-0006"
	})
	if got := indexed(t, tr, ids); !slices.Equal(got, want) {
		t.Fatalf("indexed %v, want %v", got, want)
	}
	if n := countRows(t, tr, "ex_fts"); n != len(want) {
		t.Fatalf("%d index rows, want %d", n, len(want))
	}
	var left string
	if err := tr.db.QueryRow(`SELECT group_concat(id) FROM ex_fts_pending`).Scan(&left); err != nil || left != "queued-0004" {
		t.Fatalf("pending after the batch: %q, %v; want only queued-0004", left, err)
	}
	if out := logs.String(); strings.Count(out, "ERROR") != 1 || !strings.Contains(out, "exchange=queued-0004") {
		t.Fatalf("log: %q", out)
	}
	// The entry is tried again at the next start.
	if _, err := tr.db.Exec(`DROP TRIGGER broken`); err != nil {
		t.Fatal(err)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	if tr, err = Open(dir, "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	tr.ftsq.wait()
	if got := indexed(t, tr, ids); len(got) != len(want)+1 || !slices.Contains(got, "queued-0004") {
		t.Fatalf("indexed after a restart: %v", got)
	}
}

// The response of the target waits for one batch at most, however long the
// queue is, and Close does not wait for the rest of it. The next start indexes
// what is left, each entry once.
func TestRecordingGoesOnWhileQueueDrains(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if tr.ftsq == nil {
		tr.Close()
		t.Skip("no full-text index in this build")
	}
	const queued, recorded = 50 * maxFTSBatch, 10
	ids := queuePending(t, tr, queued)
	for i := range recorded {
		tr.record(newFlow("live.example", "GET", fmt.Sprintf("/%d", i), nil, []byte("live")))
	}
	tr.ftsq.mu.Lock()
	left := len(tr.ftsq.jobs)
	tr.ftsq.mu.Unlock()
	if left < recorded {
		t.Fatalf("recording waited until only %d entries were left", left)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	if tr, err = Open(dir, "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	if n := countRows(t, tr, "ex_fts_pending"); n == 0 {
		t.Fatal("Close waited for the whole queue")
	}
	tr.ftsq.wait()
	if done, queued := tr.ftsq.done, tr.ftsq.queued; done != queued {
		t.Fatalf("%d of %d entries counted as done, a search would wait for the rest", done, queued)
	}
	if n := countRows(t, tr, "ex_fts_pending"); n != 0 {
		t.Fatalf("%d entries still pending", n)
	}
	if n := countRows(t, tr, "ex_fts"); n != queued+recorded {
		t.Fatalf("%d index rows, want %d", n, queued+recorded)
	}
	some := ids[:2*maxFTSBatch]
	if got := indexed(t, tr, some); !slices.Equal(got, some) {
		t.Fatalf("%d of the first %d entries found", len(got), len(some))
	}
}

// BenchmarkRecordScript is the time the proxy holds a response for, recording a
// 1 MiB script body with the indexer idle.
func BenchmarkRecordScript(b *testing.B) {
	tr, err := Open(b.TempDir(), "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer tr.Close()
	body := bytes.Repeat([]byte("function a(b){return b.c+\"x\"};var q=1;"), 1<<20/40)
	for b.Loop() {
		f := newFlow("app.example", "GET", "/static/app.js", nil, body)
		f.Response.Header = http.Header{"Content-Type": []string{"application/javascript"}}
		tr.record(f)
		b.StopTimer()
		if tr.ftsq != nil {
			tr.ftsq.wait()
		}
		b.StartTimer()
	}
}
