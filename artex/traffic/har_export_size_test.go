package traffic

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestExportHARSkipsOversizedBlobBeforeReading(t *testing.T) {
	tr, _ := openTraffic(t)
	big := bytes.Repeat([]byte("A"), 16<<20)
	tr.record(newFlow("big.example.test", "GET", "/blob", nil, big, withRespType("text/plain")))

	var blobCount int
	if err := tr.db.QueryRow(`SELECT count(*) FROM exchange_bodies WHERE COALESCE(resp_blob,'') <> ''`).Scan(&blobCount); err != nil || blobCount != 1 {
		t.Fatalf("expected 1 spilled resp_blob, got count=%d err=%v", blobCount, err)
	}

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	doc, meta, err := tr.ExportHAR(PageQuery{Host: "big.example.test", RespMin: -1, RespMax: -1}, HARExportOptions{
		MaxEntries:    10,
		MaxTotalBytes: 1024,
	})
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Log.Entries) != 0 || !meta.Truncated || meta.TruncatedReason != "max_bytes" {
		t.Fatalf("ExportHAR got entries=%d meta=%+v, want 0 entries truncated max_bytes", len(doc.Log.Entries), meta)
	}
	if delta := after.TotalAlloc - before.TotalAlloc; delta > 4<<20 {
		t.Fatalf("ExportHAR allocated %d bytes for a 16 MiB blob beyond MaxTotalBytes=1024", delta)
	}
}

func TestExportHAROversizedInlinePreviewAndMaxInt64Limit(t *testing.T) {
	tr, _ := openTraffic(t)
	// Simulate an archive row holding a small blob alongside a 16 MiB inline body.
	tr.record(newFlow("inline.example.test", "GET", "/p", nil, []byte("small"), withRespType("text/plain")))
	if tr.ftsq != nil {
		tr.ftsq.wait()
	}
	var exID string
	if err := tr.db.QueryRow(`SELECT id FROM exchanges WHERE host='inline.example.test'`).Scan(&exID); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("tiny"))
	hash := hex.EncodeToString(sum[:])
	bp := filepath.Join(tr.dir, "_blobs", "sha256", hash[:2], hash+".bin")
	if err := os.MkdirAll(filepath.Dir(bp), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bp, []byte("tiny"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`UPDATE exchange_bodies SET resp_blob=?, resp_body=? WHERE id=?`, hash, bytes.Repeat([]byte("B"), 16<<20), exID); err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	doc, meta, err := tr.ExportHAR(PageQuery{Host: "inline.example.test", RespMin: -1, RespMax: -1}, HARExportOptions{
		MaxEntries:    10,
		MaxTotalBytes: 1024,
	})
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Log.Entries) != 1 || meta.Truncated {
		t.Fatalf("inline+blob got entries=%d meta=%+v, want 1 untruncated entry using blob size", len(doc.Log.Entries), meta)
	}
	if delta := after.TotalAlloc - before.TotalAlloc; delta > 4<<20 {
		t.Fatalf("ExportHAR allocated %d bytes scanning oversized inline body beside blob", delta)
	}

	// Legacy exchange with MaxTotalBytes=math.MaxInt64 must not overflow maxBytes+8.
	legDir := filepath.Join(tr.dir, "leg-max")
	if err := os.MkdirAll(legDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legDir, "request.http"), []byte("GET / HTTP/1.1\r\nHost: leg.example.test\r\n\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legDir, "response.http"), []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`INSERT INTO exchanges(id,ts,host,method,url,status,content_type,path) VALUES('leg-max-1',1,'leg.example.test','GET','http://leg.example.test/',200,'text/plain','leg-max')`); err != nil {
		t.Fatal(err)
	}
	legDoc, legMeta, err := tr.ExportHAR(PageQuery{Host: "leg.example.test", RespMin: -1, RespMax: -1}, HARExportOptions{
		MaxEntries:    10,
		MaxTotalBytes: math.MaxInt64,
	})
	if err != nil || len(legDoc.Log.Entries) != 1 || legMeta.Truncated {
		t.Fatalf("legacy math.MaxInt64 got entries=%d meta=%+v err=%v, want 1 untruncated entry", len(legDoc.Log.Entries), legMeta, err)
	}
}

func TestExportHARInlineOnlyOversizedAndBoundedFileRead(t *testing.T) {
	tr, _ := openTraffic(t)
	// Inline-only 16 MiB resp_body with no resp_blob must fail the budget before scanning.
	tr.record(newFlow("inline-only.example.test", "GET", "/big-inline", nil, []byte("ok"), withRespType("text/plain")))
	if tr.ftsq != nil {
		tr.ftsq.wait()
	}
	var exID string
	if err := tr.db.QueryRow(`SELECT id FROM exchanges WHERE host='inline-only.example.test'`).Scan(&exID); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`UPDATE exchange_bodies SET resp_blob=NULL, resp_body=? WHERE id=?`, bytes.Repeat([]byte("C"), 16<<20), exID); err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	doc, meta, err := tr.ExportHAR(PageQuery{Host: "inline-only.example.test", RespMin: -1, RespMax: -1}, HARExportOptions{
		MaxEntries:    10,
		MaxTotalBytes: 1024,
	})
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Log.Entries) != 0 || !meta.Truncated || meta.TruncatedReason != "max_bytes" {
		t.Fatalf("inline-only got entries=%d meta=%+v, want 0 truncated max_bytes", len(doc.Log.Entries), meta)
	}
	if delta := after.TotalAlloc - before.TotalAlloc; delta > 4<<20 {
		t.Fatalf("ExportHAR allocated %d bytes for inline-only 16 MiB body", delta)
	}

	// readFileBounded stops at maxBytes+1 without reading the full file.
	grown := filepath.Join(t.TempDir(), "grown.bin")
	if err := os.WriteFile(grown, bytes.Repeat([]byte("D"), 6<<20), 0o644); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&before)
	data, over, err := readFileBounded(grown, 1024)
	runtime.ReadMemStats(&after)
	if err != nil || !over || data != nil {
		t.Fatalf("readFileBounded got len=%d over=%v err=%v, want nil, true, nil", len(data), over, err)
	}
	if delta := after.TotalAlloc - before.TotalAlloc; delta > 1<<20 {
		t.Fatalf("readFileBounded allocated %d bytes for a 6 MiB file with limit 1024", delta)
	}
	if got, over, err := readFileBounded(grown, math.MaxInt64); err != nil || over || len(got) != 6<<20 {
		t.Fatalf("readFileBounded(math.MaxInt64) got len=%d over=%v err=%v", len(got), over, err)
	}
}

func TestExportHARLegacyOverBudgetBoundedRead(t *testing.T) {
	tr, _ := openTraffic(t)
	legDir := filepath.Join(tr.dir, "leg-big")
	if err := os.MkdirAll(legDir, 0o755); err != nil {
		t.Fatal(err)
	}
	bigReq := append([]byte("POST / HTTP/1.1\r\nHost: leg-big.example.test\r\n\r\n"), bytes.Repeat([]byte("E"), 6<<20)...)
	if err := os.WriteFile(filepath.Join(legDir, "request.http"), bigReq, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legDir, "response.http"), []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`INSERT INTO exchanges(id,ts,host,method,url,status,content_type,path) VALUES('leg-big-1',1,'leg-big.example.test','POST','http://leg-big.example.test/',200,'text/plain','leg-big')`); err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	doc, meta, err := tr.ExportHAR(PageQuery{Host: "leg-big.example.test", RespMin: -1, RespMax: -1}, HARExportOptions{
		MaxEntries:    10,
		MaxTotalBytes: 1024,
	})
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Log.Entries) != 0 || !meta.Truncated || meta.TruncatedReason != "max_bytes" {
		t.Fatalf("legacy over-budget got entries=%d meta=%+v, want 0 entries truncated max_bytes", len(doc.Log.Entries), meta)
	}
	if delta := after.TotalAlloc - before.TotalAlloc; delta > 2<<20 {
		t.Fatalf("ExportHAR allocated %d bytes for a 6 MiB legacy request.http beyond MaxTotalBytes=1024", delta)
	}
}
