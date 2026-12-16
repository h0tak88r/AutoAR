package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// fillScanSlots takes every scan slot, as long-running scans would, and
// returns a func that frees one. Cleanup frees whatever is still held.
func fillScanSlots(t *testing.T) (freeOne func()) {
	t.Helper()
	held := 0
	for i := 0; i < cap(scanSemaphore); i++ {
		scanSemaphore <- struct{}{}
		held++
	}
	t.Cleanup(func() {
		for ; held > 0; held-- {
			<-scanSemaphore
		}
	})
	return func() {
		<-scanSemaphore
		held--
	}
}

func resText(res map[string]any) string {
	return res["content"].([]map[string]any)[0]["text"].(string)
}

// A scan launched while every slot is busy used to have no DB row until it got
// one: scan_detail said "not found" and list_scans could not see it. Its row
// is now written at once as queued, and it starts on its own when a slot frees.
func TestQueuedScanIsVisibleAndStartsWhenASlotFrees(t *testing.T) {
	withTestSQLite(t)
	freeOne := fillScanSlots(t)

	const id = "queued-scan-1"
	ran := make(chan struct{}, 2)
	go RunScanInProcess(id, "nuclei-panels", "admin.example.com", func() error { ran <- struct{}{}; return nil })

	waitFor(t, "queued row", func() bool { return scanStatus(id) == db.ScanStatusQueued })
	if len(ran) != 0 {
		t.Fatal("a queued scan must not run before it has a slot")
	}
	if !ScanIsActiveInMemory(id) {
		t.Fatal("a queued scan must count as active (deletes refuse it)")
	}

	detail := mcpCallTool("scan_detail", map[string]any{"scan_id": id})
	if detail["isError"] == true {
		t.Fatalf("scan_detail on a queued scan: %s", resText(detail))
	}
	var view struct {
		Status string         `json:"status"`
		Queue  *scanQueueInfo `json:"queue"`
	}
	if err := json.Unmarshal([]byte(resText(detail)), &view); err != nil {
		t.Fatalf("scan_detail JSON: %v", err)
	}
	if view.Status != db.ScanStatusQueued || view.Queue == nil || view.Queue.Position != 1 || view.Queue.Slots != cap(scanSemaphore) {
		t.Fatalf("scan_detail queue = %+v (status %q)", view.Queue, view.Status)
	}

	list := resText(mcpCallTool("list_scans", map[string]any{}))
	if !strings.Contains(list, id) || !strings.Contains(list, "1 queued") {
		t.Fatalf("list_scans must show the queued scan:\n%s", list)
	}
	if q := resText(mcpCallTool("list_scans", map[string]any{"status": "queued"})); !strings.Contains(q, id) {
		t.Fatalf("list_scans status=queued:\n%s", q)
	}
	if f := resText(mcpCallTool("list_scans", map[string]any{"status": "finished"})); strings.Contains(f, id) {
		t.Fatalf("status=finished must leave out a queued scan:\n%s", f)
	}

	freeOne()
	waitFor(t, "queued scan to run and finish", func() bool { return scanStatus(id) == "completed" && !scanWorkerTracked(id) })
	if len(ran) != 1 {
		t.Fatalf("scan ran %d times, want 1", len(ran))
	}
}

func TestQueuedScanCancelLeavesTheQueue(t *testing.T) {
	withTestSQLite(t)
	freeOne := fillScanSlots(t)

	const id = "queued-scan-cancel"
	ran := make(chan struct{}, 1)
	go RunScanInProcess(id, "js", "example.com", func() error { ran <- struct{}{}; return nil })
	waitFor(t, "queued row", func() bool { return scanStatus(id) == db.ScanStatusQueued })

	if err := CancelScanByID(id); err != nil {
		t.Fatalf("cancel a queued scan: %v", err)
	}
	waitFor(t, "cancelled row", func() bool { return scanStatus(id) == "cancelled" && !scanWorkerTracked(id) })
	if scanQueued(id) || ScanIsActiveInMemory(id) {
		t.Fatal("a cancelled scan must leave the queue")
	}

	// The slot it never took stays free for others: freeing one now must not
	// let the cancelled scan run.
	freeOne()
	if len(ran) != 0 {
		t.Fatal("a scan cancelled while queued must never run")
	}
	if err := CancelScanByID(id); err == nil {
		t.Fatal("cancelling it again must report it is not active")
	}
}

// run_scan tells the caller the scan is queued instead of only "started".
func TestMCPRunScanReportsQueued(t *testing.T) {
	withTestSQLite(t)
	fillScanSlots(t)

	res := mcpCallToolRole(mcpRoleMember, "run_scan", map[string]any{"type": "tech", "target": "example.com"})
	text := resText(res)
	if res["isError"] == true || !strings.Contains(text, "QUEUED") {
		t.Fatalf("run_scan with every slot busy: %q", text)
	}
	i := strings.Index(text, "scan_id: ")
	if i < 0 {
		t.Fatalf("no scan id in %q", text)
	}
	id := strings.TrimSuffix(strings.Fields(text[i+len("scan_id: "):])[0], ")")
	if scanStatus(id) != db.ScanStatusQueued {
		t.Fatalf("scan %s status %q, want queued", id, scanStatus(id))
	}
	detail := mcpCallToolRole(mcpRoleMember, "scan_detail", map[string]any{"scan_id": id})
	if detail["isError"] == true {
		t.Fatalf("member scan_detail on its queued scan: %s", resText(detail))
	}
	if err := CancelScanByID(id); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	waitFor(t, "cancelled", func() bool { return scanStatus(id) == "cancelled" && !scanWorkerTracked(id) })
}

// A restart fails a queued scan with a clear reason (it never started).
func TestInterruptedQueuedScanNotResumed(t *testing.T) {
	fn, why := interruptedScanResume(&db.ScanRecord{ScanID: "q", ScanType: "nuclei", Status: db.ScanStatusQueued})
	if fn != nil || !strings.Contains(why, "never started") {
		t.Fatalf("queued scan after restart: fn=%v why=%q", fn != nil, why)
	}
}

func TestMCPNucleiTypeRouting(t *testing.T) {
	withTestSQLite(t)
	// No template + a target is nuclei_target (its handler rejects this mode,
	// which proves the routing without starting a scan).
	res := mcpCallTool("run_scan", map[string]any{"type": "nuclei", "target": "admin.example.com", "mode": "everything"})
	if res["isError"] != true || !strings.Contains(resText(res), "Invalid mode") {
		t.Fatalf("nuclei + target, no template: %q", resText(res))
	}
	// A template + one target used to start a corpus-wide sweep, ignoring target.
	res = mcpCallTool("run_scan", map[string]any{"type": "nuclei", "target": "admin.example.com", "template": "id: x"})
	if res["isError"] != true || !strings.Contains(resText(res), "nuclei_target") {
		t.Fatalf("nuclei + template + target: %q", resText(res))
	}
	res = mcpCallTool("run_scan", map[string]any{"type": "nuclei"})
	if res["isError"] != true || !strings.Contains(resText(res), "nuclei_target") {
		t.Fatalf("bare nuclei must point at nuclei_target: %q", resText(res))
	}
}

func TestMCPListScansLimitAndStatus(t *testing.T) {
	withTestSQLite(t)
	for i := 0; i < 30; i++ {
		id := "done-" + strings.Repeat("x", i%3) + string(rune('a'+i%26)) + string(rune('a'+i/26))
		if err := db.CreateScan(&db.ScanRecord{ScanID: id, ScanType: "tech", Target: "example.com", Status: "completed"}); err != nil {
			t.Fatal(err)
		}
	}
	count := func(args map[string]any) int {
		var rows []map[string]any
		text := resText(mcpCallTool("list_scans", args))
		if err := json.Unmarshal([]byte(text[strings.Index(text, "\n")+1:]), &rows); err != nil {
			t.Fatalf("list_scans JSON: %v\n%s", err, text)
		}
		return len(rows)
	}
	if n := count(map[string]any{}); n != 20 {
		t.Fatalf("default limit: %d rows, want 20", n)
	}
	if n := count(map[string]any{"limit": float64(500)}); n != 30 {
		t.Fatalf("limit 500 over 30 scans: %d rows, want 30", n)
	}
	if n := count(map[string]any{"limit": float64(5), "status": "completed"}); n != 5 {
		t.Fatalf("status=completed limit 5: %d rows", n)
	}
	if res := mcpCallTool("list_scans", map[string]any{"status": "bogus"}); res["isError"] != true {
		t.Fatal("unknown status must be refused")
	}
}

func TestMCPProgramRef(t *testing.T) {
	for _, tc := range []struct{ platform, handle, program, wantP, wantH string }{
		{"", "", "h1 security", "h1", "security"},
		{"", "", "hackerone security", "h1", "security"},
		{"ywh", "", "acme", "ywh", "acme"},
		{"", "", "acmecorp", "", "acmecorp"},
		{"bc", "acme", "h1 other", "bc", "acme"},
	} {
		p, h := mcpProgramRef(tc.platform, tc.handle, tc.program)
		if p != tc.wantP || h != tc.wantH {
			t.Errorf("mcpProgramRef(%q,%q,%q) = %q,%q want %q,%q", tc.platform, tc.handle, tc.program, p, h, tc.wantP, tc.wantH)
		}
	}
	res := mcpCallTool("programs", map[string]any{"action": "info", "program": "acmecorp"})
	if res["isError"] != true || !strings.Contains(resText(res), `program="h1 security"`) {
		t.Fatalf("programs info without a platform must name the accepted arguments: %q", resText(res))
	}
}
