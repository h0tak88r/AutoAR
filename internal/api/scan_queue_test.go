package api

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
)

// fillScanSlots takes every scan slot, as long-running scans would, and
// returns a func that frees one. Cleanup frees whatever is still held.
func fillScanSlots(t *testing.T) (freeOne func()) {
	t.Helper()
	held := 0
	for scanSlots.TryAcquire() {
		held++
	}
	t.Cleanup(func() {
		for ; held > 0; held-- {
			scanSlots.Release()
		}
	})
	return func() {
		scanSlots.Release()
		held--
	}
}

func resText(res map[string]any) string {
	return res["content"].([]map[string]any)[0]["text"].(string)
}

// A paused scan that someone resumes joins the queue at its end, however long ago it
// started.
func TestQueuePositionIsTheOrderOfArrival(t *testing.T) {
	withTestDB(t)
	now := time.Now()
	for _, r := range []*db.ScanRecord{
		{ScanID: "resumed", Status: scanStatusPaused, StartedAt: now.Add(-72 * time.Hour), LastUpdate: now.Add(-2 * time.Hour)},
		{ScanID: "second", Status: db.ScanStatusQueued, StartedAt: now.Add(-30 * time.Minute), LastUpdate: now.Add(-30 * time.Minute)},
		{ScanID: "first", Status: db.ScanStatusQueued, StartedAt: now.Add(-time.Hour), LastUpdate: now.Add(-time.Hour)},
	} {
		r.ScanType, r.Target = "nuclei", "app.example.com"
		if err := db.CreateScan(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.QueueScanResume("resumed"); err != nil {
		t.Fatal(err)
	}
	for i, id := range []string{"first", "second", "resumed"} {
		rec, err := db.GetScan(id)
		if err != nil {
			t.Fatal(err)
		}
		if q := scanQueueState(rec); q == nil || q.Position != i+1 || q.Queued != 3 {
			t.Errorf("%s: %+v, want position %d of 3", id, q, i+1)
		}
	}
}

// A scan that someone puts first starts although every slot is taken; the others wait on.
func TestAQueuedScanThatIsPutFirstStartsAtOnce(t *testing.T) {
	withTestDB(t)
	free := fillScanSlots(t)
	ran := make(chan string, 9)
	launch := func(id string) {
		go RunScanInProcess(id, "nuclei-panels", "admin.example.com", func() error { ran <- id; return nil })
		waitFor(t, id+" to be queued", func() bool { return scanStatus(id) == db.ScanStatusQueued })
	}
	launch("scan-a")
	launch("scan-b")
	rec, err := db.GetScan("scan-b")
	if err != nil {
		t.Fatal(err)
	}
	if q := scanQueueState(rec); q == nil || q.Position != 2 {
		t.Errorf("before: %+v", q)
	}
	if text, bad := control(t, "run_first", "scan-b"); bad || !strings.Contains(text, "before every other scan") {
		t.Fatal(text)
	}
	if got := <-ran; got != "scan-b" || scanStatus("scan-a") != db.ScanStatusQueued {
		t.Fatalf("%s ran", got)
	}
	// Put first before it is even in line, as the launch form does.
	if err := db.SetScanRunFirst("scan-c"); err != nil {
		t.Fatal(err)
	}
	go RunScanInProcess("scan-c", "nuclei-panels", "admin.example.com", func() error { ran <- "scan-c"; return nil })
	if got := <-ran; got != "scan-c" {
		t.Fatalf("%s ran", got)
	}
	free()
	if got := <-ran; got != "scan-a" {
		t.Fatalf("%s ran", got)
	}
	wait := mcpLaunchWait
	mcpLaunchWait = 10 * time.Millisecond
	t.Cleanup(func() { mcpLaunchWait = wait })
	if text, bad := control(t, "run_first", "no-such-scan"); !bad || !strings.Contains(text, "scan not found") {
		t.Errorf("an unknown scan: %s", text)
	}
}

// A scan launched while every slot is busy used to have no DB row until it got
// one: scan_detail said "not found" and list_scans could not see it. Its row
// is now written at once as queued, and it starts on its own when a slot frees.
func TestQueuedScanIsVisibleAndStartsWhenASlotFrees(t *testing.T) {
	withTestDB(t)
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
	if view.Status != db.ScanStatusQueued || view.Queue == nil || view.Queue.Position != 1 || view.Queue.Slots != scanSlots.Limit() {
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
	withTestDB(t)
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
	withTestDB(t)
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

// A sweep over all live hosts that a restart found in the queue goes back in it, a race
// pass too, and has the row that lets deploy.sh go on.
func TestQueuedSweepRestartsInTheQueue(t *testing.T) {
	withTestDB(t)
	t.Setenv("AUTOAR_RESULTS_DIR", t.TempDir())
	if err := db.BatchInsertSubdomains("example.com", []string{"shop.example.com"}, true); err != nil {
		t.Fatal(err)
	}
	savedRun := runSweepBatch
	t.Cleanup(func() { runSweepBatch = savedRun; racePassWaiting.Store(false) })
	ran := make(chan string, 4)
	runSweepBatch = func(_ context.Context, _, template, _ string, _ int, _ func(*output.ResultEvent)) error {
		ran <- template
		return nil
	}
	freeOne := fillScanSlots(t)
	if !racePassLaunchSweep([]pdcpTemplate{raceTemplate(1)}) {
		t.Fatal("not launched")
	}
	var id string
	waitFor(t, "a queued race pass", func() bool {
		recs, _ := db.ListActiveScans()
		if len(recs) != 1 || recs[0].Status != db.ScanStatusQueued {
			return false
		}
		id = recs[0].ScanID
		return true
	})
	waitFor(t, "its launch", func() bool {
		spec, err := db.GetScanLaunchSpec(id)
		return err == nil && spec != nil && spec.Kind == scanLaunchKindSweep
	})
	rec, err := db.GetScan(id)
	if err != nil {
		t.Fatal(err)
	}

	// AutoAR stops: the worker of before is gone, the rows are marked failed. A cancelled
	// worker takes its template with it, a killed one does not.
	dir := commandTemplate(rec.Command)
	if err := os.Rename(dir, dir+".kept"); err != nil {
		t.Fatal(err)
	}
	cancelQueuedScan(id)
	waitFor(t, "the old worker is gone", func() bool { return !scanQueued(id) && !racePassWaiting.Load() })
	if err := os.Rename(dir+".kept", dir); err != nil {
		t.Fatal(err)
	}
	// One more, of a version that kept no launch for it.
	old := *rec
	old.ScanID, old.Target = "scan-old", "global-subdomains"
	if err := db.CreateScan(&old); err != nil {
		t.Fatal(err)
	}
	for _, x := range []string{id, "scan-old"} {
		if err := db.UpdateScanStatus(x, "failed"); err != nil {
			t.Fatal(err)
		}
	}
	resumed, restarted, failed := resumeInterruptedScansNow([]*db.ScanRecord{rec, &old})
	if len(resumed) != 0 || len(restarted) != 2 || len(failed) != 0 {
		t.Fatalf("resumed %v restarted %v failed %v", resumed, restarted, failed)
	}
	for _, x := range []string{id, "scan-old"} {
		waitFor(t, x+" back in the queue", func() bool { return scanStatus(x) == db.ScanStatusQueued && scanQueued(x) })
	}
	if !racePassWaiting.Load() {
		t.Error("the race pass waits again")
	}
	freeOne()
	for range 2 {
		select {
		case <-ran:
		case <-time.After(20 * time.Second):
			t.Fatal("a sweep of the queue never ran")
		}
	}
	for _, x := range []string{id, "scan-old"} {
		waitFor(t, x+" completes", func() bool { return scanStatus(x) == "completed" })
	}
	if racePassWaiting.Load() {
		t.Error("it had its turn")
	}
}

// A scan that a restart cut off, and that finds every slot taken, is queued until it goes
// on. Its row said failed: a second restart lost it.
func TestCutOffScanWaitsInTheQueue(t *testing.T) {
	withTestDB(t)
	t.Setenv("AUTOAR_RESULTS_DIR", t.TempDir())
	freeOne := fillScanSlots(t)
	now := time.Now()
	rec := &db.ScanRecord{ScanID: "cut-off", ScanType: "nuclei", Target: "global-subdomains", Status: "running", StartedAt: now.Add(-time.Hour), LastUpdate: now,
		Command: "inprocess:nuclei target=global-subdomains template=cves"}
	if err := db.CreateScan(rec); err != nil {
		t.Fatal(err)
	}
	saveSweepCheckpoint("cut-off", sweepCheckpoint{Total: 10})
	ran := make(chan struct{}, 1)
	saved := resumeFuncFor
	t.Cleanup(func() { resumeFuncFor = saved })
	resumeFuncFor = func(r *db.ScanRecord) (func() error, string) {
		if fn, why := saved(r); fn == nil {
			return nil, why
		}
		return func() error { ran <- struct{}{}; return nil }, ""
	}

	if resumed, _, failed := simulateRestart(t); len(resumed) != 1 || len(failed) != 0 {
		t.Fatalf("resumed %v failed %v", resumed, failed)
	}
	waitFor(t, "queued", func() bool { return scanStatus("cut-off") == db.ScanStatusQueued && scanQueued("cut-off") })
	waitFor(t, "its launch", func() bool {
		spec, err := db.GetScanLaunchSpec("cut-off")
		return err == nil && spec != nil && spec.Kind == scanLaunchKindSweep
	})

	// The next restart finds it queued, and it still goes on where it stopped.
	got, err := db.GetScan("cut-off")
	if err != nil || got.CompletedAt != nil {
		t.Fatalf("row: %+v %v", got, err)
	}
	if fn, why := interruptedScanResume(got); fn == nil {
		t.Errorf("a queued scan with a checkpoint: %s", why)
	}
	got.ScanID, got.ScanType, got.CompletedPhases = "phases", "domain_run", []string{"Subdomain enumeration"}
	if fn, why := interruptedScanResume(got); fn == nil {
		t.Errorf("a queued scan with finished phases: %s", why)
	}

	freeOne()
	select {
	case <-ran:
	case <-time.After(20 * time.Second):
		t.Fatal("it never went on")
	}
	waitFor(t, "completes", func() bool { return scanStatus("cut-off") == "completed" })
}

func TestMCPNucleiTypeRouting(t *testing.T) {
	withTestDB(t)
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
	withTestDB(t)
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
