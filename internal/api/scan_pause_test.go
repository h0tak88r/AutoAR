package api

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const pauseTestTemplate = "id: pause-test\ninfo:\n  name: Pause test\n  author: a\n  severity: high\nhttp:\n  - method: GET\n    path: [\"{{BaseURL}}\"]\n"

// pauseSweep readies a sweep over six hosts in three batches. Every batch
// sends its hosts to ran and then waits for a value on next.
func pauseSweep(t *testing.T) (ran chan string, next chan struct{}) {
	t.Helper()
	withTestDB(t)
	ran, next = make(chan string, 10), make(chan struct{}, 10)
	hosts, size, run, poll := listLiveHostsAfter, sweepBatchHosts, runSweepBatch, pausePoll
	t.Cleanup(func() { listLiveHostsAfter, sweepBatchHosts, runSweepBatch, pausePoll = hosts, size, run, poll })
	sweepBatchHosts, pausePoll = 2, 5*time.Millisecond
	names := []string{"a", "b", "c", "d", "e", "f"}
	listLiveHostsAfter = func(cursor int64, _ int) ([]db.GlobalSubdomain, int64, error) {
		var page []db.GlobalSubdomain
		for ; cursor < int64(len(names)) && len(page) < 2; cursor++ {
			g := db.GlobalSubdomain{}
			g.Subdomain = names[cursor] + ".example.com"
			g.HTTPSURL = "https://" + g.Subdomain
			page = append(page, g)
		}
		return page, cursor, nil
	}
	runSweepBatch = func(ctx context.Context, targets, _, _ string, _ int, _ func(*output.ResultEvent)) error {
		raw, err := os.ReadFile(targets)
		if err != nil {
			return err
		}
		ran <- strings.ReplaceAll(strings.Join(strings.Fields(string(raw)), " "), ".example.com", "")
		select {
		case <-next:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return ran, next
}

func startPauseSweep(t *testing.T) string {
	t.Helper()
	id, _, err := launchGlobalNuclei(pauseTestTemplate, "", "alice", false, "")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func batch(t *testing.T, ran chan string) string {
	t.Helper()
	select {
	case b := <-ran:
		return b
	case <-time.After(10 * time.Second):
		t.Fatal("no batch ran")
		return ""
	}
}

func pauseShown(t *testing.T, id string) *db.ScanRecord {
	t.Helper()
	rec, err := db.GetScan(id)
	if err != nil {
		t.Fatal(err)
	}
	return withPauseState([]*db.ScanRecord{rec})[0]
}

func isPaused(id string) func() bool {
	return func() bool { return scanStatus(id) == scanStatusPaused && !scanWorkerTracked(id) }
}

// waitsInQueue: the scan waits for a slot, and its row says so.
func waitsInQueue(id string) func() bool {
	return func() bool { return scanStatus(id) == db.ScanStatusQueued && scanQueued(id) }
}

func control(t *testing.T, action, id string) (string, bool) {
	t.Helper()
	res := mcpCallTool("scan_control", map[string]any{"action": action, "scan_id": id})
	return resText(res), res["isError"] == true
}

// Pause lets the running batch finish and frees the slot; Resume does the
// batches that are left, and only those.
func TestPauseSweepAndResume(t *testing.T) {
	ran, next := pauseSweep(t)
	used := scanSlots.Used()
	id := startPauseSweep(t)
	if got := batch(t, ran); !strings.Contains(got, "a") {
		t.Fatalf("first batch: %s", got)
	}
	if s := pauseShown(t, id); !s.CanPause || s.PauseRequested {
		t.Fatalf("a running sweep must offer Pause: %+v", s)
	}
	if text, bad := control(t, "pause", id); bad || !strings.Contains(text, "batch") {
		t.Fatalf("pause: %s", text)
	}
	if s := pauseShown(t, id); s.CanPause || !s.PauseRequested || s.Status != "running" {
		t.Fatalf("while it pauses: %+v", s)
	}
	// Taken back before the batch ended, and asked for again.
	if text, bad := control(t, "resume", id); bad || !strings.Contains(text, "without a pause") {
		t.Fatalf("take the pause back: %s", text)
	}
	if s := pauseShown(t, id); !s.CanPause || s.PauseRequested {
		t.Fatalf("after the pause was taken back: %+v", s)
	}
	control(t, "pause", id)
	next <- struct{}{}
	waitFor(t, "the sweep to pause", isPaused(id))

	rec, _ := db.GetScan(id)
	if rec.CompletedAt != nil || len(ran) != 0 || scanSlots.Used() != used || globalSweepActive.Load() != 0 {
		t.Fatalf("paused: completed %v, batches %d, slots %d, sweeps %d", rec.CompletedAt, len(ran), scanSlots.Used(), globalSweepActive.Load())
	}
	if ck, ok := loadSweepCheckpoint(id); !ok || ck.Scanned != 2 || ck.Total != 6 {
		t.Fatalf("checkpoint: %+v %v", ck, ok)
	}
	if list := resText(mcpCallTool("list_scans", map[string]any{})); !strings.Contains(list, "1 paused") || !strings.Contains(list, id) {
		t.Fatalf("list_scans: %s", list)
	}
	if _, bad := control(t, "pause", id); !bad {
		t.Fatal("a paused scan cannot be paused again")
	}

	// It is still there after a restart, however long it waits.
	if n, err := db.FailStaleActiveScans(); err != nil || n != 0 {
		t.Fatalf("the restart closed %d scan(s): %v", n, err)
	}
	if a, b, c := resumeInterruptedScansNow([]*db.ScanRecord{rec}); len(a)+len(b)+len(c) != 0 {
		t.Fatalf("a restart must leave it alone: %v %v %v", a, b, c)
	}
	if scanRowOrphaned(rec, time.Now().Add(1000*time.Hour)) || !scanNotOver(id) {
		t.Fatal("a paused scan must not be reaped or deleted")
	}

	if text, bad := control(t, "resume", id); bad || text != "resumed" {
		t.Fatalf("resume: %s", text)
	}
	if got := batch(t, ran); !strings.Contains(got, "c") || strings.Contains(got, "a") {
		t.Fatalf("it must go on with the second batch: %s", got)
	}
	next <- struct{}{}
	if got := batch(t, ran); !strings.Contains(got, "e") {
		t.Fatalf("third batch: %s", got)
	}
	// Too late: nothing is left to run after this batch.
	control(t, "pause", id)
	next <- struct{}{}
	waitFor(t, "the sweep to end", func() bool { return scanStatus(id) == "completed" && !scanWorkerTracked(id) })
	if _, ok := loadSweepCheckpoint(id); ok {
		t.Fatal("a finished sweep keeps no checkpoint")
	}
	if _, bad := control(t, "resume", id); !bad {
		t.Fatal("a finished scan is not paused")
	}
}

// A sweep behind another one pauses at once and starts from the beginning later.
func TestPauseWhileWaitingForTheTurn(t *testing.T) {
	ran, next := pauseSweep(t)
	release, err := acquireGlobalSweep("other")
	if err != nil {
		t.Fatal(err)
	}
	id := startPauseSweep(t)
	waitFor(t, "the second sweep to wait", func() bool { return globalSweepActive.Load() == 2 })
	if _, err := PauseScanByID(id); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "it to pause", isPaused(id))
	if n := globalSweepActive.Load(); n != 1 {
		t.Fatalf("%d sweeps, want the other one only", n)
	}
	release()
	if _, err := ResumeScanByID(id, "alice"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"a", "c", "e"} {
		if got := batch(t, ran); !strings.Contains(got, want) {
			t.Fatalf("batch %q, want the one with %s", got, want)
		}
		next <- struct{}{}
	}
	waitFor(t, "the sweep to end", func() bool { return scanStatus(id) == "completed" && !scanWorkerTracked(id) })
}

func TestStopAPausedSweep(t *testing.T) {
	ran, next := pauseSweep(t)
	id := startPauseSweep(t)
	batch(t, ran)
	if _, err := PauseScanByID(id); err != nil {
		t.Fatal(err)
	}
	next <- struct{}{}
	waitFor(t, "the sweep to pause", isPaused(id))

	// Resumed while every slot is busy: it waits, queued like any other scan.
	fillScanSlots(t)
	if _, err := ResumeScanByID(id, "alice"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "it to queue", waitsInQueue(id))
	if s := pauseShown(t, id); s.Status != db.ScanStatusQueued {
		t.Fatalf("shown %s", s.Status)
	}
	if _, err := ResumeScanByID(id, "alice"); err == nil {
		t.Fatal("a second resume must be refused")
	}
	if _, err := PauseScanByID(id); err == nil {
		t.Fatal("a queued scan cannot pause")
	}
	if err := CancelScanByID(id); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "it to stop", func() bool { return scanStatus(id) == "cancelled" && !scanWorkerTracked(id) })
	if _, ok := loadSweepCheckpoint(id); ok || len(ran) != 0 {
		t.Fatal("a stopped sweep keeps no checkpoint and runs no batch")
	}

	// Paused, without a worker.
	if err := db.UpdateScanStatus(id, scanStatusPaused); err != nil {
		t.Fatal(err)
	}
	if err := CancelScanByID(id); err != nil || scanStatus(id) != "cancelled" {
		t.Fatalf("stop a paused scan: %v, %s", err, scanStatus(id))
	}
	if err := CancelScanByID(id); err == nil {
		t.Fatal("it is over already")
	}
	if _, err := ResumeScanByID(id, "alice"); err == nil {
		t.Fatal("a stopped scan cannot be resumed")
	}
}

func TestPauseRefusedWithoutACheckpoint(t *testing.T) {
	withTestDB(t)
	gate := make(chan struct{})
	go RunScanInProcess("pause-js", "js", "example.com", func() error { <-gate; return nil })
	waitFor(t, "the scan to run", func() bool { return ScanIsActiveInMemory("pause-js") && !scanQueued("pause-js") })
	if s := pauseShown(t, "pause-js"); s.CanPause {
		t.Error("Pause must not be offered")
	}
	if _, err := PauseScanByID("pause-js"); err == nil || !strings.Contains(err.Error(), "only be stopped") {
		t.Errorf("pause: %v", err)
	}
	close(gate)
	waitFor(t, "the scan to end", func() bool { return !scanWorkerTracked("pause-js") })
	if _, err := PauseScanByID("no-such-scan"); err == nil {
		t.Error("an unknown scan cannot pause")
	}
	for cmd, want := range map[string]bool{
		"inprocess:nuclei target=global-subdomains template=/t/x.yaml":                          true,
		"inprocess:nuclei target=fingerprint-targeted template=/t/x.yaml targeted=true hosts=5": false,
		"inprocess:nuclei target=example.com":                                                   false,
	} {
		if got := sweepCanPause("nuclei", "x", cmd); got != want {
			t.Errorf("%s: %v", cmd, got)
		}
	}
	if sweepCanPause("nuclei", "race-pass", "inprocess:nuclei target=global-subdomains template=/t/x.yaml") {
		t.Error("a race pass has no checkpoint")
	}
}

// The CVE run of a paused sweep stays open and says so.
func TestPausedSweepKeepsItsCVERun(t *testing.T) {
	withTestDB(t)
	now := time.Now()
	if err := db.CreateScan(&db.ScanRecord{ScanID: "cve-sweep", ScanType: "nuclei", Target: "poc-scan-bridge", Status: "paused", StartedAt: now, LastUpdate: now}); err != nil {
		t.Fatal(err)
	}
	run := &db.PocdayRun{CVEID: "CVE-2026-0001", Status: pocdayRunning, SweepScanID: "cve-sweep", QueuedAt: now.Unix()}
	if err := db.SavePocdayRun(run); err != nil {
		t.Fatal(err)
	}
	check := func(status, runStatus, note string) {
		t.Helper()
		if err := db.UpdateScanStatus("cve-sweep", status); err != nil {
			t.Fatal(err)
		}
		pocdaySettleSweep("CVE-2026-0001")
		r, err := db.GetPocdayRun("CVE-2026-0001")
		if err != nil || r.Status != runStatus || !strings.Contains(r.Note, note) {
			t.Fatalf("%s: %+v %v", status, r, err)
		}
	}
	check("paused", pocdayRunning, pocdayPausedNote)
	check("running", pocdayRunning, "running on all live targets")
	check("completed", pocdayDone, "hit(s)")
}

// cutOffSweep leaves on disk and in the database what an AutoAR that was killed
// leaves of a sweep that runs or waits for a slot.
func cutOffSweep(t *testing.T, id string) {
	t.Helper()
	status := scanStatus(id)
	files, _ := filepath.Glob(filepath.Join(utils.GetScanResultsDir(id), ".*"))
	left := map[string][]byte{}
	for _, f := range files {
		left[f], _ = os.ReadFile(f)
	}
	if err := CancelScanByID(id); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the worker to end", func() bool { return scanStatus(id) == "cancelled" && !scanWorkerTracked(id) && scanRunIdle(id) })
	for f, raw := range left {
		if err := os.WriteFile(f, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.UpdateScanStatus(id, status); err != nil {
		t.Fatal(err)
	}
}

func restartFast(t *testing.T) {
	t.Helper()
	old := resumeStagger
	resumeStagger = 0
	t.Cleanup(func() { resumeStagger = old })
}

// A sweep that kills AutoAR in the same batch again and again is left paused
// after the third time, says so, and goes on when someone resumes it.
func TestSweepCutOffAgainAndAgainIsLeftPaused(t *testing.T) {
	ran, next := pauseSweep(t)
	restartFast(t)
	said := make(chan string, 20)
	discord := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		said <- string(raw)
	}))
	t.Cleanup(discord.Close)

	id := startPauseSweep(t)
	cutOff := func(wantBatch string, wantResumed int) {
		t.Helper()
		if got := batch(t, ran); !strings.Contains(got, wantBatch) {
			t.Fatalf("batch %q, want the one with %s", got, wantBatch)
		}
		cutOffSweep(t, id)
		if resumed, restarted, failed := simulateRestart(t); len(resumed) != wantResumed || len(restarted)+len(failed) != 0 {
			t.Fatalf("batch %s: resumed %v restarted %v failed %v", wantBatch, resumed, restarted, failed)
		}
	}
	cutOff("a", 1)
	cutOff("a", 1)
	next <- struct{}{} // the first batch ends: from here on it counts anew
	if got := batch(t, ran); !strings.Contains(got, "a") {
		t.Fatalf("batch %q", got)
	}
	cutOff("c", 1)
	cutOff("c", 1)
	t.Setenv("WEBHOOK_SYSTEM", discord.URL)
	cutOff("c", 0)

	rec, err := db.GetScan(id)
	if err != nil || rec.Status != scanStatusPaused || rec.CompletedAt != nil {
		t.Fatalf("it must be paused: %+v %v", rec, err)
	}
	if ck, ok := loadSweepCheckpoint(id); !ok || ck.Scanned != 2 || ck.Batches != 1 {
		t.Fatalf("checkpoint: %+v %v", ck, ok)
	}
	log, _ := utils.ReadPhaseLogFile(id, utils.ScanLogKey)
	if text := fmt.Sprint(log); strings.Count(text, "left paused after a restart: AutoAR was cut off 3 times in a row before one more batch was done (finished batches: 1)") != 1 {
		t.Fatalf("its log: %s", text)
	}
	if len(said) != 1 {
		t.Fatalf("%d Discord messages, want 1", len(said))
	}
	if msg := <-said; !strings.Contains(msg, "Left 1 scan(s) paused") || !strings.Contains(msg, id) {
		t.Fatalf("Discord: %s", msg)
	}
	t.Setenv("WEBHOOK_SYSTEM", "")
	if a, b, c := simulateRestart(t); len(a)+len(b)+len(c) != 0 || scanStatus(id) != scanStatusPaused {
		t.Fatalf("the next restart must leave it alone: %v %v %v, %s", a, b, c, scanStatus(id))
	}

	if _, err := ResumeScanByID(id, "alice"); err != nil {
		t.Fatal(err)
	}
	cutOff("c", 1) // someone resumed it: it has its three tries again
	for _, want := range []string{"c", "e"} {
		if got := batch(t, ran); !strings.Contains(got, want) {
			t.Fatalf("batch %q, want the one with %s", got, want)
		}
		next <- struct{}{}
	}
	waitFor(t, "the sweep to end", func() bool { return scanStatus(id) == "completed" && !scanWorkerTracked(id) })
}

// It is the same when AutoAR dies while the sweep loads its hosts, or after its
// last batch, while it stores and counts its hits.
func TestSweepCutOffOutsideABatchIsLeftPaused(t *testing.T) {
	ran, next := pauseSweep(t)
	restartFast(t)
	ids := make(chan string)
	hosts := listLiveHostsAfter
	listLiveHostsAfter = func(cursor int64, n int) ([]db.GlobalSubdomain, int64, error) {
		if cursor == 0 {
			ran <- "hosts"
			if id := <-ids; id != "" { // it is about to be cut off here
				<-scanContext(id).Done()
			}
		}
		return hosts(cursor, n)
	}
	id := startPauseSweep(t)
	cutOff := func(wantResumed int) {
		t.Helper()
		if got := batch(t, ran); got != "hosts" {
			t.Fatalf("batch %q, want it to load its hosts", got)
		}
		ids <- id
		cutOffSweep(t, id)
		if resumed, restarted, failed := simulateRestart(t); len(resumed) != wantResumed || len(restarted)+len(failed) != 0 {
			t.Fatalf("resumed %v restarted %v failed %v", resumed, restarted, failed)
		}
	}
	cutOff(1)
	cutOff(1)
	cutOff(0)
	if scanStatus(id) != scanStatusPaused {
		t.Fatalf("it must be paused: %s", scanStatus(id))
	}
	if _, err := ResumeScanByID(id, "alice"); err != nil {
		t.Fatal(err)
	}
	cutOff(1) // someone resumed it: it has its three tries again
	batch(t, ran)
	ids <- ""
	for _, want := range []string{"a", "c", "e"} {
		if got := batch(t, ran); !strings.Contains(got, want) {
			t.Fatalf("batch %q, want the one with %s", got, want)
		}
		next <- struct{}{}
	}
	waitFor(t, "the sweep to end", func() bool { return scanStatus(id) == "completed" && !scanWorkerTracked(id) })

	rec := &db.ScanRecord{ScanID: "cut-off-at-the-end", Status: "running"}
	saveSweepCheckpoint(rec.ScanID, sweepCheckpoint{LastID: 4, Total: 6, Batches: 2, Scanned: 4})
	for try := 1; try <= sweepMaxTries; try++ {
		if why := whyLeftPaused(rec); why != "" {
			t.Fatalf("try %d: %s", try, why)
		}
		var left sweepCheckpoint
		next <- struct{}{}
		if err := runGlobalNucleiScanOpts(rec.ScanID, pauseTestTemplate, globalScanOpts{OnFinish: func(int) { left = readSweepCheckpoint(rec.ScanID) }}); err != nil {
			t.Fatal(err)
		}
		if try == 1 {
			batch(t, ran) // the last one; after it there is only the end
		} else {
			<-next
		}
		saveSweepCheckpoint(rec.ScanID, left) // what AutoAR leaves when it dies there
	}
	if ck := readSweepCheckpoint(rec.ScanID); whyLeftPaused(rec) == "" || ck.Batches != 3 {
		t.Fatalf("it must be left paused after its last batch: %+v", ck)
	}
}

// A deploy tells AutoAR to stop: however often, the sweep goes on by itself.
func TestDeploysDoNotPauseASweep(t *testing.T) {
	ran, next := pauseSweep(t)
	restartFast(t)
	id := startPauseSweep(t)
	for i := 0; i < sweepMaxTries+1; i++ {
		batch(t, ran)
		ForgiveSweepTries()
		cutOffSweep(t, id)
		if resumed, _, _ := simulateRestart(t); len(resumed) != 1 {
			t.Fatalf("deploy %d: %s", i+1, scanStatus(id))
		}
	}
	for range 3 {
		batch(t, ran)
		next <- struct{}{}
	}
	waitFor(t, "the sweep to end", func() bool { return scanStatus(id) == "completed" && !scanWorkerTracked(id) })
}

// Pause is not forgotten when AutoAR restarts before the batch is done; a pause
// that was taken back, or that is over, is.
func TestPauseOutlivesARestart(t *testing.T) {
	ran, next := pauseSweep(t)
	restartFast(t)
	id := startPauseSweep(t)
	next <- struct{}{}
	batch(t, ran)
	restart := func(wantBatch string, wantResumed int) {
		t.Helper()
		if got := batch(t, ran); !strings.Contains(got, wantBatch) {
			t.Fatalf("batch %q, want the one with %s", got, wantBatch)
		}
		if wantResumed == 0 {
			if _, err := PauseScanByID(id); err != nil {
				t.Fatal(err)
			}
		}
		cutOffSweep(t, id)
		if resumed, restarted, failed := simulateRestart(t); len(resumed) != wantResumed || len(restarted)+len(failed) != 0 {
			t.Fatalf("resumed %v restarted %v failed %v, want %d resumed", resumed, restarted, failed, wantResumed)
		}
	}
	restart("c", 0)
	if ck, ok := loadSweepCheckpoint(id); !ok || ck.Scanned != 2 || scanStatus(id) != scanStatusPaused {
		t.Fatalf("checkpoint: %+v %v, scan %s", ck, ok, scanStatus(id))
	}
	if _, err := ResumeScanByID(id, "alice"); err != nil {
		t.Fatal(err)
	}
	restart("c", 1) // resumed: that pause is over

	if got := batch(t, ran); !strings.Contains(got, "c") {
		t.Fatalf("batch %q", got)
	}
	if _, err := PauseScanByID(id); err != nil {
		t.Fatal(err)
	}
	if text, err := ResumeScanByID(id, "alice"); err != nil || !strings.Contains(text, "without a pause") {
		t.Fatalf("take the pause back: %s %v", text, err)
	}
	next <- struct{}{}
	restart("e", 1)
	batch(t, ran)
	next <- struct{}{}
	waitFor(t, "the sweep to end", func() bool { return scanStatus(id) == "completed" && !scanWorkerTracked(id) })
}

// Resumed, but AutoAR restarts before a slot is free: the sweep goes back in the
// queue by itself, and then on after its last finished batch.
func TestResumedSweepInTheQueueOutlivesARestart(t *testing.T) {
	ran, next := pauseSweep(t)
	restartFast(t)
	id := startPauseSweep(t)
	batch(t, ran)
	if _, err := PauseScanByID(id); err != nil {
		t.Fatal(err)
	}
	next <- struct{}{}
	waitFor(t, "the sweep to pause", isPaused(id))

	freeOne := fillScanSlots(t)
	if _, err := ResumeScanByID(id, "alice"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "it to queue", waitsInQueue(id))
	for range 2 {
		cutOffSweep(t, id)
		if resumed, restarted, failed := simulateRestart(t); len(resumed) != 1 || len(restarted)+len(failed) != 0 {
			t.Fatalf("resumed %v restarted %v failed %v", resumed, restarted, failed)
		}
		waitFor(t, "it to queue again", waitsInQueue(id))
		if ck, ok := loadSweepCheckpoint(id); !ok || ck.Scanned != 2 || len(ran) != 0 {
			t.Fatalf("checkpoint: %+v %v, %d batches", ck, ok, len(ran))
		}
	}
	freeOne()
	for _, want := range []string{"c", "e"} {
		if got := batch(t, ran); !strings.Contains(got, want) {
			t.Fatalf("batch %q, want the one with %s", got, want)
		}
		next <- struct{}{}
	}
	waitFor(t, "the sweep to end", func() bool { return scanStatus(id) == "completed" && !scanWorkerTracked(id) })
}

// It is the same for a sweep that was paused before its first batch: it has no
// checkpoint and starts from the beginning.
func TestResumedSweepWithoutABatchOutlivesARestart(t *testing.T) {
	ran, next := pauseSweep(t)
	restartFast(t)
	release, err := acquireGlobalSweep("other")
	if err != nil {
		t.Fatal(err)
	}
	id := startPauseSweep(t)
	waitFor(t, "the second sweep to wait", func() bool { return globalSweepActive.Load() == 2 })
	if _, err := PauseScanByID(id); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "it to pause", isPaused(id))
	release()

	freeOne := fillScanSlots(t)
	if _, err := ResumeScanByID(id, "alice"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "it to queue", waitsInQueue(id))
	cutOffSweep(t, id)
	if resumed, restarted, failed := simulateRestart(t); len(restarted) != 1 || len(resumed)+len(failed) != 0 {
		t.Fatalf("resumed %v restarted %v failed %v", resumed, restarted, failed)
	}
	waitFor(t, "it to queue again", waitsInQueue(id))
	freeOne()
	for _, want := range []string{"a", "c", "e"} {
		if got := batch(t, ran); !strings.Contains(got, want) {
			t.Fatalf("batch %q, want the one with %s", got, want)
		}
		next <- struct{}{}
	}
	waitFor(t, "the sweep to end", func() bool { return scanStatus(id) == "completed" && !scanWorkerTracked(id) })
}

// No restart starts a sweep that is paused, also not one that was resumed and
// queued before and is paused again, though a slot is free.
func TestARestartDoesNotStartAPausedSweep(t *testing.T) {
	ran, next := pauseSweep(t)
	restartFast(t)
	id := startPauseSweep(t)
	pauseAfter := func(wantBatch string, scanned int) {
		t.Helper()
		if got := batch(t, ran); !strings.Contains(got, wantBatch) {
			t.Fatalf("batch %q, want the one with %s", got, wantBatch)
		}
		if _, err := PauseScanByID(id); err != nil {
			t.Fatal(err)
		}
		next <- struct{}{}
		waitFor(t, "the sweep to pause", isPaused(id))
		for range 2 {
			if a, b, c := simulateRestart(t); len(a)+len(b)+len(c) != 0 || !isPaused(id)() {
				t.Fatalf("a restart must leave it alone: %v %v %v, %s", a, b, c, scanStatus(id))
			}
		}
		if ck, ok := loadSweepCheckpoint(id); !ok || ck.Scanned != scanned || len(ran) != 0 {
			t.Fatalf("checkpoint: %+v %v, %d batches", ck, ok, len(ran))
		}
	}
	pauseAfter("a", 2)

	freeOne := fillScanSlots(t)
	if _, err := ResumeScanByID(id, "alice"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "it to queue", waitsInQueue(id))
	freeOne()
	pauseAfter("c", 4)
}

// A sweep a restart leaves paused shows the hits it has so far and sends them to
// Findings, also those of the batch that was cut off. Once it has gone on and
// ended, its page has all hits.
func TestSweepLeftPausedShowsItsHits(t *testing.T) {
	ran, next := pauseSweep(t)
	restartFast(t)
	shared := scanImports
	scanImports = &scanImportQueue{wake: make(chan struct{}, 1)}
	t.Cleanup(func() { scanImports = shared })
	hit := func(host string) string {
		return `{"template-id":"pause-test","info":{"name":"Pause test","severity":"high"},"type":"http","host":"https://` + host + `.example.com","matched-at":"https://` + host + `.example.com/"}` + "\n"
	}
	run := runSweepBatch
	runSweepBatch = func(ctx context.Context, targets, tpl, out string, threads int, onResult func(*output.ResultEvent)) error {
		raw, _ := os.ReadFile(targets)
		f, err := os.OpenFile(out, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		defer f.Close()
		f.WriteString(hit(string(raw[len("https://")]))) // the first host of the batch
		onResult(&output.ResultEvent{TemplateID: "pause-test", Info: model.Info{Name: "Pause test", SeverityHolder: severity.Holder{Severity: severity.Info}}})
		return run(ctx, targets, tpl, out, threads, onResult)
	}

	// Killed in the second batch, which had a hit already.
	id := "left-paused"
	tpl, _ := filepath.Abs(filepath.Join(utils.GetResultsDir(), "global-subdomains", "templates", id+".yaml"))
	now := time.Now()
	for _, err := range []error{
		os.MkdirAll(filepath.Dir(tpl), 0o755),
		os.WriteFile(tpl, []byte(pauseTestTemplate), 0o644),
		os.MkdirAll(filepath.Dir(sweepOutputPath(id)), 0o755),
		os.WriteFile(sweepOutputPath(id), []byte(hit("a")+hit("d")), 0o644),
		db.CreateScan(&db.ScanRecord{ScanID: id, ScanType: "nuclei", Target: "global-subdomains", Status: "running", StartedAt: now, LastUpdate: now, Command: "inprocess:nuclei target=global-subdomains template=" + tpl}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	saveSweepCheckpoint(id, sweepCheckpoint{LastID: 2, Total: 6, Batches: 1, Scanned: 2, OutBytes: int64(len(hit("a"))), Tries: sweepMaxTries})
	// Storing a big output may be what killed AutoAR: first it is paused and said.
	told := make(chan string, 2)
	discord := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		rec, err := db.GetScan(id)
		told <- fmt.Sprint(rec.Status, rec.FilesUploaded, err)
	}))
	t.Cleanup(discord.Close)
	t.Setenv("WEBHOOK_SYSTEM", discord.URL)
	if a, b, c := simulateRestart(t); len(a)+len(b)+len(c) != 0 || scanStatus(id) != scanStatusPaused {
		t.Fatalf("it must be paused: %v %v %v, %s", a, b, c, scanStatus(id))
	}
	if len(told) != 1 {
		t.Fatalf("%d Discord messages, want 1", len(told))
	}
	if got := <-told; got != fmt.Sprint(scanStatusPaused, 0, nil) {
		t.Fatalf("when Discord was told: %s", got)
	}
	t.Setenv("WEBHOOK_SYSTEM", "")

	shows := func(want int) {
		t.Helper()
		rec, err := db.GetScan(id)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := collectParsedRows(id, "vulnerability", 100)
		if rec.FilesUploaded != want || len(rows) != want || err != nil {
			t.Fatalf("the list says %d hit(s), its page has %d, want %d: %v", rec.FilesUploaded, len(rows), want, err)
		}
	}
	shows(2)
	if job, ok := scanImports.next(); !ok || job.ScanID != id {
		t.Fatalf("its hits must go to Findings: %+v %v", job, ok)
	}
	if hits, created := ingestScanFindings(id, false); hits != 2 || created != 2 {
		t.Fatalf("Findings: %d hit(s), %d new, want 2", hits, created)
	}

	if _, err := ResumeScanByID(id, "alice"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"c", "e"} {
		if got := batch(t, ran); !strings.Contains(got, want) {
			t.Fatalf("batch %q, want the one with %s", got, want)
		}
		next <- struct{}{}
	}
	waitFor(t, "the sweep to end", func() bool { return scanStatus(id) == "completed" && !scanWorkerTracked(id) })
	shows(3)
}
