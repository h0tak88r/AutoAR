package api

// Scans cut off by a restart (a deploy) continue instead of failing:
//
//	domain_run, subdomain_run  from the last completed phase (same scan id)
//	global nuclei sweeps        after the last finished batch (sweepCheckpoint):
//	                            manual "Run template" sweeps and the template
//	                            watcher's auto-runs
//
// A paused scan stays paused until someone resumes it (scan_pause.go); one that
// was being stopped stays failed. A nuclei sweep that was cut off sweepMaxTries
// times without finishing one more batch is left paused: it may be what kills
// AutoAR. Every other running or queued scan without a checkpoint starts again
// from the beginning
// (scan_replay.go) — except its nuclei template passes: a pass that finished
// is kept and the one that was running continues from its 30-second
// checkpoint (scanner/nuclei/resume.go); only scans whose launch settings are not stored (targeted
// passes, fingerprint-targeted runs, old rows with options) stay failed and
// are rescanned by hand. The deploy only waits for those.

import (
	"encoding/json"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	domainmod "github.com/h0tak88r/AutoAR/internal/scanner/domain"
	subdomainmod "github.com/h0tak88r/AutoAR/internal/scanner/subdomain"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// watcherSweepTarget is the target label of the template watcher's sweeps.
const watcherSweepTarget = "nuclei-templates-watch"

// resumeDelay lets the server finish starting before resumed scans queue up;
// resumeStagger spaces their starts, oldest first, so the oldest reaches the
// (unordered) global-sweep queue first.
var (
	resumeDelay    = 30 * time.Second
	resumeStagger  = 3 * time.Second
	restartStagger = 250 * time.Millisecond
)

// scanWasLive: the scan was running or waiting for a slot when AutoAR
// stopped (not paused or being stopped by someone).
func scanWasLive(rec *db.ScanRecord) bool {
	switch strings.ToLower(rec.Status) {
	case "running", "starting", db.ScanStatusQueued:
		return true
	}
	return false
}

// ResumeInterruptedScans continues the scans a restart cut off. recs are the
// rows that were still active before the startup reconcile marked them
// failed; the resumable ones are flipped back to running by the resume.
func ResumeInterruptedScans(recs []*db.ScanRecord) {
	if len(recs) == 0 {
		return
	}
	utils.SafeGo("scans:resume-after-restart", func() {
		time.Sleep(resumeDelay)
		resumeInterruptedScansNow(recs)
	})
}

// sweepMaxTries is how often a sweep is cut off without finishing one more batch
// before a restart leaves it paused.
const sweepMaxTries = 3

// whyLeftPaused says why a scan a restart cut off is left paused instead of
// resumed ("" = it goes on).
func whyLeftPaused(rec *db.ScanRecord) string {
	if !scanWasLive(rec) {
		return ""
	}
	if pauseWished(rec.ScanID) {
		return "someone paused it before the restart"
	}
	if ck := readSweepCheckpoint(rec.ScanID); ck.Tries >= sweepMaxTries {
		return fmt.Sprintf("AutoAR was cut off %d times in a row before one more batch was done (finished batches: %d), so it does not go on by itself", ck.Tries, ck.Batches)
	}
	return ""
}

// leavePaused pauses a sweep a restart cut off.
func leavePaused(rec *db.ScanRecord, why string) error {
	if err := markScanPaused(rec.ScanID); err != nil {
		return err
	}
	utils.AppendScanLog(rec.ScanID, "warning", "[%s] left paused after a restart: %s. Resume goes on after the last finished batch", rec.ScanType, why)
	utils.ReleaseScanLog(rec.ScanID)
	return nil
}

// keepPausedHits counts the hits a sweep that was left paused has so far and
// sends them to Findings, as any other pause does, also those of the batch that
// was cut off.
func keepPausedHits(scanID string) {
	outPath := sweepOutputPath(scanID)
	hits, _ := countLinesStreaming(outPath, math.MaxInt64)
	if hits == 0 {
		return
	}
	persistNucleiScanOutput(scanID, outPath, int64(hits))
	if db.GetSettingInt("sweep_incremental_import", 1) != 0 {
		queueScanImport(scanImport{ScanID: scanID, Reason: "sweep-incremental"}, false)
	}
}

// ForgiveSweepTries is called when AutoAR is told to stop (a deploy): what a
// sweep is doing does not count as cut off.
func ForgiveSweepTries() {
	ScansMutex.RLock()
	ids := make([]string, 0, len(ActiveScans))
	for id := range ActiveScans {
		ids = append(ids, id)
	}
	ScansMutex.RUnlock()
	for _, id := range ids {
		if ck := readSweepCheckpoint(id); ck.Tries > 0 {
			ck.Tries--
			saveSweepCheckpoint(id, ck)
		}
	}
}

func resumeInterruptedScansNow(recs []*db.ScanRecord) (resumed, restarted, failed []string) {
	var paused, pausedIDs []string
	recs = slices.DeleteFunc(append([]*db.ScanRecord(nil), recs...), func(r *db.ScanRecord) bool {
		return r == nil || strings.EqualFold(r.Status, scanStatusPaused) // it stays paused
	})
	// Scans that were running take the slots back first, oldest first; then
	// the queued ones, in the order they were launched.
	queued := func(r *db.ScanRecord) bool { return strings.EqualFold(r.Status, db.ScanStatusQueued) }
	sort.SliceStable(recs, func(i, j int) bool {
		if qi, qj := queued(recs[i]), queued(recs[j]); qi != qj {
			return qj
		}
		return recs[i].StartedAt.Before(recs[j].StartedAt)
	})
	for _, rec := range recs {
		label := fmt.Sprintf("%s %s %s", utils.DiscordEscapeTrunc(rec.ScanType, 40), utils.DiscordEscapeTrunc(rec.Target, 120), discordCode(rec.ScanID, 80))
		fn, why := resumeFuncFor(rec)
		if fn == nil {
			if !scanWasLive(rec) {
				failed = append(failed, label+" — "+why)
				continue
			}
			// No checkpoint: start it again from the beginning (same id and
			// settings) rather than lose it.
			if err := restartFuncFor(rec); err != nil {
				failed = append(failed, label+" — "+why+"; can't restart: "+err.Error())
				continue
			}
			restarted = append(restarted, label)
			time.Sleep(restartStagger) // each waits for a slot in this order
			continue
		}
		if why := whyLeftPaused(rec); why != "" {
			if err := leavePaused(rec, why); err != nil {
				failed = append(failed, label+" — "+why+"; can't pause it: "+err.Error())
				continue
			}
			paused, pausedIDs = append(paused, label+" — "+why), append(pausedIDs, rec.ScanID)
			continue
		}
		if err := startResumeScan(rec.ScanID, rec.ScanType, rec.Target, rec.Command, "system", fn); err != nil {
			failed = append(failed, label+" — "+err.Error())
			continue
		}
		resumed = append(resumed, label)
		time.Sleep(resumeStagger)
	}
	if len(resumed) == 0 && len(restarted) == 0 && len(paused) == 0 && len(failed) == 0 {
		return
	}
	log.Printf("[resume] after restart: %d scan(s) resumed, %d started again, %d left paused, %d left failed", len(resumed), len(restarted), len(paused), len(failed))
	msg := "[RESTART] **AutoAR restarted**"
	if len(resumed) > 0 {
		msg += fmt.Sprintf("\nResumed %d scan(s) where they stopped:%s", len(resumed), bulletList(resumed, 8))
	}
	if len(restarted) > 0 {
		msg += fmt.Sprintf("\nStarted %d scan(s) again (same id and settings; nuclei passes continue from their checkpoint):%s", len(restarted), bulletList(restarted, 8))
	}
	if len(paused) > 0 {
		msg += fmt.Sprintf("\nLeft %d scan(s) paused (Resume goes on after the last finished batch):%s", len(paused), bulletList(paused, 8))
	}
	if len(failed) > 0 {
		msg += fmt.Sprintf("\nCan't resume %d (marked failed, start them again by hand):%s", len(failed), bulletList(failed, 8))
	}
	utils.SendDiscordText("system", msg)
	// Last, when every scan goes on and the message is out: storing a big output
	// may be what killed AutoAR.
	for _, id := range pausedIDs {
		keepPausedHits(id)
	}
	return resumed, restarted, failed
}

// bulletList is up to max lines of a Discord bullet list.
func bulletList(items []string, max int) string {
	out := ""
	for i, it := range items {
		if i == max {
			return out + fmt.Sprintf("\n• … and %d more", len(items)-max)
		}
		out += "\n• " + it
	}
	return out
}

// resumeFuncFor is interruptedScanResume (a seam for tests).
var resumeFuncFor = interruptedScanResume

// interruptedScanResume returns how to continue a scan a restart cut off, or
// nil and why it can't be continued.
func interruptedScanResume(rec *db.ScanRecord) (func() error, string) {
	switch strings.ToLower(rec.Status) {
	case "running", "starting":
	case db.ScanStatusQueued:
		// It may have been waiting to go on, with a part of it done.
		if _, begun := loadSweepCheckpoint(rec.ScanID); !begun && len(rec.CompletedPhases) == 0 {
			return nil, "it was still queued for a scan slot and never started"
		}
	default:
		return nil, "it was " + rec.Status + " when AutoAR stopped"
	}
	return checkpointedScanResume(rec)
}

// checkpointedScanResume returns how a scan without a worker goes on from its
// checkpoint, or nil and why it has none.
func checkpointedScanResume(rec *db.ScanRecord) (func() error, string) {
	if fn := checkpointResumeFunc(rec.ScanType, rec.Target, rec.Command); fn != nil {
		return fn, ""
	}
	// php2shell global sweeps checkpoint between host pages (see
	// runPhp2ShellSweep); a single-root run is small and restarts fresh.
	if strings.EqualFold(rec.ScanType, "php2shell") {
		if rec.Target != "global-subdomains" {
			return nil, "a single-root php2shell run isn't checkpointed"
		}
		scanID, target := rec.ScanID, rec.Target
		phpOnly := commandFlag(rec.Command, "php_only")
		workers := commandIntFlag(rec.Command, "workers")
		return func() error { _, err := runPhp2ShellSweep(scanID, target, phpOnly, workers, false); return err }, ""
	}
	if !strings.EqualFold(rec.ScanType, "nuclei") {
		return nil, "no resume support for " + rec.ScanType + " scans"
	}
	if isRacePassTarget(rec.Target) {
		return nil, "a race pass's host list isn't stored"
	}
	// Fingerprint-targeted runs matched their hosts at launch (not stored).
	if strings.Contains(rec.Command, "targeted=true") {
		return nil, "a fingerprint-targeted run's host set isn't stored"
	}
	// Resumability is keyed on the COMMAND, not the DB target label: a global
	// sweep's command is `target=global-subdomains template=<path>` whoever
	// launched it (manual run, the template watcher, the PoC-scan bridge — each
	// uses its own target label but the same checkpointed sweep).
	if !strings.Contains(rec.Command, "target=global-subdomains template=") {
		return nil, "no resume support for nuclei scans of " + rec.Target
	}
	template := commandTemplate(rec.Command)
	if template == "" {
		return nil, "the template isn't recorded in its command"
	}
	if filepath.IsAbs(template) {
		if _, err := os.Stat(template); err != nil {
			return nil, "its template is gone"
		}
	}
	scanID := rec.ScanID
	// A staged directory of templates (the watcher and the PoC-scan bridge)
	// is run with the mass-FP tally; a single template file (a manual run)
	// without it.
	if st, err := os.Stat(template); err == nil && st.IsDir() {
		race := strings.HasPrefix(scanID, racePassIDPrefix)
		watcher := rec.Target == watcherSweepTarget && !race
		return func() error {
			turn := func() {}
			if race {
				turn = racePassWait()
				defer turn()
			}
			if watcher {
				nucleiWatchSweepBusy.Store(true) // no new watcher sweep while this one runs
				defer nucleiWatchSweepBusy.Store(false)
			}
			revs := stagedTemplateRevs(template)
			return runGlobalNucleiScanOpts(scanID, template, globalScanOpts{
				OnTurn: turn,
				OnFinish: func(totalHosts int) {
					utils.GuardedRun("nuclei:quantify", func() { suspectFPQuantify(scanID, totalHosts, revs) })
				},
			})
		}, ""
	}
	return func() error { return runGlobalNucleiScan(scanID, template) }, ""
}

// checkpointResumeFunc continues a phase-checkpointed workflow under its own
// scan id (completed phases are skipped), replaying its stored options; nil
// for other scan types.
func checkpointResumeFunc(scanType, target, command string) func() error {
	skipFFuf := commandFlag(command, "skip_ffuf")
	switch strings.ToLower(strings.TrimSpace(scanType)) {
	case "domain_run":
		return func() error {
			_, e := domainmod.RunDomain(domainmod.ScanOptions{Domain: target, SkipFFuf: skipFFuf})
			return e
		}
	case "subdomain_run":
		return func() error {
			_, e := subdomainmod.RunSubdomainWithOptions(target, subdomainmod.RunOptions{SkipFFuf: skipFFuf})
			return e
		}
	}
	return nil
}

// commandTemplate is the template a nuclei scan's stored command records
// ("inprocess:nuclei target=… template=<path or id>").
func commandTemplate(command string) string {
	_, t, _ := strings.Cut(command, " template=")
	return strings.TrimSpace(t)
}

var templateIDLineRE = regexp.MustCompile(`(?m)^id:\s*["']?([^"'\s]+)`)

// stagedTemplateRevs rebuilds the watcher's template-id → revision map from
// the templates it staged for the sweep (the files hold each raw template).
func stagedTemplateRevs(dir string) map[string]string {
	revs := map[string]string{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return revs
	}
	for _, e := range entries {
		if e.IsDir() || !(strings.HasSuffix(e.Name(), ".yaml") || strings.HasSuffix(e.Name(), ".yml")) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		if m := templateIDLineRE.FindSubmatch(raw); m != nil {
			revs[string(m[1])] = nucleiTemplateRevKey(string(m[1]), string(raw))
		}
	}
	return revs
}

// sweepCheckpoint is saved before and after every batch of a global nuclei
// sweep, in the scan's results dir (a dotfile, so it is never indexed as an
// artifact). It only outlives the sweep when the process is killed or the
// sweep pauses — any other return from the sweep removes it.
type sweepCheckpoint struct {
	LastID   int64 `json:"last_id"`         // last host row id of the finished batches
	Total    int   `json:"total"`           // hosts in the whole sweep
	Batches  int   `json:"batches"`         // batches finished
	Scanned  int   `json:"scanned"`         // hosts in those batches
	OutBytes int64 `json:"out_bytes"`       // size of the output after them
	Tries    int   `json:"tries,omitempty"` // how often the sweep was cut off since (whyLeftPaused)
}

func sweepCheckpointPath(scanID string) string {
	return sweepStateFile(scanID, ".sweep-checkpoint.json")
}

// sweepStateFile is a file in the results dir of a scan. The id can come from a
// request: for one that is no plain name the path leads nowhere, and every file
// call fails.
func sweepStateFile(scanID, name string) string {
	if !filepath.IsLocal(scanID) || strings.ContainsAny(scanID, `/\`) {
		return filepath.Join(os.DevNull, name)
	}
	return filepath.Join(utils.GetScanResultsDir(scanID), name)
}

// loadSweepCheckpoint is where a sweep goes on. false: it starts from the
// beginning (one that was cut off before its hosts were loaded has only Tries).
func loadSweepCheckpoint(scanID string) (sweepCheckpoint, bool) {
	ck := readSweepCheckpoint(scanID)
	if ck.Total <= 0 {
		return sweepCheckpoint{}, false
	}
	return ck, true
}

// readSweepCheckpoint is what the checkpoint file says, empty without one.
func readSweepCheckpoint(scanID string) sweepCheckpoint {
	var ck sweepCheckpoint
	raw, err := os.ReadFile(sweepCheckpointPath(scanID))
	if err != nil || json.Unmarshal(raw, &ck) != nil {
		return sweepCheckpoint{}
	}
	return ck
}

func saveSweepCheckpoint(scanID string, ck sweepCheckpoint) {
	p := sweepCheckpointPath(scanID)
	raw, _ := json.Marshal(ck)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err == nil {
		if err = os.WriteFile(p+".tmp", raw, 0o644); err == nil {
			err = os.Rename(p+".tmp", p)
		}
		if err == nil {
			return
		}
	}
	stdLog(scanID, "[WARN] could not save the sweep checkpoint — a restart would start this sweep over")
}

// clearSweepCheckpoint removes what is kept for a sweep that is not over.
func clearSweepCheckpoint(scanID string) {
	_ = os.Remove(sweepCheckpointPath(scanID))
	clearPauseWish(scanID)
}

// sweepOutputPath is the JSONL a global sweep writes its hits to: one file per
// scan, since a shared one would let overlapping runs (manual + rescan +
// watcher) truncate each other's.
func sweepOutputPath(scanID string) string {
	if !filepath.IsLocal(scanID) || strings.ContainsAny(scanID, `/\`) {
		return filepath.Join(os.DevNull, "nuclei.json")
	}
	return filepath.Join(utils.GetResultsDir(), "global-subdomains", "vulnerabilities", "nuclei-"+scanID+".json")
}

// prepareSweepOutput readies a sweep's output file and returns the hits
// already in it. Resumed: hits past the checkpoint came from the batch that
// was cut off (it runs again), so they are cut. A sweep that restarts
// without a checkpoint starts a fresh file; the old one is kept beside it.
func prepareSweepOutput(scanID, outPath string, ck sweepCheckpoint, resumed bool) int64 {
	size := fileSize(outPath)
	if !resumed {
		if size > 0 {
			aside := outPath + ".interrupted-" + time.Now().Format("20060102150405")
			if os.Rename(outPath, aside) == nil {
				stdLog(scanID, "[INFO] Starting over: the output of the interrupted run was moved to %s", filepath.Base(aside))
			}
		}
		return 0
	}
	if size > ck.OutBytes {
		_ = os.Truncate(outPath, ck.OutBytes)
	}
	n, _ := countLinesStreaming(outPath, math.MaxInt64)
	return int64(n)
}

func fileSize(path string) int64 {
	if st, err := os.Stat(path); err == nil {
		return st.Size()
	}
	return 0
}

// hostBatches is a global sweep's live-host dump: temp files of at most
// batchMax hosts, with the last host row id of each batch (the checkpoint
// cursor) and how many hosts each holds.
type hostBatches struct {
	files []string
	ends  []int64
	hosts []int
	total int
}

func (b *hostBatches) remove() {
	for _, f := range b.files {
		os.Remove(f)
	}
}

// Seams for tests: the live-host pages and the retry pause.
var (
	listLiveHostsAfter = db.ListLiveSubdomainsAfter
	dumpRetryPause     = 2 * time.Second
)

// dumpLiveHostBatches writes the live hosts after cursor to batch files.
// Keyset pages over live hosts (row id cursor): no per-page re-COUNT under a
// short query timeout, and rows inserted mid-dump can't shift later pages.
// A batch only ends on a page boundary, so its last id is a page cursor. A
// DB error fails the dump (after a couple of retries) rather than sweeping a
// truncated host list.
func dumpLiveHostBatches(scanID string, cursor int64, batchMax, pageSize int) (*hostBatches, error) {
	b := &hostBatches{}
	var cur *os.File
	n := 0
	fail := func(err error) (*hostBatches, error) {
		if cur != nil {
			cur.Close()
		}
		b.remove()
		return nil, err
	}
	newBatch := func() error {
		f, err := os.CreateTemp("", "global-nuclei-targets-*.txt")
		if err != nil {
			return fmt.Errorf("failed to create temp file: %w", err)
		}
		b.files = append(b.files, f.Name())
		cur, n = f, 0
		return nil
	}
	if err := newBatch(); err != nil {
		return fail(err)
	}
	for {
		// liveOnly: only hosts already probed live via httpx. Each is written as
		// its stored scheme-prefixed URL (https://host), so nuclei runs the
		// template directly against it and never re-probes (no httpx step).
		var (
			subs []db.GlobalSubdomain
			next int64
			err  error
		)
		for attempt := 0; attempt < 3; attempt++ {
			if subs, next, err = listLiveHostsAfter(cursor, pageSize); err == nil {
				break
			}
			time.Sleep(time.Duration(attempt+1) * dumpRetryPause)
		}
		if err != nil {
			stdLog(scanID, "[ERROR] live-host dump failed after %d host(s): %v", b.total, err)
			return fail(fmt.Errorf("live-host dump failed after %d host(s) — scan aborted rather than run on a partial list: %w", b.total, err))
		}
		if len(subs) == 0 {
			break
		}
		if n > 0 && n+len(subs) > batchMax {
			cur.Close()
			b.ends, b.hosts = append(b.ends, cursor), append(b.hosts, n)
			if err := newBatch(); err != nil {
				return fail(err)
			}
		}
		cursor = next
		for _, s := range subs {
			target := s.BestURL()
			if target == "" {
				target = s.Subdomain
			}
			if target == "" {
				continue
			}
			cur.WriteString(target + "\n")
			n++
			b.total++
		}
	}
	cur.Close()
	b.ends, b.hosts = append(b.ends, cursor), append(b.hosts, n)
	return b, nil
}
