package api

// PoC-day: the race from "a public PoC exists" to "we have results".
//
// A CVE is queued here when the operator races it (Race on the CVE Radar
// page, or the pocday_run tool), and one worker takes it through:
//
//  1. gates — confirmed PoC, network-reachable, not labeled skip/done;
//  2. template — PDCP (merged, then PR) → GitHub nuclei-templates (main, then
//     PR), unless one is saved on the CVE (cve_detail.go): then that one.
//     AutoAR does not write templates itself;
//  3. human approval (CVE_SCAN_APPROVAL, on by default): the run parks as
//     awaiting_approval until someone approves the exact template, as found
//     or as they edited it — see pocday_approval.go;
//  4. one sandboxed sweep over all live targets — see pocday_sweep.go. No
//     fingerprint picks or skips a host. One full sweep runs at a time; an
//     approved one goes before a running template-watch sweep.
//
// Hits land in Findings while the sweep runs, with a Discord alert each.
// Nothing is submitted.
// CVEs without a template yet are retried for pocdayRetryTTL.
//
// Kill switch: POCDAY=off (whole pipeline). Runs start only by hand (Race,
// pocday_run); the radar no longer queues CVEs itself.

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const (
	pocdayRetryTTL       = 72 * time.Hour
	pocdayRetryEvery     = 30 * time.Minute
	pocdayMaxAttempts    = 10
	pocdayStuckAfter     = 2 * time.Hour
	pocdayDefaultHostCap = 2000
	pocdayPassTimeout    = 25 * time.Minute
	pocdayMinCVSS        = 7.0
)

// Run statuses.
const (
	pocdayQueued     = "queued"
	pocdayResolving  = "resolving"
	pocdayTargeting  = "targeting"
	pocdayRunning    = "running"
	pocdayAwaiting   = "awaiting_approval"
	pocdayDone       = "done"
	pocdayNoTemplate = "no_template"
	pocdayNoHosts    = "no_hosts"
	pocdaySuspicious = "suspicious"
	pocdaySkipped    = "skipped"
	pocdayRejected   = "rejected"
	pocdayError      = "error"
)

func pocdayEnabled() bool {
	if v, _ := db.GetSetting("POCDAY"); strings.EqualFold(strings.TrimSpace(v), "off") {
		return false
	}
	return !strings.EqualFold(strings.TrimSpace(os.Getenv("POCDAY")), "off")
}

func pocdayHostCap() int {
	for _, v := range []string{os.Getenv("POCDAY_HOST_CAP"), func() string { s, _ := db.GetSetting("POCDAY_HOST_CAP"); return s }()} {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 && n <= 20000 {
			return n
		}
	}
	return pocdayDefaultHostCap
}

// ── queue ────────────────────────────────────────────────────────────────────

type pocdayJob struct {
	CVE    string
	Reason string
	Force  bool
	// Approved runs the template an admin approved (run.ApprovedSHA) as is:
	// no re-resolution, so what runs is byte-for-byte what was reviewed.
	Approved bool
}

var (
	pocdayMu       sync.Mutex
	pocdayQueue    []pocdayJob
	pocdayInQueue  = map[string]bool{}
	pocdayWorkerOn bool
	pocdayCurrent  string
)

var cveIDRE = regexp.MustCompile(`^CVE-\d{4}-\d{4,7}$`)

// pocdayEnqueue queues a CVE for the pipeline (deduped while queued) and
// starts the worker. Returns false when it was not queued.
func pocdayEnqueue(cve, reason string, force bool) bool {
	return pocdayEnqueueJob(pocdayJob{CVE: cve, Reason: reason, Force: force})
}

// pocdayEnqueueJob queues one job; forced and approved jobs go to the front.
func pocdayEnqueueJob(job pocdayJob) bool {
	cve := strings.ToUpper(strings.TrimSpace(job.CVE))
	if !cveIDRE.MatchString(cve) || !pocdayEnabled() {
		return false
	}
	job.CVE = cve
	pocdayMu.Lock()
	if pocdayInQueue[cve] || pocdayCurrent == cve {
		pocdayMu.Unlock()
		return false
	}
	pocdayInQueue[cve] = true
	if job.Force || job.Approved {
		pocdayQueue = append([]pocdayJob{job}, pocdayQueue...)
	} else {
		pocdayQueue = append(pocdayQueue, job)
	}
	start := !pocdayWorkerOn
	pocdayWorkerOn = true
	pocdayMu.Unlock()
	if start {
		utils.SafeGo("pocday:worker", pocdayWorker)
	}
	return true
}

// pocdayQueueSnapshot reports what is queued and what runs now.
func pocdayQueueSnapshot() (current string, queued []string) {
	pocdayMu.Lock()
	defer pocdayMu.Unlock()
	for _, j := range pocdayQueue {
		queued = append(queued, j.CVE)
	}
	return pocdayCurrent, queued
}

func pocdayWorker() {
	// Only a panic out of the loop needs this: on a normal exit the flag is
	// already off, and clearing it again could disown a worker an enqueue
	// started in between (two workers would then run at once).
	exited := false
	defer func() {
		if !exited {
			pocdayMu.Lock()
			pocdayWorkerOn = false
			pocdayCurrent = ""
			pocdayMu.Unlock()
		}
	}()
	for {
		pocdayMu.Lock()
		if len(pocdayQueue) == 0 {
			pocdayWorkerOn, exited = false, true
			pocdayMu.Unlock()
			return
		}
		job := pocdayQueue[0]
		pocdayQueue = pocdayQueue[1:]
		delete(pocdayInQueue, job.CVE)
		pocdayCurrent = job.CVE
		pocdayMu.Unlock()
		utils.GuardedRun("pocday:"+job.CVE, func() { pocdayProcess(job) })
		pocdayMu.Lock()
		pocdayCurrent = ""
		pocdayMu.Unlock()
	}
}

// ── seams (tests swap these) ─────────────────────────────────────────────────

var (
	pocdayRequeueFn = pocdayEnqueue
	pocdayResolveFn = pocdayResolveTemplate
	pocdayNotify    = func(msg string) { utils.SendDiscordText("cves", msg) }
	pocdayNow       = func() time.Time { return time.Now().UTC() }
)

// pocdayTemplate is a resolved template plus where it came from.
type pocdayTemplate struct {
	T        pdcpTemplate
	Source   string   // pdcp | pdcp-pr | github | github-pr | edited | ai
	Keywords []string // AI product words (empty for official templates)
	Path     string   // durable copy of the YAML
}

// ── processing ───────────────────────────────────────────────────────────────

func pocdayProcess(job pocdayJob) {
	now := pocdayNow()
	run, err := db.GetPocdayRun(job.CVE)
	if err != nil {
		logger.GetLogger().Infof("[POC-DAY] %s: run load failed: %v", job.CVE, err)
		return
	}
	if flag := cveFlagOf(job.CVE); flag != nil {
		// Flagged as a false positive / not valid: never scanned. A run caught
		// mid-pipeline (a stale queue entry, a restart) is closed as skipped;
		// any other run keeps its state, so unflagging brings it back as it was
		// (a template waiting for approval waits again).
		if run != nil && pocdayActive(run.Status) {
			run.Status, run.Note = pocdaySkipped, cveFlagNote(flag)
			if err := db.SavePocdayRun(run); err != nil {
				logger.GetLogger().Infof("[POC-DAY] %s: save failed: %v", run.CVEID, err)
			}
		}
		logger.GetLogger().Infof("[POC-DAY] %s: not run — %s", job.CVE, cveFlagNote(flag))
		return
	}
	if run == nil {
		run = &db.PocdayRun{CVEID: job.CVE, Status: pocdayQueued, QueuedAt: now.Unix()}
	}
	if !job.Approved && pocdaySweeping(run) {
		return // its scan waits for the slot or runs already
	}
	if !job.Force && !job.Approved {
		switch run.Status {
		case pocdayDone, pocdaySuspicious, pocdaySkipped, pocdayRejected:
			return
		}
	}
	prevStatus := run.Status
	// Backlog CVEs (auto-race) only speak up on Discord when a pass runs:
	// most have no template or no matching host, and dozens of "nothing to
	// do" lines would bury the results.
	quiet := strings.HasPrefix(job.Reason, "auto-race")
	if job.Force {
		run.Attempts = 0
	}
	run.Attempts++
	if run.QueuedAt == 0 {
		run.QueuedAt = now.Unix()
	}
	save := func(status, note string) {
		run.Status, run.Note = status, note
		if err := db.SavePocdayRun(run); err != nil {
			logger.GetLogger().Infof("[POC-DAY] %s: save failed: %v", run.CVEID, err)
		}
	}

	rec, err := db.GetCVE(job.CVE)
	if err != nil || rec == nil {
		save(pocdayError, "CVE is not tracked by the radar")
		return
	}
	run.PoCAt = rec.FirstPoCAt
	// The gate is for templates the pipeline looks for: what a person read and
	// approved runs.
	if why := pocdayGate(rec, job.Force); why != "" && !job.Approved {
		save(pocdaySkipped, why)
		return
	}

	var tpl *pocdayTemplate
	if job.Approved {
		approved, err := pocdayApprovedTemplate(run)
		if err != nil {
			save(pocdayError, "approved template not run: "+err.Error())
			return
		}
		tpl = approved
	} else if tpl = pocdayResolveStep(run, rec, job, quiet, save); tpl == nil {
		return
	}
	pocdayRunTemplate(run, rec, tpl, prevStatus, quiet, save)
}

// pocdayActive reports whether a run status is mid-pipeline.
func pocdayActive(status string) bool {
	switch status {
	case pocdayQueued, pocdayResolving, pocdayTargeting, pocdayRunning:
		return true
	}
	return false
}

// pocdayResolveStep finds a template for the run (nil = the run was saved
// with the reason there is none).
func pocdayResolveStep(run *db.PocdayRun, rec *db.CVERecord, job pocdayJob, quiet bool, save func(status, note string)) *pocdayTemplate {
	save(pocdayResolving, "looking for a template ("+utils.DiscordEscapeTrunc(job.Reason, 120)+")")
	if tpl := pocdayOwnTemplate(run.CVEID); tpl != nil {
		return tpl
	}
	tpl, note := pocdayResolveFn(rec)
	if tpl == nil {
		save(pocdayNoTemplate, note)
		if run.Attempts == 1 && !quiet {
			pocdayNotify(fmt.Sprintf("[WAIT] **PoC-day** — `%s` (CVSS %.1f): no usable template yet — %s. Retrying for %s.",
				rec.CVEID, rec.CVSSScore, utils.DiscordEscapeTrunc(note, 300), pocdayRetryTTL))
		}
		return nil
	}
	return tpl
}

// pocdayRunTemplate queues a resolved template for its run on all live
// targets, or parks it until it is approved (approval off = no wait).
func pocdayRunTemplate(run *db.PocdayRun, rec *db.CVERecord, tpl *pocdayTemplate, prevStatus string, quiet bool, save func(status, note string)) {
	run.TemplateSource, run.TemplateID, run.TemplatePath = tpl.Source, tpl.T.ID, tpl.Path
	if run.TemplateAt == 0 {
		run.TemplateAt = pocdayNow().Unix()
	}
	_ = db.MarkCVEScanState(rec.CVEID, pocdayCVETemplateStatus(tpl), "")
	// Older runs picked hosts by product words; a run covers every target now.
	run.Keywords, run.Hosts, run.HostsMatched, run.SweepPending = "", 0, 0, false
	if !pocdayTemplateApproved(run, tpl.T.Raw) {
		pocdayAwaitApproval(run, rec, tpl, prevStatus, quiet, save)
		return
	}
	if run.TemplatePath == "" {
		path, _, err := pocdayStageTemplateCopy(rec.CVEID, pocdayStageLabel(tpl.Source), tpl.T.Raw)
		if err != nil {
			save(pocdayError, "could not store the template: "+err.Error())
			return
		}
		run.TemplatePath = path
	}
	run.PendingSHA, run.ScanID, run.SweepScanID, run.SweepPending = "", "", "", true
	run.Hits, run.StartedAt, run.FinishedAt = 0, 0, 0
	save(pocdayQueued, "starting on all live targets")
	pocdayLaunchSweep(run)
}

func errString(err error) string {
	if err == nil {
		return "unknown reason"
	}
	return err.Error()
}

// pocdayGate returns why a CVE is not raced ("" = go).
func pocdayGate(rec *db.CVERecord, force bool) string {
	switch strings.ToLower(strings.TrimSpace(rec.Label)) {
	case "skip", "done", "ignore":
		return "labeled " + rec.Label + " on the radar page"
	}
	switch strings.ToLower(rec.AttackVector) {
	case "local", "physical", "adjacent":
		return "attack vector " + rec.AttackVector + " — not reachable over the internet"
	}
	if force {
		return ""
	}
	if !rec.PoCPublished {
		return "no confirmed public PoC"
	}
	if rec.CVSSScore > 0 && rec.CVSSScore < pocdayMinCVSS {
		return fmt.Sprintf("CVSS %.1f is below %.1f", rec.CVSSScore, pocdayMinCVSS)
	}
	return ""
}

func pocdaySourceLabel(src string) string {
	switch src {
	case "pdcp":
		return "official (PDCP)"
	case "pdcp-pr":
		return "community PR (PDCP)"
	case "github":
		return "official (GitHub)"
	case "github-pr":
		return "community PR (GitHub)"
	case "ai":
		return "AI-written"
	case pocdayEditedSource:
		return "own"
	case pocdayAgentSource:
		return "agent-written"
	}
	return src
}

func pocdayCVETemplateStatus(t *pocdayTemplate) string {
	switch t.Source {
	case "pdcp", "github":
		return "merged"
	case "pdcp-pr", "github-pr", pocdayEditedSource, pocdayAgentSource:
		return "pr"
	case "ai":
		return "ai"
	}
	return "none"
}

func pocdayAgo(at int64, now time.Time) string {
	if at <= 0 {
		return "?"
	}
	d := now.Sub(time.Unix(at, 0))
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%.1fh", d.Hours())
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}

func pocdayLinks(rec *db.CVERecord) []db.CVEPoCLink {
	var links []db.CVEPoCLink
	_ = json.Unmarshal([]byte(rec.PoCLinks), &links)
	return links
}

// ── template resolution ──────────────────────────────────────────────────────

// pocdayResolveTemplate looks for an official (PDCP) or community (GitHub
// nuclei-templates PR) template. On failure the note says why. AutoAR no
// longer writes templates itself.
func pocdayResolveTemplate(rec *db.CVERecord) (*pocdayTemplate, string) {
	var notes []string
	if nucleiTemplateAPIKey() != "" {
		if tpls, err := pdcpSearchByCVE(rec.CVEID, true); err != nil {
			notes = append(notes, "PDCP: "+err.Error())
		} else if pick := pocScanPickTemplate(tpls); pick != nil {
			src := "pdcp"
			if !pick.merged() {
				src = "pdcp-pr"
			}
			return pocdayStageOfficial(rec.CVEID, *pick, src), ""
		} else {
			notes = append(notes, "PDCP: "+pocScanOfficialRejectNote(tpls))
		}
	}
	if tpls, err := githubTemplatesForCVE(rec.CVEID); err != nil {
		notes = append(notes, "GitHub: "+err.Error())
	} else if pick := pocScanPickTemplate(tpls); pick != nil {
		src := "github"
		if !pick.merged() {
			src = "github-pr"
		}
		return pocdayStageOfficial(rec.CVEID, *pick, src), ""
	} else {
		notes = append(notes, "GitHub: "+pocScanOfficialRejectNote(tpls))
	}
	notes = append(notes, "AutoAR writes no templates: open the CVE and paste one")
	return nil, strings.Join(notes, "; ")
}

// pocdayStageOfficial keeps a durable copy of an official/PR template so the
// later full sweep can reuse it.
func pocdayStageOfficial(cve string, t pdcpTemplate, src string) *pocdayTemplate {
	out := &pocdayTemplate{T: t, Source: src}
	if path, _, err := pocdayStageTemplateCopy(cve, src, t.Raw); err == nil {
		out.Path = path
	}
	return out
}

// ── retries, restarts and the deferred full sweep (bridge tick) ──────────────

// pocdayMaintain re-queues what needs another try and launches deferred full
// sweeps when the fleet-wide slot is free. Called from the bridge tick.
func pocdayMaintain() {
	if !pocdayEnabled() {
		return
	}
	now := pocdayNow()
	runs, err := db.ListPocdayRuns(300)
	if err != nil {
		return
	}
	current, queued := pocdayQueueSnapshot()
	busy := map[string]bool{current: true}
	for _, q := range queued {
		busy[q] = true
	}
	// Flagged CVEs (false positive / not valid) get no retries, resumes or
	// sweeps; their runs keep their state for when they are unflagged.
	flagged := flaggedCVESet()
	for _, r := range runs {
		if busy[r.CVEID] || flagged[r.CVEID] {
			continue
		}
		if r.Status == pocdayRunning && r.SweepScanID != "" {
			pocdaySettleSweep(r.CVEID) // a sweep that a restart resumed ends here
			continue
		}
		if r.SweepPending && r.SweepScanID == "" && r.TemplatePath != "" {
			pocdayLaunchSweep(r)
			continue
		}
		age := now.Sub(time.Unix(r.QueuedAt, 0))
		idle := now.Sub(time.Unix(r.UpdatedAt, 0))
		switch r.Status {
		case pocdayQueued, pocdayResolving, pocdayTargeting, pocdayRunning:
			// Not in this process's queue: a restart interrupted it.
			if idle > pocdayStuckAfter || r.Status == pocdayQueued {
				pocdayRequeueFn(r.CVEID, "resumed after restart", false)
			}
		case pocdayAwaiting:
			if r.HostsMatched > 0 { // parked by a version that picked hosts
				r.Keywords, r.HostsMatched = "", 0
				r.Note = pocdayAwaitingNote(r.TemplateSource)
				_ = db.SavePocdayRun(r)
			}
		case pocdayNoTemplate, pocdayError:
			// A scan that ended early (cancelled, failed) is not started again
			// by itself: that is the Re-run button.
			if r.SweepScanID == "" && age < pocdayRetryTTL && idle > pocdayRetryDelay(r.Attempts) && r.Attempts < pocdayMaxAttempts {
				pocdayRequeueFn(r.CVEID, "retry", false)
			}
		}
	}
	pocdayCatchUpLog(now, runs, flagged)
}

// pocdayRetryDelay backs retries off: 30m, 1h, 2h, 4h, 8h, then every 12h —
// ten attempts span the 72h window templates usually land in.
func pocdayRetryDelay(attempts int) time.Duration {
	d := pocdayRetryEvery
	for i := 1; i < attempts && d < 12*time.Hour; i++ {
		d *= 2
	}
	if d > 12*time.Hour {
		d = 12 * time.Hour
	}
	return d
}

// pocdayCatchUpLog queues radar PoC-log entries that never got a run (PoCs
// confirmed while the pipeline was off, or before it existed — only the last
// 72h, never the historical log). Flagged CVEs are skipped.
func pocdayCatchUpLog(now time.Time, runs []*db.PocdayRun, flagged map[string]bool) {
	var log []pocScanLogEntry
	if v, _ := db.GetSetting(cveRadarPoCLogKey); v != "" {
		_ = json.Unmarshal([]byte(v), &log)
	}
	have := map[string]bool{}
	for _, r := range runs {
		have[r.CVEID] = true
	}
	var want []string
	for _, e := range log {
		ts, err := time.Parse(time.RFC3339, e.SeenAt)
		if err != nil || now.Sub(ts) > pocdayRetryTTL || have[e.CVE] || flagged[strings.ToUpper(e.CVE)] {
			continue
		}
		have[e.CVE] = true
		if existing, _ := db.GetPocdayRun(e.CVE); existing == nil {
			want = append(want, e.CVE)
		}
	}
	sort.Strings(want)
	for _, cve := range want {
		pocdayRequeueFn(cve, "catch-up from the PoC log", false)
	}
}
