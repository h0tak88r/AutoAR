package api

// PoC-day: the race from "a public PoC exists" to "we have results".
//
// Every CVE the radar confirms (fresh, pending, firehose or late PoC) is
// queued here, and one worker takes it through:
//
//  1. gates — confirmed PoC, network-reachable, not labeled skip/done;
//  2. template — PDCP (merged, then PR) → GitHub nuclei-templates (main, then
//     PR) → an AI-written detection template from the PoC itself;
//  3. targeting — product keywords (template tags + the AI's product words)
//     matched against live-host fingerprints (techs, title, server);
//  4. human approval (CVE_SCAN_APPROVAL, on by default): the run parks as
//     awaiting_approval until an admin approves the exact template — see
//     pocday_approval.go;
//  5. a targeted pass on those hosts, sandboxed, outside the global sweep
//     slot, so it starts in minutes even while a 2.6h full sweep runs;
//  6. official templates also get a full-corpus sweep later, when the global
//     slot is free (the bridge tick launches it).
//
// Hits land in Findings (race-pass scans are ingested first) with the AI
// review, plus the race-pass drafts and Discord alert. Nothing is submitted.
// CVEs without a template yet are retried for pocdayRetryTTL.
//
// Kill switches: POCDAY=off (whole pipeline), POCDAY_AI=off (no AI templates).

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/brain"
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
	pocdayPassThreads    = 25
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

func pocdayAIEnabled() bool {
	if v, _ := db.GetSetting("POCDAY_AI"); strings.EqualFold(strings.TrimSpace(v), "off") {
		return false
	}
	return !strings.EqualFold(strings.TrimSpace(os.Getenv("POCDAY_AI")), "off") && brain.Available()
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
	// Only a panic out of the loop needs this (see fvWorker).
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
	pocdayMatchFn   = db.MatchHostsByFingerprint
	pocdayNotify    = utils.SendMonitorWebhook
	pocdayNow       = func() time.Time { return time.Now().UTC() }
)

// pocdayTemplate is a resolved template plus where it came from.
type pocdayTemplate struct {
	T        pdcpTemplate
	Source   string   // pdcp | pdcp-pr | github | github-pr | ai
	Keywords []string // AI product words (empty for official templates)
	Path     string   // durable copy of the YAML
}

func (t *pocdayTemplate) official() bool { return t != nil && t.Source != "ai" }

// ── processing ───────────────────────────────────────────────────────────────

func pocdayProcess(job pocdayJob) {
	now := pocdayNow()
	run, err := db.GetPocdayRun(job.CVE)
	if err != nil {
		logger.GetLogger().Infof("[POC-DAY] %s: run load failed: %v", job.CVE, err)
		return
	}
	if run == nil {
		run = &db.PocdayRun{CVEID: job.CVE, Status: pocdayQueued, QueuedAt: now.Unix()}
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
		run.Attempts, run.AITried, run.AIDeclined = 0, 0, false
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
	if why := pocdayGate(rec, job.Force || job.Approved); why != "" {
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

// pocdayResolveStep finds a template for the run (nil = the run was saved
// with the reason there is none).
func pocdayResolveStep(run *db.PocdayRun, rec *db.CVERecord, job pocdayJob, quiet bool, save func(status, note string)) *pocdayTemplate {
	save(pocdayResolving, "looking for a template ("+utils.DiscordEscapeTrunc(job.Reason, 120)+")")
	// The model is asked at most twice per CVE (a failed attempt may retry);
	// once it says "not auto-detectable", retries only re-check PDCP/GitHub.
	allowAI := !run.AIDeclined && run.AITried < 2
	// A retry of a CVE that already has an AI template (it found no hosts —
	// fingerprints fill in over time) re-checks PDCP/GitHub for an official
	// template, else reuses its own instead of asking the model again.
	var stored *pocdayTemplate
	if !job.Force {
		stored = pocdayStoredAITemplate(run)
	}
	if stored != nil {
		allowAI = false
	}
	tpl, note, ai := pocdayResolveFn(rec, allowAI)
	if tpl == nil && stored != nil && !strings.HasPrefix(note, "suspicious: ") {
		tpl, note = stored, ""
	}
	switch ai {
	case "used", "failed":
		run.AITried++
	case "declined":
		run.AITried++
		run.AIDeclined = true
	}
	if tpl == nil {
		if strings.HasPrefix(note, "suspicious: ") {
			save(pocdaySuspicious, strings.TrimPrefix(note, "suspicious: "))
			pocdayNotify(fmt.Sprintf("[MALWARE] **PoC-day** — `%s`: the public PoC looks like a fake/malware drop (%s). Not used — don't run it by hand either.",
				rec.CVEID, utils.DiscordEscapeTrunc(run.Note, 200)))
			return nil
		}
		save(pocdayNoTemplate, note)
		if run.Attempts == 1 && !quiet {
			pocdayNotify(fmt.Sprintf("[WAIT] **PoC-day** — `%s` (CVSS %.1f): no usable template yet — %s. Retrying for %s.",
				rec.CVEID, rec.CVSSScore, utils.DiscordEscapeTrunc(note, 300), pocdayRetryTTL))
		}
		return nil
	}
	return tpl
}

// pocdayRunTemplate targets hosts for a resolved template and, once the
// template is approved (or approval is off), runs the targeted pass.
func pocdayRunTemplate(run *db.PocdayRun, rec *db.CVERecord, tpl *pocdayTemplate, prevStatus string, quiet bool, save func(status, note string)) {
	var err error
	run.TemplateSource, run.TemplateID, run.TemplatePath = tpl.Source, tpl.T.ID, tpl.Path
	if run.TemplateAt == 0 {
		run.TemplateAt = pocdayNow().Unix()
	}
	_ = db.MarkCVEScanState(rec.CVEID, pocdayCVETemplateStatus(tpl), "")

	keywords := pocdayKeywords(tpl)
	run.Keywords = strings.Join(keywords, ",")
	save(pocdayTargeting, "matching fingerprinted hosts")
	var hosts []db.FingerprintHost
	total := 0
	if len(keywords) > 0 {
		hosts, total, err = pocdayMatchFn(keywords, pocdayHostCap())
		if err != nil {
			save(pocdayError, "host match failed: "+err.Error())
			return
		}
	}
	run.HostsMatched = total
	approved := pocdayTemplateApproved(run, tpl.T.Raw)
	if len(hosts) == 0 {
		// An official template with no fingerprint match falls back to a
		// full-corpus sweep — that is a CVE scan too, so it needs approval.
		if tpl.official() && run.SweepScanID == "" && !approved {
			run.SweepPending = false
			pocdayAwaitApproval(run, rec, tpl, 0, total, prevStatus, quiet, save)
			return
		}
		run.SweepPending = tpl.official() && run.SweepScanID == ""
		note := "no live host fingerprint matches " + firstNonEmptyStr(run.Keywords, "(no product keywords)")
		if run.SweepPending {
			note += " — full-corpus sweep queued"
		}
		save(pocdayNoHosts, note)
		if prevStatus != pocdayNoHosts && !quiet {
			pocdayNotify(fmt.Sprintf("[SEARCH] **PoC-day** — `%s`: %s template `%s` ready, but %s.",
				rec.CVEID, pocdaySourceLabel(tpl.Source), nucleiSafeToken(tpl.T.ID), utils.DiscordEscapeTrunc(note, 300)))
		}
		return
	}

	urls := make([]string, 0, len(hosts))
	for _, h := range hosts {
		urls = append(urls, h.URL)
	}
	if !approved {
		pocdayAwaitApproval(run, rec, tpl, len(urls), total, prevStatus, quiet, save)
		return
	}
	run.PendingSHA = ""
	scanID := "race-" + strings.ToLower(rec.CVEID) + "-" + pocdayNow().Format("20060102150405")
	run.ScanID, run.Hosts, run.StartedAt, run.FinishedAt, run.Hits = scanID, len(urls), pocdayNow().Unix(), 0, 0
	save(pocdayRunning, fmt.Sprintf("targeted pass on %d host(s)", len(urls)))
	_ = db.MarkCVEScanState(rec.CVEID, pocdayCVETemplateStatus(tpl), scanID)
	capNote := ""
	if total > len(urls) {
		capNote = fmt.Sprintf(" (first %d of %d matches)", len(urls), total)
	}
	pocdayNotify(fmt.Sprintf("[RUN] **PoC-day** — `%s` (CVSS %.1f): %s template `%s` → targeted pass on **%d** host(s)%s matching %s (scan `%s`). PoC public %s ago.",
		rec.CVEID, rec.CVSSScore, pocdaySourceLabel(tpl.Source), nucleiSafeToken(tpl.T.ID), len(urls), capNote,
		utils.DiscordEscapeTrunc(run.Keywords, 120), scanID, pocdayAgo(run.PoCAt, pocdayNow())))

	res := runTargetedPassFn(targetedPassSpec{
		ScanID: scanID, CVE: rec.CVEID, Raw: tpl.T.Raw, FileName: strings.ToLower(rec.CVEID) + ".yaml",
		Hosts: urls, Threads: pocdayPassThreads, Timeout: pocdayPassTimeout, Actor: "system",
		Name:        fmt.Sprintf("PoC-day %s (%s template)", rec.CVEID, pocdaySourceLabel(tpl.Source)),
		Description: fmt.Sprintf("Targeted pass on %d host(s) fingerprinted as %s; PoC: %s", len(urls), run.Keywords, pocdayFirstLink(rec)),
	})
	run.Hits = len(res.Matches)
	run.FinishedAt = pocdayNow().Unix()
	run.SweepPending = tpl.official() && run.SweepScanID == ""
	status, note2 := pocdayDone, fmt.Sprintf("%d hit(s) on %d host(s)", run.Hits, len(urls))
	switch {
	case !res.Ran:
		status, note2 = pocdayError, "the targeted pass did not start: "+errString(res.Err)
	case res.Err != nil && run.Hits == 0:
		status, note2 = pocdayError, "targeted pass failed: "+res.Err.Error()
	case res.Err != nil:
		note2 += " (stopped early: " + res.Err.Error() + ")"
	}
	save(status, note2)
	took := time.Duration(run.FinishedAt-run.StartedAt) * time.Second
	sweep := ""
	if run.SweepPending {
		sweep = " Full-corpus sweep queued for when the sweep slot is free."
	}
	aiWarn := ""
	if tpl.Source == "ai" {
		aiWarn = " [WARNING] AI-written template — verify every hit by hand before filing."
	}
	if status == pocdayError {
		pocdayNotify(fmt.Sprintf("[WARNING] **PoC-day** — `%s`: %s (scan `%s`).%s", rec.CVEID, utils.DiscordEscapeTrunc(note2, 300), scanID, sweep))
		return
	}
	pocdayNotify(fmt.Sprintf("[DONE] **PoC-day** — `%s`: **%d** hit(s) on %d host(s) in %s · PoC→result %s (scan `%s`).%s%s",
		rec.CVEID, run.Hits, len(urls), took.Round(time.Second), pocdayAgo(run.PoCAt, pocdayNow()), scanID, aiWarn, sweep))
	if run.Hits > 0 {
		raceNotifyMatches(rec.CVEID, tpl.T.ID, scanID, res.Matches)
	}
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
	}
	return src
}

func pocdayCVETemplateStatus(t *pocdayTemplate) string {
	switch t.Source {
	case "pdcp", "github":
		return "merged"
	case "pdcp-pr", "github-pr":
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

func pocdayFirstLink(rec *db.CVERecord) string {
	for _, l := range pocdayLinks(rec) {
		if _, u := splitFeedProof(l.Link); u != "" {
			return u
		}
	}
	return "—"
}

// pocdayKeywords picks the product words used to target hosts: the AI's
// product words first, then the template's technology tags.
func pocdayKeywords(t *pocdayTemplate) []string {
	var out []string
	seen := map[string]bool{}
	add := func(k string) {
		k = strings.ToLower(strings.TrimSpace(k))
		if len(k) < 3 || seen[k] || racePassStopTags[k] || pocdayGenericKeyword[k] || pocdayClassTag[k] || strings.HasPrefix(k, "cve") {
			return
		}
		seen[k] = true
		out = append(out, k)
	}
	for _, k := range t.Keywords {
		add(k)
	}
	for _, k := range raceTechKeywords(t.T) {
		add(k)
	}
	if len(out) > 6 {
		out = out[:6]
	}
	return out
}

// pocdayClassTag are nuclei tags that name a bug class or a source list, not
// a product — they must never pick hosts ("auth-bypass" leaked into the
// PaperCut run's keywords on 2026-10-18).
var pocdayClassTag = map[string]bool{
	"autoar-ai": true, "kev": true, "vkev": true, "auth-bypass": true, "ssti": true, "oast": true,
	"deserialization": true, "injection": true, "sql-injection": true, "cmdi": true, "command-injection": true,
	"code-injection": true, "idor": true, "vuln": true, "cnvd": true, "oss": true, "huntr": true, "wpscan": true,
	"lfr": true, "rfi": true, "file-upload": true, "fileupload": true, "path-traversal": true,
	"open-redirect": true, "redirect": true, "info-leak": true, "unauth-rce": true, "privesc": true, "dos": true,
	"csrf": true, "takeover": true, "jndi": true, "seclists": true, "passive": true, "osint": true,
	"token": true, "leak": true, "misconfiguration": true, "intrusive": true, "hackerone": true, "bugbounty": true,
}

// ── template resolution ──────────────────────────────────────────────────────

// pocdayResolveTemplate tries every source in order. On failure the note says
// why; a "suspicious: " note means the PoC itself looked malicious. The third
// value reports what the AI step did: "" (not tried), used, declined, failed.
func pocdayResolveTemplate(rec *db.CVERecord, allowAI bool) (*pocdayTemplate, string, string) {
	var notes []string
	if nucleiTemplateAPIKey() != "" {
		if tpls, err := pdcpSearchByCVE(rec.CVEID, true); err != nil {
			notes = append(notes, "PDCP: "+err.Error())
		} else if pick := pocScanPickTemplate(tpls); pick != nil {
			src := "pdcp"
			if !pick.merged() {
				src = "pdcp-pr"
			}
			return pocdayStageOfficial(rec.CVEID, *pick, src), "", ""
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
		return pocdayStageOfficial(rec.CVEID, *pick, src), "", ""
	} else {
		notes = append(notes, "GitHub: "+pocScanOfficialRejectNote(tpls))
	}
	join := func(more string) string { return strings.Join(append(notes, more), "; ") }
	switch {
	case !pocdayAIEnabled():
		return nil, join("AI templates off or no AI key"), ""
	case !allowAI:
		return nil, join("AI: not asked again for this CVE (re-run to ask again)"), ""
	}
	sources, warnings := pocdayGatherSources(rec.CVEID, pocdayLinks(rec))
	if len(sources) == 0 && len(warnings) > 0 {
		return nil, "suspicious: " + strings.Join(warnings, "; "), ""
	}
	if len(warnings) > 0 {
		notes = append(notes, "skipped: "+strings.Join(warnings, "; "))
	}
	if len(sources) == 0 {
		return nil, join("AI: PoC material could not be read (unsupported or blocked link)"), ""
	}
	if !pocdayAIBudgetOK(pocdayNow()) {
		return nil, join("AI: daily template budget used up"), ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	res, err := pocdayWriteTemplate(ctx, rec, sources)
	if err != nil {
		return nil, join("AI: " + err.Error()), "failed"
	}
	if !res.Draft.Actionable {
		return nil, join("AI: not auto-detectable — " + res.Draft.Reason), "declined"
	}
	path, id, err := pocdayStageAITemplate(rec.CVEID, res.YAML)
	if err != nil {
		return nil, "AI template staging failed: " + err.Error(), "failed"
	}
	t, err := templateFromRaw(res.YAML, path, false)
	if err != nil {
		return nil, "AI template unreadable after staging: " + err.Error(), "failed"
	}
	t.ID = id
	return &pocdayTemplate{T: t, Source: "ai", Keywords: res.Keywords, Path: path}, "", "used"
}

// pocdayStoredAITemplate reloads the AI template an earlier attempt staged
// (nil when the run has none or the file is gone).
func pocdayStoredAITemplate(run *db.PocdayRun) *pocdayTemplate {
	if run == nil || run.TemplateSource != "ai" || run.TemplatePath == "" {
		return nil
	}
	raw, err := os.ReadFile(run.TemplatePath)
	if err != nil {
		return nil
	}
	t, err := templateFromRaw(string(raw), run.TemplatePath, false)
	if err != nil {
		return nil
	}
	t.ID = strings.ToLower(run.CVEID) + "-autoar-ai"
	var kws []string
	for _, k := range strings.Split(run.Keywords, ",") {
		if k = strings.TrimSpace(k); k != "" {
			kws = append(kws, k)
		}
	}
	return &pocdayTemplate{T: t, Source: "ai", Keywords: kws, Path: run.TemplatePath}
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
	sweepLaunched := false
	for _, r := range runs {
		if busy[r.CVEID] {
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
		case pocdayNoTemplate, pocdayError:
			if age < pocdayRetryTTL && idle > pocdayRetryDelay(r.Attempts) && r.Attempts < pocdayMaxAttempts {
				pocdayRequeueFn(r.CVEID, "retry", false)
			}
		case pocdayNoHosts:
			// Fingerprints fill in over time: retry AI-template runs a few times.
			if r.TemplateSource == "ai" && age < pocdayRetryTTL && idle > 6*time.Hour && r.Attempts < 4 {
				pocdayRequeueFn(r.CVEID, "retry: more hosts fingerprinted", false)
			}
		}
		if !sweepLaunched && r.SweepPending && r.SweepScanID == "" && r.TemplatePath != "" && globalNucleiSweepBusy() == "" {
			if pocdayLaunchDeferredSweep(r) {
				sweepLaunched = true
			}
		}
	}
	pocdayCatchUpLog(now, runs)
	pocdayAutoRaceTick(now)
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

// pocdayLaunchDeferredSweep starts the full-corpus sweep for an official
// template the targeted pass already covered.
func pocdayLaunchDeferredSweep(r *db.PocdayRun) bool {
	raw, err := os.ReadFile(r.TemplatePath)
	if err != nil {
		r.SweepPending = false
		r.Note = firstNonEmptyStr(r.Note, "") + " · full sweep skipped: template copy is gone"
		_ = db.SavePocdayRun(r)
		return false
	}
	if !pocdayTemplateApproved(r, string(raw)) {
		r.SweepPending = false
		r.Note = firstNonEmptyStr(r.Note, "") + " · full sweep skipped: template not approved"
		_ = db.SavePocdayRun(r)
		return false
	}
	t, err := templateFromRaw(string(raw), r.TemplatePath, r.TemplateSource == "pdcp" || r.TemplateSource == "github")
	if err != nil {
		return false
	}
	cvss := 0.0
	if rec, err := db.GetCVE(r.CVEID); err == nil && rec != nil {
		cvss = rec.CVSSScore
	}
	scanID, ok := pocScanLaunchSweep(r.CVEID, cvss, t)
	if !ok {
		return false
	}
	r.SweepScanID, r.SweepPending = scanID, false
	_ = db.SavePocdayRun(r)
	return true
}

// pocdayCatchUpLog queues radar PoC-log entries that never got a run (PoCs
// confirmed while the pipeline was off, or before it existed — only the last
// 72h, never the historical log).
func pocdayCatchUpLog(now time.Time, runs []*db.PocdayRun) {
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
		if err != nil || now.Sub(ts) > pocdayRetryTTL || have[e.CVE] {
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
