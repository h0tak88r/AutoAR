package api

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// PoC→Scan bridge. Since PoC-day (pocday.go) took over the race itself —
// template resolution (PDCP, GitHub, AI), host targeting and the targeted
// pass — the bridge tick is the pipeline's housekeeping loop:
//
//   - re-queue PoC-day runs a restart interrupted, and retry CVEs that had no
//     template yet (templates usually land hours-days after the PoC; 72h);
//   - catch up radar PoC-log entries of the last 72h that never got a run;
//   - start the runs that wait for the scan slot (each covers all live
//     targets), one at a time, and close the ones whose scan ended.
//
// Safety for every sweep: templates pass nucleiTemplateUnsafeReason (no
// code/javascript/headless/file/workflows sections) and the
// NUCLEI_TEMPLATE_IGNORE blocklist; the engine runs sandboxed; mass-FP
// quantification applies after every sweep. Kill switch: POC_SCAN_BRIDGE=off.

const pocScanBridgeInterval = 5 * time.Minute

var pocScanBridgeBusy atomic.Bool

// StartPocScanBridge launches the housekeeping loop (DB required).
func StartPocScanBridge() {
	// Tenant instances skip it: it drives corpus-wide sweeps off radar PoCs — an
	// operator-only feature the tenant edition drops.
	if isTenant() {
		return
	}
	go func() {
		defer utils.RecoverPanic("poc-scan-bridge")
		time.Sleep(90 * time.Second) // let the radar's first cycle land after boot
		for {
			utils.GuardedRun("poc-scan-bridge:tick", pocScanBridgeTick)
			time.Sleep(pocScanBridgeInterval)
		}
	}()
}

func pocScanBridgeEnabled() bool {
	if !settingOn("POC_SCAN_BRIDGE") {
		return false
	}
	return os.Getenv("DB_HOST") != "" || os.Getenv("DATABASE_URL") != ""
}

type pocScanLogEntry struct {
	CVE    string  `json:"cve"`
	CVSS   float64 `json:"cvss"`
	Source string  `json:"source"`
	Link   string  `json:"link"`
	SeenAt string  `json:"seen_at"`
}

func pocScanBridgeTick() {
	if !pocScanBridgeEnabled() {
		return
	}
	pocdayMaintain()
}

// pocScanPickTemplate prefers a merged template, falls back to an early/PR
// one; either way it must pass the plain-network safety gate and blocklist,
// carry more than info severity, and NOT be version/banner-only detection
// (those are false positives for us and OOS on every platform — the pipeline
// falls through to a real exploitation template or the AI instead).
func pocScanPickTemplate(templates []pdcpTemplate) *pdcpTemplate {
	var early *pdcpTemplate
	for i := range templates {
		t := templates[i]
		if t.Raw == "" || !nucleiWatchRunnable(t) {
			continue
		}
		if nucleiTemplateUnsafeReason(t.Raw) != "" {
			continue
		}
		if templateVersionOnlyReason(t.Raw) != "" {
			continue
		}
		if t.merged() {
			return &templates[i]
		}
		if early == nil {
			cp := t
			early = &cp
		}
	}
	return early
}

// pocScanOfficialRejectNote explains why no official template was picked from a
// non-empty candidate set: "none" when there simply was none, or a count of
// version/banner-only ones skipped, so the pipeline log and Discord say why the
// CVE fell through to the AI step instead of a bare "none".
func pocScanOfficialRejectNote(templates []pdcpTemplate) string {
	safe, versionOnly := 0, 0
	for i := range templates {
		t := templates[i]
		if t.Raw == "" || !nucleiWatchRunnable(t) || nucleiTemplateUnsafeReason(t.Raw) != "" {
			continue
		}
		safe++
		if templateVersionOnlyReason(t.Raw) != "" {
			versionOnly++
		}
	}
	if safe > 0 && safe == versionOnly {
		if versionOnly == 1 {
			return "version/banner-only, skipped"
		}
		return fmt.Sprintf("%d version/banner-only, skipped", versionOnly)
	}
	return "none"
}

// pocScanLaunchSweep stages the template and dispatches the same sandboxed
// global run the watcher uses (mass-FP quantifier included). Returns the scan
// id, or false when it declined to launch (busy) so the caller retries later.
func pocScanLaunchSweep(cve string, cvss float64, t pdcpTemplate, approved bool) (string, bool) {
	if !pocScanBridgeBusy.CompareAndSwap(false, true) {
		return "", false
	}
	scanID := fmt.Sprintf("poc-scan-%s-%s", time.Now().Format("20060102150405"), generateScanID(nil)[:8])
	// allowUnmerged: bridge candidates are corroborated by a radar-confirmed
	// public PoC and run sandboxed — the watcher's merged-only rule must not
	// re-block here (it made every bridge tick stage 0 templates and retry
	// forever when the only PDCP template was an unmerged PR).
	dir, staged, cleanup, err := nucleiWatchStage(scanID, []pdcpTemplate{t}, true)
	if err != nil {
		cleanup()
		pocScanBridgeBusy.Store(false)
		logger.GetLogger().Infof("[POC-SCAN] %s: staging failed (%v) — will retry next tick", cve, err)
		return "", false
	}
	if len(staged) == 0 {
		cleanup()
		pocScanBridgeBusy.Store(false)
		logger.GetLogger().Infof("[POC-SCAN] %s: template %s passed the picker but staged 0 (unsafe at write time) — will retry next tick", cve, t.ID)
		return "", false
	}
	recordScanInitiator(scanID, "system")
	command := fmt.Sprintf("inprocess:nuclei target=global-subdomains template=%s", dir)
	stage := "merged template"
	tplStatus := "merged"
	if !t.merged() {
		stage = "UNMERGED PR template (corroborated by radar PoC)"
		tplStatus = "pr"
	}
	_ = db.MarkCVEScanState(cve, tplStatus, scanID)
	if approved { // by a person, who waits for it
		stage = "approved template"
		if err := db.SetScanRunFirst(scanID); err != nil {
			logger.GetLogger().Infof("[POC-SCAN] %s: scan %s waits in line like the others: %v", cve, scanID, err)
		}
	}
	utils.SendDiscordText("cves_runs", fmt.Sprintf(
		"[BRIDGE] **PoC→Scan bridge** — radar-confirmed **%s** (CVSS %.1f): running on all live targets with %s `%s` (scan `%s`)…",
		cve, cvss, stage, t.ID, scanID))
	revs := map[string]string{t.ID: nucleiTemplateRevKey(t.ID, t.Raw)}
	utils.SafeGo("poc-scan-bridge:sweep", func() {
		// Runs last to first: the bridge is free before the run is closed.
		defer pocdaySettleSweep(cve)
		defer pocScanBridgeBusy.Store(false)
		var fnRan atomic.Bool
		RunScanInProcessWithCommand(scanID, "nuclei", "poc-scan-bridge", command, func() error {
			fnRan.Store(true)
			return runGlobalNucleiScanOpts(scanID, dir, globalScanOpts{
				OnFinish: func(totalHosts int) {
					utils.GuardedRun("poc-scan-bridge:quantify", func() { suspectFPQuantify(scanID, totalHosts, revs) })
				},
			})
		})
		if !fnRan.Load() {
			cleanup()
		}
	})
	return scanID, true
}

// pdcpSearchByCVE queries the PDCP template index for a CVE id (merged or
// early documents), optionally with raw bodies.
//
// The v2 search endpoint has NO server-side text filter (query/q/search are
// all silently ignored — verified empirically 2026-10-11), so this pages the
// newest pocScanSearchWindow templates client-side and matches the CVE id
// against id/template_id/name/tags/classification. Templates for fresh CVEs
// are fresh documents, so a newest-first window is the right corpus; the 72h
// no-template retry re-searches as new PRs land.
func pdcpSearchByCVE(cve string, withRaw bool) ([]pdcpTemplate, error) {
	cve = strings.ToUpper(strings.TrimSpace(cve))
	if cve == "" {
		return nil, nil
	}
	window, err := pdcpSearchWindow(withRaw)
	if err != nil {
		return nil, err
	}
	var matches []pdcpTemplate
	for _, t := range window {
		if pdcpTemplateMentionsCVE(t, cve) {
			matches = append(matches, t)
		}
	}
	return matches, nil
}

// pdcpWindowTTL caches the newest-templates window: PoC-day resolves CVEs one
// after another (a catch-up burst is ~10 at once), and every lookup used to
// page the same 10 PDCP pages again.
const pdcpWindowTTL = 10 * time.Minute

var pdcpWindowCache struct {
	sync.Mutex
	endpoint string
	withRaw  bool
	at       time.Time
	items    []pdcpTemplate
}

// pdcpSearchWindow returns the newest pocScanSearchWindowPages pages of the
// PDCP index (deduped), from cache when fresh.
func pdcpSearchWindow(withRaw bool) ([]pdcpTemplate, error) {
	c := &pdcpWindowCache
	c.Lock()
	defer c.Unlock()
	if c.endpoint == nucleiWatchSearchEndpoint && (c.withRaw || !withRaw) && time.Since(c.at) < pdcpWindowTTL {
		return c.items, nil
	}
	var items []pdcpTemplate
	seen := map[string]bool{}
	for page := 0; page < pocScanSearchWindowPages; page++ {
		batch, err := nucleiWatchSearch(nucleiWatchPageSize, page*nucleiWatchPageSize, withRaw)
		if err != nil {
			if page == 0 {
				return nil, err
			}
			break // partial window is still a valid answer
		}
		if len(batch) == 0 {
			break
		}
		for _, t := range batch {
			if k := t.seenKey(); !seen[k] { // the index can hold a template as merged and as a pull request
				seen[k] = true
				items = append(items, t)
			}
		}
		if len(batch) < nucleiWatchPageSize {
			break // short page = end of index
		}
	}
	c.endpoint, c.withRaw, c.at, c.items = nucleiWatchSearchEndpoint, withRaw, time.Now(), items
	return items, nil
}

// pocScanSearchWindowPages caps the client-side CVE search: 10 pages x 25
// templates = the newest 250 documents, roughly the last 1-2 weeks of
// template flow.
const pocScanSearchWindowPages = 10

// pdcpTemplateMentionsCVE reports whether a template document references the
// CVE id in its identifiers, name, tags, or vendor classification.
func pdcpTemplateMentionsCVE(t pdcpTemplate, cve string) bool {
	if strings.EqualFold(strings.TrimSpace(t.ID), cve) {
		return true
	}
	// PR-stage revisions carry a -draft/-early suffix on template_id.
	tid := strings.ToLower(strings.TrimSpace(t.TemplateID))
	tid = strings.TrimSuffix(tid, "-draft")
	tid = strings.TrimSuffix(tid, "-early")
	if tid == strings.ToLower(cve) {
		return true
	}
	if strings.Contains(strings.ToUpper(t.Name), cve) {
		return true
	}
	for _, tag := range t.Tags {
		if strings.EqualFold(strings.TrimSpace(tag), cve) {
			return true
		}
	}
	for _, c := range t.Class.CVEs {
		if strings.EqualFold(strings.TrimSpace(c), cve) {
			return true
		}
	}
	return false
}
