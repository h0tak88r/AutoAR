package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/scanner/livehosts"
	"github.com/h0tak88r/AutoAR/internal/scanner/nuclei"
	scopemod "github.com/h0tak88r/AutoAR/internal/scanner/scope"
	"github.com/h0tak88r/AutoAR/internal/scanner/subdomains"
	"github.com/h0tak88r/AutoAR/internal/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/sw33tLie/bbscope/pkg/scope"
)

// RootPipelineReq configures an on-demand root-domain pipeline run. Every field
// is optional; sensible defaults are applied.
type RootPipelineReq struct {
	// Name: optional operator display name shown on the Scans page.
	Name string `json:"name"`
	// Template: a nuclei template path/ID or raw YAML. Empty = the built-in default
	// (the operator's ~/nuclei-templates-custom dir if present, else http/cves).
	Template string `json:"template"`
	// NewRootsOnly (default true): only enumerate roots that have no subdomains in
	// the DB yet — the whole point of the pipeline is to fill gaps cheaply.
	NewRootsOnly *bool `json:"new_roots_only"`
	// Threads for subdomain enumeration and nuclei (default 30).
	Threads int `json:"threads"`
	// MaxRoots caps how many roots are enumerated this run (0 = no cap).
	MaxRoots int `json:"max_roots"`
	// CollectOnly stops after roots+hosts are in the DB, skipping nuclei.
	//
	// Collection and scanning have very different shapes: collection is slow,
	// resumable, and only needs doing when scope changes; scanning is something
	// you re-run per template against whatever is already stored. Fusing them
	// meant a long collection consumed the whole budget and nuclei never ran —
	// a 3511-root run spent 6h collecting and produced zero template results.
	// Split, collection tops up the database and every later template runs
	// straight off it via /api/subdomains/nuclei/run with no re-collection.
	CollectOnly bool `json:"collect_only"`
}

// rootEnumConcurrency is how many roots enumerate at once. Enumeration is
// network-latency bound, not CPU bound — the host sat near 50% load with 8GB
// free while only 5 roots ran concurrently, so the cap was the bottleneck, not
// the machine. Raising it shortens the walk without needing a bigger box.
func rootEnumConcurrency() int {
	if v := os.Getenv("AUTOAR_ROOT_CONCURRENCY"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return 12
}

// apiRunRootPipeline kicks off the on-demand pipeline:
//
//	all platform root domains → fast subdomain enum (only roots with no subs in
//	the DB) → store → nuclei on the freshly-found subs → Discord for every hit.
//
// It returns immediately with a scan_id; progress is visible on the Scans page
// and streamed live to Discord.
func apiRunRootPipeline(c *gin.Context) {
	_ = db.Init()
	_ = db.EnsureSchema()

	var req RootPipelineReq
	_ = c.ShouldBindJSON(&req) // all fields optional — ignore bind errors

	// Say so now: the run itself needs the template only after hours of collecting.
	if !req.CollectOnly {
		if err := checkPipelineTemplate(req.Template); err != nil {
			c.JSON(400, gin.H{"error": err.Error()})
			return
		}
	}

	scanType, msg := "pipeline", "Root pipeline started. Follow it on the Scans page and in Discord."
	if req.CollectOnly {
		scanType = "collect"
		msg = "Root collection started. It collects roots and hosts. Run nuclei separately when it finishes."
	}
	// Random suffix: second-resolution IDs collided when two runs started in the
	// same second (duplicate CreateScan → the second silently aborted after the
	// client was told "started"). Same shape as apiRunGlobalNuclei's IDs.
	scanID := scanType + "-" + time.Now().Format("20060102150405") + "-" + generateScanID(nil)[:8]
	recordScanInitiator(scanID, currentUsername(c))
	recordScanName(scanID, req.Name)
	if body, err := json.Marshal(req); err == nil {
		recordScanLaunch(scanID, pendingLaunch{kind: scanLaunchKindPipeline, name: scanType, body: string(body)})
	}
	c.JSON(200, gin.H{
		"status":  "started",
		"scan_id": scanID,
		"message": msg,
	})

	startRootPipeline(scanID, req)
}

func startRootPipeline(scanID string, req RootPipelineReq) {
	newOnly := req.NewRootsOnly == nil || *req.NewRootsOnly
	threads := req.Threads
	if threads <= 0 {
		threads = 30
	}
	scanType, label := "pipeline", "root-pipeline"
	if req.CollectOnly {
		scanType, label = "collect", "root-collect"
	}
	go RunScanInProcess(scanID, scanType, label, func() error {
		return runRootPipeline(scanID, req.Template, newOnly, threads, req.MaxRoots, req.CollectOnly)
	})
}

var errNoPipelineRoots = errors.New("no root domains found; add a platform account in Settings, or add domains first")

// pipelineHitWebhookBudget caps per-hit monitor alerts per pipeline run, like
// runGlobalNucleiScan's per-scan budget: a loose template matching thousands
// of hosts must not flood the channel (totals arrive in the completion post).
const pipelineHitWebhookBudget = 25

// pipelineStopped reports why the pipeline should stop now (UI cancel or the
// runner's deadline), or nil to keep going.
func pipelineStopped(scanID string) error {
	if err := scanContext(scanID).Err(); err != nil {
		return err
	}
	if utils.IsScanCancelled(scanID) {
		return ErrScanCancelled
	}
	return nil
}

// pipelineStored gives the live URLs of a root that need no new look and the number of its
// names. Both are empty while only hunts have found something there.
func pipelineStored(root string) (urls []string, names int) {
	names, live, err := db.Collected(root)
	if err == nil && live > 0 {
		urls, _ = db.ListLiveSubdomainURLs(root)
	}
	return urls, names
}

func runRootPipeline(scanID, template string, newOnly bool, threads, maxRoots int, collectOnly bool) error {
	stdLog(scanID, "[INFO] Gathering root domains from all bug-bounty platforms…")
	utils.SendDiscordText("scan_runs", " **Root Pipeline started** — gathering root domains from all platforms…")

	roots := gatherAllPlatformRoots()
	if len(roots) == 0 {
		return errNoPipelineRoots
	}
	stdLog(scanID, "[INFO] %d unique root domain(s) across platforms", len(roots))

	// Process every in-scope root. Per root: reuse stored live URLs if we have them
	// (cheap — no re-probing), otherwise enumerate + httpx. newOnly additionally skips
	// roots that already have subdomains but no live URLs (avoids redoing an expensive
	// enumeration on a partially-processed domain) — it never skips a reusable root.
	targetRoots := roots
	if maxRoots > 0 && len(targetRoots) > maxRoots {
		stdLog(scanID, "[INFO] capping to first %d of %d roots", maxRoots, len(targetRoots))
		targetRoots = targetRoots[:maxRoots]
	}
	stdLog(scanID, "[INFO] processing %d root(s)", len(targetRoots))
	utils.SendDiscordText("scan_runs", fmt.Sprintf(" Root Pipeline: processing **%d** root(s) — reusing stored live URLs where available…", len(targetRoots)))

	// Enumerate/reuse roots concurrently (bounded), storing each root's subs as we go.
	// The walk checks the scan's context between roots and steps: it used to
	// ignore cancel entirely and keep enumerating (holding a scan slot) for up
	// to the 24h budget after the operator stopped it.
	var (
		mu      sync.Mutex
		allSubs []string
		done    int
		skipped int
		wg      sync.WaitGroup
		sem     = make(chan struct{}, rootEnumConcurrency())
	)
	ctx := scanContext(scanID)
	var stopErr error
launch:
	for _, r := range targetRoots {
		if stopErr = pipelineStopped(scanID); stopErr != nil {
			break
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			stopErr = ctx.Err()
			break launch
		}
		wg.Add(1)
		go func(root string) {
			defer wg.Done()
			defer func() { <-sem }()
			defer utils.RecoverPanic("root-pipeline:" + root)
			if pipelineStopped(scanID) != nil {
				return
			}

			// Fast path: if this root already has probed live URLs stored, reuse them
			// and skip enumeration + httpx entirely — the schemes were resolved when
			// the subdomains were first probed, so nuclei can target them directly.
			stored, names := pipelineStored(root)
			if len(stored) > 0 {
				mu.Lock()
				done++
				allSubs = append(allSubs, stored...)
				stdLog(scanID, "[OK] %s → %d stored live URLs, skipped httpx (%d/%d roots)", root, len(stored), done, len(targetRoots))
				mu.Unlock()
				return
			}

			// newOnly: skip roots that already have subdomains but no live URLs —
			// they were partially enumerated before; don't redo the expensive work.
			// (Reusable roots were already handled by the fast path above.)
			if newOnly && names > 0 {
				mu.Lock()
				skipped++
				stdLog(scanID, "[SKIP] %s already has %d subs, no live URLs — new-roots-only", root, names)
				mu.Unlock()
				return
			}

			subs, err := subdomains.EnumerateSubdomains(root, threads)
			if err != nil {
				mu.Lock()
				done++
				stdLog(scanID, "[WARN] enum %s failed: %v", root, err)
				mu.Unlock()
				return
			}
			if len(subs) > 0 {
				if ierr := db.BatchInsertSubdomains(root, subs, false); ierr != nil {
					stdLog(scanID, "[WARN] store %s subs failed: %v", root, ierr)
				}
			}
			if pipelineStopped(scanID) != nil {
				return // subs are stored; skip the httpx probe after a stop
			}
			// httpx: probe for live hosts — marks them live AND stores the resolved
			// scheme-prefixed URL per host in the DB, so future runs skip httpx.
			_, _ = livehosts.FilterLiveHosts(root, threads, true)
			// Use the stored scheme-prefixed live URLs as nuclei targets (nuclei then
			// skips its own probing). Fall back to raw subs if nothing came back live.
			targets, _ := db.ListLiveSubdomainURLs(root)
			liveN := len(targets)
			if liveN == 0 {
				targets = subs // fallback: nuclei probes these itself
			}
			mu.Lock()
			done++
			allSubs = append(allSubs, targets...)
			stdLog(scanID, "[OK] %s → %d subs, %d live URLs (%d/%d roots)", root, len(subs), liveN, done, len(targetRoots))
			mu.Unlock()
		}(r)
	}
	wg.Wait()
	if stopErr == nil {
		stopErr = pipelineStopped(scanID)
	}
	if stopErr != nil {
		stdLog(scanID, "[WARN] Root pipeline stopped during collection (%v) — %d/%d root(s) done; stored results are kept", stopErr, done, len(targetRoots))
		return fmt.Errorf("root pipeline stopped: %w", stopErr)
	}

	allSubs = utils.UniqueStrings(allSubs)
	stdLog(scanID, "[INFO] collection complete: %d live host(s) to scan (%d root(s) skipped as new-roots-only)", len(allSubs), skipped)

	if collectOnly {
		// Everything found is already persisted per-root above, so stopping here
		// loses nothing — and unlike the fused run, partial progress survives:
		// roots done this pass are skipped or cheaply reused next time, so
		// repeated runs converge instead of restarting.
		stdLog(scanID, "[OK] Root collection complete — %d root(s) processed, %d skipped, %d live host(s) now available",
			len(targetRoots), skipped, len(allSubs))
		utils.SendDiscordText("scan_runs", fmt.Sprintf(
			" **Root collection complete**\nRoots processed: %d\nSkipped: %d\nLive hosts available: %d\n\nRun a template against them with **Run Nuclei** — no re-collection needed.",
			len(targetRoots), skipped, len(allSubs)))
		return nil
	}

	if len(allSubs) == 0 {
		utils.SendDiscordText("scan_runs", fmt.Sprintf(" Root Pipeline: no live hosts to scan (%d root(s) skipped).", skipped))
		return nil
	}
	utils.SendDiscordText("scan_runs", fmt.Sprintf(" Root Pipeline: %d live host(s) — running nuclei…", len(allSubs)))

	// Write the discovered subs to a temp target file for nuclei.
	tmpFile, err := os.CreateTemp("", "root-pipeline-targets-*.txt")
	if err != nil {
		return fmt.Errorf("failed to create temp target file: %w", err)
	}
	defer os.Remove(tmpFile.Name())
	for _, s := range allSubs {
		if s != "" {
			_, _ = tmpFile.WriteString(s + "\n")
		}
	}
	tmpFile.Close()

	templatePath, cleanup, tplName, err := resolvePipelineTemplate(template)
	if err != nil {
		return err
	}
	defer cleanup()

	outDir := filepath.Join(utils.GetResultsDir(), "root-pipeline", "vulnerabilities")
	_ = os.MkdirAll(outDir, 0o755)
	outPath := filepath.Join(outDir, "nuclei-"+scanID+".json")

	stdLog(scanID, "[INFO] running nuclei template %q on %d subdomains", tplName, len(allSubs))
	// Result callbacks run concurrently in the SDK — atomic counter, or hits
	// get lost and the "N findings" stat is wrong.
	var matches atomic.Int64
	var webhookBudget atomic.Int64
	// Persist partial hits on every exit path — a timeout/engine error must not
	// zero out findings the engine already emitted (see runGlobalNucleiScan).
	defer func() {
		if matches.Load() == 0 {
			return
		}
		scanDir := utils.GetScanResultsDir(scanID)
		if mkErr := os.MkdirAll(scanDir, 0o755); mkErr == nil {
			dest := filepath.Join(scanDir, filepath.Base(outPath))
			if _, statErr := os.Stat(dest); statErr != nil {
				if data, readErr := os.ReadFile(outPath); readErr == nil {
					_ = os.WriteFile(dest, data, 0o644)
				}
			}
		}
		if _, idxErr := utils.IndexExistingResultFile(scanID, outPath); idxErr != nil {
			stdLog(scanID, "[WARN] failed to index pipeline nuclei output %s: %v", outPath, idxErr)
		}
		_ = db.UpdateScanStats(scanID, int(matches.Load()), 0)
	}()
	err = nuclei.RunGlobalTemplate(scanContext(scanID), tmpFile.Name(), templatePath, outPath, threads, func(event *output.ResultEvent) {
		if event == nil || event.TemplateID == "" {
			return
		}
		matches.Add(1)
		matched := event.Matched
		if matched == "" {
			matched = event.URL
		}
		if matched == "" {
			matched = event.Host
		}
		msg := fmt.Sprintf(" **Root Pipeline Hit!**\n**Template:** `%s` (%s)\n**Matched-At:** `%s`\n**Severity:** `%s`\n**Scan:** `%s`",
			event.TemplateID, event.Info.Name, matched, event.Info.SeverityHolder.Severity.String(), scanID)
		if event.Host != "" && event.Host != matched {
			msg += fmt.Sprintf("\n**Target:** `%s`", event.Host)
		}
		if cc := strings.TrimSpace(event.CURLCommand); cc != "" {
			if len(cc) > 220 {
				cc = cc[:220] + "…"
			}
			msg += fmt.Sprintf("\n**curl:** `%s`", cc)
		}
		if event.Info.Reference != nil {
			if refs := event.Info.Reference.ToSlice(); len(refs) > 0 {
				msg += fmt.Sprintf("\n**Ref:** %s", refs[0])
			}
		}
		// Same gate as runGlobalNucleiScan: no per-hit alerts for info/unknown
		// severities, at most pipelineHitWebhookBudget per run — and reviewed and
		// sent off the engine's callback goroutine, which they would stall.
		sev := strings.ToLower(event.Info.SeverityHolder.Severity.String())
		if kind := utils.DiscordHitKind(sev); sev != "info" && sev != "unknown" && !falseHost(event.TemplateID, matched) &&
			utils.DiscordConfigured(kind) && webhookBudget.Add(1) <= pipelineHitWebhookBudget {
			tellHit(scanID, event, msg, func(c utils.DiscordCard) { utils.QueueDiscord(kind, c) })
		}
		stdLog(scanID, "[VULN] %s [%s] on %s", event.Info.Name, event.Info.SeverityHolder.Severity.String(), matched)
	})
	if err != nil {
		if matches.Load() > 0 {
			stdLog(scanID, "[WARN] pipeline nuclei phase ended early (%v) — %d match(es) preserved", err, matches.Load())
		}
		return fmt.Errorf("nuclei scan failed: %w", err)
	}

	stdLog(scanID, "[OK] Root Pipeline complete — %d roots, %d subs, %d matches", len(targetRoots), len(allSubs), matches.Load())
	utils.SendDiscordText("scan_runs", fmt.Sprintf(" **Root Pipeline complete**\nTemplate: `%s`\nNew roots: %d\nSubdomains: %d\nMatches: %d",
		tplName, len(targetRoots), len(allSubs), matches.Load()))
	return nil
}

// gatherAllPlatformRoots returns the deduped set of in-scope root domains across
// every configured platform (via the same aggregation the Programs warmer uses),
// unioned with root domains already tracked in the tool.
func gatherAllPlatformRoots() []string {
	if w := workingForNode.Load(); w != nil {
		return w.job.Roots
	}
	payload := buildProgramsPayload() // fetches H1/BC/IT/HackAdvisor scope with Assets populated
	var elems []scope.ScopeElement
	for _, p := range payload.Programs {
		for i, a := range p.Assets {
			// Carry the platform asset type: ScopeElementRoots drops source
			// code / "other" / mobile / executable assets by category, and only
			// wildcards (or explicitly typed apexes) become enumeration roots.
			var cat string
			if i < len(p.AssetTypes) {
				cat = p.AssetTypes[i]
			}
			elems = append(elems, scope.ScopeElement{Target: a, Category: cat})
		}
	}
	roots := scopemod.ScopeElementRoots(elems)
	// Union with roots already tracked (covers manually-added domains / imports).
	if existing, err := db.OwnDomains(); err == nil {
		roots = append(roots, existing...)
	}
	return utils.UniqueStrings(roots)
}

// resolvePipelineTemplate turns the request's template field into a concrete
// nuclei template path. Empty falls back to the operator's custom template dir
// (~/nuclei-templates-custom) if present, else the bundled http/cves set. Raw
// YAML (multi-line or starting with "id:") is written to a temp file.
func resolvePipelineTemplate(template string) (path string, cleanup func(), name string, err error) {
	cleanup = func() {}
	t := strings.TrimSpace(template)
	if w := workingForNode.Load(); w != nil {
		return w.template(), cleanup, firstNonEmptyStr(t, "default templates"), nil
	}

	if t == "" {
		if home, herr := os.UserHomeDir(); herr == nil {
			custom := filepath.Join(home, "nuclei-templates-custom")
			if isDir(custom) {
				return custom, cleanup, "nuclei-templates-custom", nil
			}
		}
		cves := filepath.Join(utils.GetRootDir(), "nuclei-templates", "http", "cves")
		if isDir(cves) {
			return cves, cleanup, "http/cves", nil
		}
		return "", cleanup, "", fmt.Errorf("no template provided and no default template directory found")
	}

	if strings.Contains(t, "\n") || strings.HasPrefix(t, "id:") {
		f, ferr := os.CreateTemp("", "pipeline-template-*.yaml")
		if ferr != nil {
			return "", cleanup, "", fmt.Errorf("failed to create temp template: %w", ferr)
		}
		_, _ = f.WriteString(t)
		f.Close()
		return f.Name(), func() { os.Remove(f.Name()) }, "Custom Raw Template", nil
	}
	path, err = nucleiTemplatePath(t)
	return path, cleanup, t, err
}

// checkPipelineTemplate says why a pipeline could not run this template.
func checkPipelineTemplate(template string) error {
	path, cleanup, _, err := resolvePipelineTemplate(template)
	defer cleanup()
	if err != nil {
		return err
	}
	return checkTemplateLoads(path)
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}
